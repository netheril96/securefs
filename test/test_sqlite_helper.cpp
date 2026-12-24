#include "exceptions.h"
#include "sqlite_helper.h"
#include "test_common.h"

#include <doctest/doctest.h>

#include <cerrno>
#include <cstdint>
#include <string>
#include <vector>

namespace securefs
{
namespace
{
    TEST_CASE("SQLiteDB lifecycle, error handling, and readonly behavior")
    {
        SUBCASE("Default-constructed SQLiteDB reports empty state and mutex() throws EINVAL")
        {
            SQLiteDB db;
            CHECK_FALSE(static_cast<bool>(db));
            CHECK(db.get() == nullptr);
            try
            {
                (void)db.mutex();
                FAIL("Expected VFSException(EINVAL)");
            }
            catch (const VFSException& ex)
            {
                CHECK(ex.error_number() == EINVAL);
            }
        }

        SUBCASE("In-memory DB supports exec, set_timeout, last_changes, and throws on invalid SQL")
        {
            SQLiteDB db(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
            REQUIRE(static_cast<bool>(db));
            REQUIRE(db.get() != nullptr);
            db.set_timeout(500);

            db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);");
            db.exec("INSERT INTO items (id, name) VALUES (1, 'one'), (2, 'two');");
            CHECK(db.last_changes() == 2);

            db.exec("DELETE FROM items WHERE id = 1;");
            CHECK(db.last_changes() == 1);

            // Invalid SQL throws SQLiteException with non-empty message
            try
            {
                db.exec("THIS IS NOT VALID SQL;");
                FAIL("Expected SQLiteException");
            }
            catch (const SQLiteException& ex)
            {
                CHECK(std::string(ex.what()).find("SQLite error") != std::string::npos);
            }

            // Constraint violation throws SQLiteException
            CHECK_THROWS_AS(db.exec("INSERT INTO items (id, name) VALUES (2, 'dup');"),
                            SQLiteException);
            CHECK_THROWS_AS(db.exec("INSERT INTO items (id, name) VALUES (3, NULL);"),
                            SQLiteException);
        }

        SUBCASE("File-backed readonly and missing path handling")
        {
            testing::TempDir tmp("securefs_sqlite_");
            const std::string db_path = tmp.path() + "/test.db";
            const std::string missing_dir_path = tmp.path() + "/no_such_dir/test.db";

            // Missing file with READONLY throws SQLiteException
            CHECK_THROWS_AS(SQLiteDB(db_path.c_str(), SQLITE_OPEN_READONLY, nullptr),
                            SQLiteException);
            // Missing parent directory throws SQLiteException
            CHECK_THROWS_AS(SQLiteDB(missing_dir_path.c_str(),
                                     SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                                     nullptr),
                            SQLiteException);

            {
                SQLiteDB rw(db_path.c_str(), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
                rw.exec("CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER);");
                rw.exec("INSERT INTO kv (k, v) VALUES ('alpha', 42);");
            }

            SQLiteDB ro(db_path.c_str(), SQLITE_OPEN_READONLY, nullptr);
            SQLiteStatement q(ro, "SELECT v FROM kv WHERE k = ?;");
            std::string key = "alpha";
            q.bind_text(1, key);
            REQUIRE(q.step());
            CHECK(q.get_int(0) == 42);
            CHECK_FALSE(q.step());

            CHECK_THROWS_AS(ro.exec("INSERT INTO kv (k, v) VALUES ('beta', 99);"), SQLiteException);
        }
    }

    TEST_CASE("SQLiteStatement bind/get types, NULL handling, and reset reuse")
    {
        SQLiteDB db(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
        db.exec("CREATE TABLE records (id INTEGER PRIMARY KEY, label TEXT, data BLOB);");

        SQLiteStatement ins(db, "INSERT INTO records (id, label, data) VALUES (?, ?, ?);");
        CHECK_FALSE(static_cast<bool>(ins));

        const std::vector<unsigned char> blob1{0x00, 0x01, 0xFE, 0xFF};
        const std::string label1 = "first";
        ins.bind_int(1, -1234567890123LL);
        ins.bind_text(2, label1);
        ins.bind_blob(3, blob1);
        CHECK(static_cast<bool>(ins));
        CHECK_FALSE(ins.step());
        CHECK(db.last_changes() == 1);

        // Reuse prepared statement via reset() with empty text and zero-length non-null blob
        ins.reset();
        const unsigned char non_null_sentinel = 0;
        const absl::Span<const unsigned char> empty_blob(&non_null_sentinel, 0);
        const std::string empty_text;
        ins.bind_int(1, 0);
        ins.bind_text(2, empty_text);
        ins.bind_blob(3, empty_blob);
        CHECK_FALSE(ins.step());

        // Constraint failure on step() throws SQLiteException
        ins.reset();
        ins.bind_int(1, 0);
        ins.bind_text(2, "dup");
        ins.bind_blob(3, blob1);
        CHECK_THROWS_AS(ins.step(), SQLiteException);

        // Insert a row with SQL NULLs
        db.exec("INSERT INTO records (id, label, data) VALUES (7, NULL, NULL);");

        SQLiteStatement sel(db, "SELECT id, label, data FROM records WHERE id = ?;");
        sel.bind_int(1, -1234567890123LL);
        REQUIRE(sel.step());
        CHECK(sel.get_int(0) == -1234567890123LL);
        CHECK_FALSE(sel.is_null(1));
        CHECK(sel.get_text(1) == "first");
        CHECK_FALSE(sel.is_null(2));
        auto got_blob = sel.get_blob(2);
        CHECK(std::vector<unsigned char>(got_blob.begin(), got_blob.end()) == blob1);
        CHECK_FALSE(sel.step());

        // Re-bind to query empty values
        sel.reset();
        sel.bind_int(1, 0);
        REQUIRE(sel.step());
        CHECK(sel.get_int(0) == 0);
        CHECK_FALSE(sel.is_null(1));
        CHECK(sel.get_text(1).empty());
        CHECK_FALSE(sel.is_null(2));
        CHECK(sel.get_blob(2).empty());

        // Re-bind to query NULLs
        sel.reset();
        sel.bind_int(1, 7);
        REQUIRE(sel.step());
        CHECK(sel.get_int(0) == 7);
        CHECK(sel.is_null(1));
        CHECK(sel.get_text(1).empty());
        CHECK(sel.is_null(2));
        CHECK(sel.get_blob(2).empty());

        // Invalid SQL in statement throws SQLiteException when prepared
        SQLiteStatement bad(db, "SELECT * FROM nonexistent_table;");
        CHECK_THROWS_AS(bad.step(), SQLiteException);
    }

    TEST_CASE("SQLiteDB hardening disables views, triggers, oversized blobs, and honors authorizer")
    {
        testing::TempDir tmp("securefs_sqlite_harden_");
        const std::string db_path = tmp.path() + "/adversarial.db";

        // Build an adversarial database via raw sqlite3_open_v2 (without SQLiteDB hardening)
        {
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open_v2(
                        db_path.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr)
                    == SQLITE_OK);
            auto exec_raw = [&](const char* sql)
            {
                char* err = nullptr;
                int rc = sqlite3_exec(raw, sql, nullptr, nullptr, &err);
                if (err)
                {
                    sqlite3_free(err);
                }
                REQUIRE(rc == SQLITE_OK);
            };
            exec_raw("CREATE TABLE base (k TEXT PRIMARY KEY, v TEXT);");
            exec_raw("CREATE TABLE side_effect (hit INTEGER);");
            exec_raw("CREATE VIEW malicious_view AS SELECT 'spoofed' AS k, 'val' AS v;");
            exec_raw("CREATE TRIGGER evil_trig AFTER INSERT ON base BEGIN "
                     "INSERT INTO side_effect VALUES (1); END;");
            REQUIRE(sqlite3_close(raw) == SQLITE_OK);
        }

        // Open through hardened SQLiteDB
        {
            SQLiteDB db(db_path.c_str(), SQLITE_OPEN_READWRITE, nullptr);

            // Verify hardening flags and limits directly
            int val = -1;
#ifdef SQLITE_DBCONFIG_DEFENSIVE
            REQUIRE(sqlite3_db_config(db.get(), SQLITE_DBCONFIG_DEFENSIVE, -1, &val) == SQLITE_OK);
            CHECK(val == 1);
#endif
#ifdef SQLITE_DBCONFIG_TRUSTED_SCHEMA
            REQUIRE(sqlite3_db_config(db.get(), SQLITE_DBCONFIG_TRUSTED_SCHEMA, -1, &val)
                    == SQLITE_OK);
            CHECK(val == 0);
#endif
#ifdef SQLITE_DBCONFIG_ENABLE_TRIGGER
            REQUIRE(sqlite3_db_config(db.get(), SQLITE_DBCONFIG_ENABLE_TRIGGER, -1, &val)
                    == SQLITE_OK);
            CHECK(val == 0);
#endif
#ifdef SQLITE_DBCONFIG_ENABLE_VIEW
            REQUIRE(sqlite3_db_config(db.get(), SQLITE_DBCONFIG_ENABLE_VIEW, -1, &val)
                    == SQLITE_OK);
            CHECK(val == 0);
#endif
#ifdef SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION
            REQUIRE(sqlite3_db_config(db.get(), SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, -1, &val)
                    == SQLITE_OK);
            CHECK(val == 0);
#endif
#ifdef SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER
            REQUIRE(sqlite3_db_config(db.get(), SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, -1, &val)
                    == SQLITE_OK);
            CHECK(val == 0);
#endif
            CHECK(sqlite3_limit(db.get(), SQLITE_LIMIT_LENGTH, -1) == (1 << 20));
            CHECK(sqlite3_limit(db.get(), SQLITE_LIMIT_SQL_LENGTH, -1) == 65536);
            CHECK(sqlite3_limit(db.get(), SQLITE_LIMIT_EXPR_DEPTH, -1) == 32);
            CHECK(sqlite3_limit(db.get(), SQLITE_LIMIT_COMPOUND_SELECT, -1) == 4);
            CHECK(sqlite3_limit(db.get(), SQLITE_LIMIT_ATTACHED, -1) == 1);
            CHECK(sqlite3_limit(db.get(), SQLITE_LIMIT_TRIGGER_DEPTH, -1) == 0);

            // Views are disabled (SQLITE_DBCONFIG_ENABLE_VIEW = 0)
            CHECK_THROWS_AS(db.exec("SELECT * FROM malicious_view;"), SQLiteException);

            // Triggers do not fire (SQLITE_DBCONFIG_ENABLE_TRIGGER = 0)
            db.exec("INSERT INTO base (k, v) VALUES ('a', 'b');");
            SQLiteStatement count_q(db, "SELECT count(*) FROM side_effect;");
            REQUIRE(count_q.step());
            CHECK(count_q.get_int(0) == 0);

            // SQLITE_LIMIT_LENGTH = 1 MiB blocks oversized values
            CHECK_THROWS_AS(db.exec("SELECT zeroblob(1048577);"), SQLiteException);

            // SQLITE_LIMIT_EXPR_DEPTH = 32 blocks deeply nested expressions
            std::string deep_expr = "SELECT ";
            for (int i = 0; i < 40; ++i)
                deep_expr += "(";
            deep_expr += "1";
            for (int i = 0; i < 40; ++i)
                deep_expr += "+1)";
            deep_expr += ";";
            CHECK_THROWS_AS(db.exec(deep_expr.c_str()), SQLiteException);

            // Authorizer rejects unauthorized operations
            auto deny_all = [](void*, int, const char*, const char*, const char*, const char*)
            { return SQLITE_DENY; };
            db.set_authorizer(deny_all, nullptr);
            CHECK_THROWS_AS(db.exec("SELECT 1;"), SQLiteException);
        }
    }
}    // namespace
}    // namespace securefs
