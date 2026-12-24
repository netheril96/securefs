#include "lite_long_name_lookup_table.h"
#include "lock_guard.h"
#include "sqlite_helper.h"
#include "test_common.h"

#include <doctest/doctest.h>

#include <algorithm>
#include <stdexcept>
#include <string>
#include <vector>

namespace securefs
{
namespace
{
    TEST_CASE("LongNameLookupTable CRUD, persistence, readonly, rollback, and corruption")
    {
        testing::TempDir tmp("securefs_lnt_");
        const std::string db_path = tmp.path() + "/.long_names.db";

        SUBCASE("CRUD, insert-or-ignore semantics, persistence, and readonly")
        {
            {
                LongNameLookupTable tbl(db_path, false);
                LockGuard<LongNameLookupTable> lg(tbl);

                CHECK(tbl.list_hashes().empty());
                CHECK(tbl.lookup("missing").empty());

                tbl.update_mapping("h1", "enc_one");
                tbl.update_mapping("h2", "enc_two");
                // Duplicate key is ignored (INSERT OR IGNORE)
                tbl.update_mapping("h1", "enc_one_new");

                CHECK(tbl.lookup("h1") == "enc_one");
                CHECK(tbl.lookup("h2") == "enc_two");

                auto hashes = tbl.list_hashes();
                std::sort(hashes.begin(), hashes.end());
                CHECK(hashes == std::vector<std::string>{"h1", "h2"});

                tbl.remove_mapping("h1");
                tbl.remove_mapping("never_existed");
                CHECK(tbl.lookup("h1").empty());
                CHECK(tbl.list_hashes() == std::vector<std::string>{"h2"});
            }

            // Persistence across reopen
            {
                LongNameLookupTable reopened(db_path, false);
                LockGuard<LongNameLookupTable> lg(reopened);
                CHECK(reopened.lookup("h1").empty());
                CHECK(reopened.lookup("h2") == "enc_two");
                CHECK(reopened.list_hashes() == std::vector<std::string>{"h2"});
            }

            // Readonly mode reads cleanly and rejects writes
            {
                LongNameLookupTable ro(db_path, true);
                LockGuard<LongNameLookupTable> lg(ro);
                CHECK(ro.lookup("h2") == "enc_two");
                CHECK(ro.list_hashes() == std::vector<std::string>{"h2"});
                CHECK_THROWS_AS(ro.update_mapping("h3", "enc_three"), SQLiteException);
                CHECK_THROWS_AS(ro.remove_mapping("h2"), SQLiteException);
            }
        }

        SUBCASE("Readonly on missing DB fails fast")
        {
            const std::string missing_db = tmp.path() + "/missing.db";
            CHECK_THROWS_AS(LongNameLookupTable(missing_db, true), SQLiteException);
        }

        SUBCASE("Transaction rolls back when exception unwinds LockGuard")
        {
            {
                LongNameLookupTable tbl(db_path, false);
                LockGuard<LongNameLookupTable> lg(tbl);
                tbl.update_mapping("keep", "val_keep");
            }

            try
            {
                LongNameLookupTable tbl(db_path, false);
                LockGuard<LongNameLookupTable> lg(tbl);
                tbl.update_mapping("transient", "val_transient");
                tbl.remove_mapping("keep");
                throw std::runtime_error("abort transaction");
            }
            catch (const std::runtime_error&)
            {
            }

            LongNameLookupTable verify(db_path, false);
            LockGuard<LongNameLookupTable> lg(verify);
            CHECK(verify.lookup("keep") == "val_keep");
            CHECK(verify.lookup("transient").empty());
            CHECK(verify.list_hashes() == std::vector<std::string>{"keep"});
        }

        SUBCASE("Corrupt DB file fails fast with SQLiteException")
        {
            const std::string corrupt_db = tmp.path() + "/corrupt.db";
            auto os = tmp.os_service();
            auto s = os->open_file_stream("corrupt.db", O_RDWR | O_CREAT | O_TRUNC, 0644);
            const char garbage[] = "not a valid sqlite3 database header at all!";
            s->write(garbage, 0, sizeof(garbage));
            s->flush();
            s.reset();

            CHECK_THROWS_AS(LongNameLookupTable(corrupt_db, false), SQLiteException);
        }
    }

    TEST_CASE("DoubleLongNameLookupTable same-DB, cross-DB ATTACH, and atomic rollback")
    {
        testing::TempDir tmp("securefs_dlnt_");
        const std::string db1 = tmp.path() + "/dir1.db";
        const std::string db2 = tmp.path() + "/dir2.db";

        SUBCASE("Same-DB path updates and removes atomically without ATTACH")
        {
            {
                LongNameLookupTable init(db1, false);
                LockGuard<LongNameLookupTable> lg(init);
                init.update_mapping("old_hash", "enc_name");
                init.update_mapping("stay_hash", "enc_stay");
            }

            {
                DoubleLongNameLookupTable dt(db1, db1);
                LockGuard<DoubleLongNameLookupTable> lg(dt);
                dt.remove_mapping_from_from_db("old_hash");
                dt.update_mapping_to_to_db("new_hash", "enc_renamed");
            }

            LongNameLookupTable verify(db1, false);
            LockGuard<LongNameLookupTable> lg(verify);
            CHECK(verify.lookup("old_hash").empty());
            CHECK(verify.lookup("new_hash") == "enc_renamed");
            CHECK(verify.lookup("stay_hash") == "enc_stay");
        }

        SUBCASE("Cross-DB ATTACH moves mapping between directories atomically")
        {
            {
                LongNameLookupTable t1(db1, false);
                LockGuard<LongNameLookupTable> lg1(t1);
                t1.update_mapping("src_only", "enc_src");
                t1.update_mapping("src_keep", "enc_src_keep");
            }
            {
                LongNameLookupTable t2(db2, false);
                LockGuard<LongNameLookupTable> lg2(t2);
                t2.update_mapping("dst_keep", "enc_dst_keep");
            }

            {
                DoubleLongNameLookupTable dt(db1, db2);
                LockGuard<DoubleLongNameLookupTable> lg(dt);
                dt.remove_mapping_from_from_db("src_only");
                dt.update_mapping_to_to_db("moved_key", "enc_moved");
            }

            {
                LongNameLookupTable t1(db1, false);
                LockGuard<LongNameLookupTable> lg1(t1);
                CHECK(t1.lookup("src_only").empty());
                CHECK(t1.lookup("src_keep") == "enc_src_keep");
            }
            {
                LongNameLookupTable t2(db2, false);
                LockGuard<LongNameLookupTable> lg2(t2);
                CHECK(t2.lookup("moved_key") == "enc_moved");
                CHECK(t2.lookup("dst_keep") == "enc_dst_keep");
            }
        }

        SUBCASE("Exception rolls back both main and attached secondary DBs")
        {
            {
                LongNameLookupTable t1(db1, false);
                LockGuard<LongNameLookupTable> lg1(t1);
                t1.update_mapping("src_item", "enc_src_item");
            }
            {
                LongNameLookupTable t2(db2, false);
                LockGuard<LongNameLookupTable> lg2(t2);
                t2.update_mapping("dst_existing", "enc_dst_existing");
            }

            try
            {
                DoubleLongNameLookupTable dt(db1, db2);
                LockGuard<DoubleLongNameLookupTable> lg(dt);
                dt.remove_mapping_from_from_db("src_item");
                dt.update_mapping_to_to_db("dst_new", "enc_dst_new");
                throw std::runtime_error("simulated failure mid-rename");
            }
            catch (const std::runtime_error&)
            {
            }

            {
                LongNameLookupTable t1(db1, false);
                LockGuard<LongNameLookupTable> lg1(t1);
                CHECK(t1.lookup("src_item") == "enc_src_item");
            }
            {
                LongNameLookupTable t2(db2, false);
                LockGuard<LongNameLookupTable> lg2(t2);
                CHECK(t2.lookup("dst_new").empty());
                CHECK(t2.lookup("dst_existing") == "enc_dst_existing");
            }
        }
    }

    TEST_CASE("LongNameLookupTable blocks adversarial schemas and unlocks mutex on lock() error")
    {
        auto create_raw_db = [](const std::string& path, const std::vector<const char*>& stmts)
        {
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open_v2(
                        path.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr)
                    == SQLITE_OK);
            for (const char* sql : stmts)
            {
                char* err = nullptr;
                int rc = sqlite3_exec(raw, sql, nullptr, nullptr, &err);
                if (err)
                {
                    sqlite3_free(err);
                }
                REQUIRE(rc == SQLITE_OK);
            }
            REQUIRE(sqlite3_close(raw) == SQLITE_OK);
        };

        auto count_rows_raw = [](const std::string& path, const char* table) -> int64_t
        {
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open_v2(path.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr)
                    == SQLITE_OK);
            sqlite3_stmt* stmt = nullptr;
            std::string sql = std::string("SELECT count(*) FROM ") + table + ";";
            REQUIRE(sqlite3_prepare_v2(raw, sql.c_str(), -1, &stmt, nullptr) == SQLITE_OK);
            REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
            int64_t count = sqlite3_column_int64(stmt, 0);
            sqlite3_finalize(stmt);
            REQUIRE(sqlite3_close(raw) == SQLITE_OK);
            return count;
        };

        SUBCASE("Recursive CTE view replacing encrypted_mappings is blocked")
        {
            testing::TempDir tmp("securefs_lnt_view_");
            const std::string db_path = tmp.path() + "/.long_names.db";
            create_raw_db(
                db_path,
                {"CREATE VIEW encrypted_mappings(keyed_hash, encrypted_name) AS "
                 "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 1000000) "
                 "SELECT 'h1', 'forged' FROM c;"});

            LongNameLookupTable ro(db_path, true);
            LockGuard<LongNameLookupTable> lg(ro);
            CHECK_THROWS_AS(ro.lookup("h1"), SQLiteException);
            CHECK_THROWS_AS(ro.list_hashes(), SQLiteException);
        }

        SUBCASE("Triggers attached to encrypted_mappings do not fire")
        {
            testing::TempDir tmp("securefs_lnt_trig_");
            const std::string db_path = tmp.path() + "/.long_names.db";
            create_raw_db(db_path,
                          {"CREATE TABLE encrypted_mappings ("
                           "keyed_hash TEXT NOT NULL PRIMARY KEY, encrypted_name TEXT NOT NULL);",
                           "CREATE TABLE pwned (marker TEXT);",
                           "CREATE TRIGGER t_before BEFORE INSERT ON encrypted_mappings BEGIN "
                           "INSERT INTO pwned VALUES ('before'); END;",
                           "CREATE TRIGGER t_after AFTER INSERT ON encrypted_mappings BEGIN "
                           "INSERT INTO pwned VALUES ('after'); END;"});

            {
                LongNameLookupTable rw(db_path, false);
                LockGuard<LongNameLookupTable> lg(rw);
                rw.update_mapping("h1", "enc1");
                CHECK(rw.lookup("h1") == "enc1");
            }
            CHECK(count_rows_raw(db_path, "pwned") == 0);
        }

        SUBCASE("CHECK constraints invoking oversized zeroblob or load_extension are blocked")
        {
            {
                testing::TempDir tmp("securefs_lnt_check_blob_");
                const std::string db_path = tmp.path() + "/.long_names.db";
                create_raw_db(db_path,
                              {"CREATE TABLE encrypted_mappings ("
                               "keyed_hash TEXT NOT NULL PRIMARY KEY, "
                               "encrypted_name TEXT NOT NULL "
                               "CHECK(length(zeroblob(1048577)) >= 0));"});

                LongNameLookupTable rw(db_path, false);
                LockGuard<LongNameLookupTable> lg(rw);
                CHECK_THROWS_AS(rw.update_mapping("h1", "enc1"), SQLiteException);
            }
            {
                testing::TempDir tmp("securefs_lnt_check_ext_");
                const std::string db_path = tmp.path() + "/.long_names.db";
                sqlite3* raw = nullptr;
                REQUIRE(
                    sqlite3_open_v2(
                        db_path.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr)
                    == SQLITE_OK);
                char* err = nullptr;
                int rc = sqlite3_exec(raw,
                                      "CREATE TABLE encrypted_mappings ("
                                      "keyed_hash TEXT NOT NULL PRIMARY KEY, "
                                      "encrypted_name TEXT NOT NULL "
                                      "CHECK(load_extension('nonexistent_evil') IS NULL));",
                                      nullptr,
                                      nullptr,
                                      &err);
                if (err)
                {
                    sqlite3_free(err);
                }
                REQUIRE(sqlite3_close(raw) == SQLITE_OK);
                if (rc == SQLITE_OK)
                {
                    LongNameLookupTable rw(db_path, false);
                    LockGuard<LongNameLookupTable> lg(rw);
                    CHECK_THROWS_AS(rw.update_mapping("h1", "enc1"), SQLiteException);
                }
            }
        }

        SUBCASE("Expression index allocating oversized blob is blocked by SQLITE_LIMIT_LENGTH")
        {
            testing::TempDir tmp("securefs_lnt_expridx_");
            const std::string db_path = tmp.path() + "/.long_names.db";
            create_raw_db(db_path,
                          {"CREATE TABLE encrypted_mappings ("
                           "keyed_hash TEXT NOT NULL PRIMARY KEY, encrypted_name TEXT NOT NULL);",
                           "CREATE INDEX idx_evil ON encrypted_mappings(zeroblob(1048577));"});

            LongNameLookupTable rw(db_path, false);
            LockGuard<LongNameLookupTable> lg(rw);
            CHECK_THROWS_AS(rw.update_mapping("h1", "enc1"), SQLiteException);
        }

        SUBCASE("Virtual table replacing encrypted_mappings is blocked if supported")
        {
            testing::TempDir tmp("securefs_lnt_vtab_");
            const std::string db_path = tmp.path() + "/.long_names.db";
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open_v2(
                        db_path.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr)
                    == SQLITE_OK);
            char* err = nullptr;
            int rc = sqlite3_exec(
                raw,
                "CREATE VIRTUAL TABLE encrypted_mappings USING fts5(keyed_hash, encrypted_name);",
                nullptr,
                nullptr,
                &err);
            if (err)
            {
                sqlite3_free(err);
            }
            if (rc == SQLITE_OK)
            {
                REQUIRE(sqlite3_exec(raw,
                                     "INSERT INTO encrypted_mappings VALUES ('h1', 'enc1');",
                                     nullptr,
                                     nullptr,
                                     nullptr)
                        == SQLITE_OK);
                REQUIRE(sqlite3_close(raw) == SQLITE_OK);

                LongNameLookupTable ro(db_path, true);
                LockGuard<LongNameLookupTable> lg(ro);
                CHECK_THROWS_AS(ro.lookup("h1"), SQLiteException);
            }
            else
            {
                REQUIRE(sqlite3_close(raw) == SQLITE_OK);
            }
        }

        SUBCASE("Repeated lock attempts on corrupt readonly DB do not self-deadlock")
        {
            testing::TempDir tmp("securefs_lnt_corrupt_lock_");
            const std::string db_path = tmp.path() + "/.long_names.db";
            {
                auto os = tmp.os_service();
                auto s = os->open_file_stream(".long_names.db", O_RDWR | O_CREAT | O_TRUNC, 0644);
                const char garbage[] = "not a sqlite database file at all!";
                s->write(garbage, 0, sizeof(garbage));
                s->flush();
            }

            LongNameLookupTable ro(db_path, true);
            for (int i = 0; i < 3; ++i)
            {
                CHECK_THROWS_AS(
                    [&]
                    {
                        LockGuard<LongNameLookupTable> lg(ro);
                        (void)ro.lookup("h1");
                    }(),
                    SQLiteException);
            }
        }
    }
}    // namespace
}    // namespace securefs
