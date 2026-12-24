#include "lite_long_name_lookup_table.h"
#include "logger.h"
#include "myutils.h"
#include "sqlite_helper.h"

#include <absl/strings/match.h>
#include <absl/strings/str_cat.h>
#include <cryptopp/sha.h>
#include <string_view>

namespace securefs
{
namespace
{
    struct AuthorizerPolicy
    {
        bool readonly;
        bool allow_schema_init;
        bool allow_attach;
    };

    constexpr AuthorizerPolicy kReadOnly{true, false, false};
    constexpr AuthorizerPolicy kReadWrite{false, false, false};
    constexpr AuthorizerPolicy kReadWriteInit{false, true, false};
    constexpr AuthorizerPolicy kReadWriteAllowAttach{false, false, true};

    bool str_eq(const char* s, std::string_view expected) noexcept
    {
        return s != nullptr && std::string_view(s) == expected;
    }

    bool is_allowed_db(const char* db_name) noexcept
    {
        return str_eq(db_name, "main") || str_eq(db_name, "secondary");
    }

    bool is_schema_table(const char* table_name) noexcept
    {
        return str_eq(table_name, "sqlite_master") || str_eq(table_name, "sqlite_schema");
    }

    int long_name_db_authorizer(void* user_data,
                                int action_code,
                                const char* arg1,
                                const char* arg2,
                                const char* db_name,
                                const char* trigger_or_view) noexcept
    {
        const auto* policy = static_cast<const AuthorizerPolicy*>(user_data);
        if (!policy || trigger_or_view != nullptr)
        {
            return SQLITE_DENY;
        }

        switch (action_code)
        {
        case SQLITE_TRANSACTION:
            return (str_eq(arg1, "BEGIN") || str_eq(arg1, "COMMIT") || str_eq(arg1, "ROLLBACK"))
                ? SQLITE_OK
                : SQLITE_DENY;
        case SQLITE_SELECT:
            return SQLITE_OK;
        case SQLITE_READ:
            if (!is_allowed_db(db_name))
            {
                return SQLITE_DENY;
            }
            if (str_eq(arg1, "encrypted_mappings")
                && (str_eq(arg2, "keyed_hash") || str_eq(arg2, "encrypted_name")))
            {
                return SQLITE_OK;
            }
            if (is_schema_table(arg1))
            {
                return SQLITE_OK;
            }
            return SQLITE_DENY;
        case SQLITE_INSERT:
            if (policy->readonly || !is_allowed_db(db_name))
            {
                return SQLITE_DENY;
            }
            if (str_eq(arg1, "encrypted_mappings"))
            {
                return SQLITE_OK;
            }
            if (policy->allow_schema_init && is_schema_table(arg1))
            {
                return SQLITE_OK;
            }
            return SQLITE_DENY;
        case SQLITE_UPDATE:
            return (!policy->readonly && policy->allow_schema_init && is_allowed_db(db_name)
                    && is_schema_table(arg1))
                ? SQLITE_OK
                : SQLITE_DENY;
        case SQLITE_DELETE:
            return (!policy->readonly && str_eq(db_name, "main")
                    && str_eq(arg1, "encrypted_mappings"))
                ? SQLITE_OK
                : SQLITE_DENY;
        case SQLITE_CREATE_TABLE:
            return (!policy->readonly && policy->allow_schema_init && is_allowed_db(db_name)
                    && str_eq(arg1, "encrypted_mappings"))
                ? SQLITE_OK
                : SQLITE_DENY;
        case SQLITE_CREATE_INDEX:
            return (!policy->readonly && policy->allow_schema_init && is_allowed_db(db_name)
                    && arg1 != nullptr
                    && absl::StartsWith(arg1, "sqlite_autoindex_encrypted_mappings_")
                    && str_eq(arg2, "encrypted_mappings"))
                ? SQLITE_OK
                : SQLITE_DENY;
        case SQLITE_ATTACH:
            return policy->allow_attach ? SQLITE_OK : SQLITE_DENY;
        default:
            return SQLITE_DENY;
        }
    }

    void exec_schema_init(SQLiteDB db, const char* sql)
    {
        db.set_authorizer(&long_name_db_authorizer, const_cast<AuthorizerPolicy*>(&kReadWriteInit));
        DEFER(db.set_authorizer(&long_name_db_authorizer,
                                const_cast<AuthorizerPolicy*>(&kReadWrite)));
        db.exec(sql);
    }

    constexpr const char* kCreateTableInMainDb = R"(
                    create table if not exists main.encrypted_mappings (
                        keyed_hash text not null primary key,
                        encrypted_name text not null
                    );
                )";
    constexpr const char* kCreateTableInSecondaryDb = R"(
                    create table if not exists secondary.encrypted_mappings (
                        keyed_hash text not null primary key,
                        encrypted_name text not null
                    );
                )";
    constexpr const char* kUpdateMainMapping = R"(
            insert or ignore into main.encrypted_mappings
                (keyed_hash, encrypted_name)
                values (?, ?);
        )";
    constexpr const char* kUpdateSecondaryMapping = R"(
            insert or ignore into secondary.encrypted_mappings
                (keyed_hash, encrypted_name)
                values (?, ?);
        )";
    constexpr const char* kDeleteFromMainMapping = R"(
            delete from main.encrypted_mappings
                where keyed_hash = ?;
        )";
}    // namespace
LongNameLookupTable::LongNameLookupTable(const std::string& filename, bool readonly)
{
    db_ = SQLiteDB(
        filename.c_str(),
        SQLITE_OPEN_NOMUTEX
            | (readonly ? SQLITE_OPEN_READONLY : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)),
        nullptr);
    db_.set_authorizer(&long_name_db_authorizer,
                       const_cast<AuthorizerPolicy*>(readonly ? &kReadOnly : &kReadWrite));
    db_.set_timeout(2000);
    if (!readonly)
    {
        exec_schema_init(db_, kCreateTableInMainDb);
    }
}

LongNameLookupTable::~LongNameLookupTable() {}

std::string LongNameLookupTable::lookup(std::string_view keyed_hash)
{
    SQLiteStatement q(db_, "select encrypted_name from encrypted_mappings where keyed_hash = ?;");
    q.reset();
    q.bind_text(1, keyed_hash);
    if (!q.step())
    {
        return {};
    }
    auto view = q.get_text(0);
    return {view.begin(), view.end()};
}

std::vector<std::string> LongNameLookupTable::list_hashes()
{
    SQLiteStatement q(db_, "select keyed_hash from encrypted_mappings;");
    q.reset();
    std::vector<std::string> result;
    while (q.step())
    {
        result.emplace_back(q.get_text(0));
    }
    return result;
}

void LongNameLookupTable::update_mapping(std::string_view keyed_hash,
                                         std::string_view encrypted_long_name)
{
    SQLiteStatement q(db_, kUpdateMainMapping);
    q.reset();
    q.bind_text(1, keyed_hash);
    q.bind_text(2, encrypted_long_name);
    q.step();
}

void LongNameLookupTable::remove_mapping(std::string_view keyed_hash)
{
    SQLiteStatement q(db_, kDeleteFromMainMapping);
    q.reset();
    q.bind_text(1, keyed_hash);
    q.step();
}

void internal::LookupTableBase::begin() { db_.exec("begin;"); }

void internal::LookupTableBase::finish() noexcept
{
    try
    {
        if (has_uncaught_exceptions())
        {
            db_.exec("rollback");
        }
        else
        {
            db_.exec("commit");
        }
    }
    catch (const std::exception& e)
    {
        ERROR_LOG("Failed to commit or rollback: %s", e.what());
    }
}

DoubleLongNameLookupTable::DoubleLongNameLookupTable(const std::string& from_dir_db,
                                                     const std::string& to_dir_db)
    : is_same_db_(from_dir_db == to_dir_db)
{
    db_ = SQLiteDB(from_dir_db.c_str(),
                   SQLITE_OPEN_NOMUTEX | SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                   nullptr);
    db_.set_authorizer(&long_name_db_authorizer, const_cast<AuthorizerPolicy*>(&kReadWrite));
    db_.set_timeout(2000);
    if (is_same_db_)
    {
        exec_schema_init(db_, kCreateTableInMainDb);
        return;
    }
    {
        SQLiteDB db = db_;
        db.set_authorizer(&long_name_db_authorizer,
                          const_cast<AuthorizerPolicy*>(&kReadWriteAllowAttach));
        DEFER(db.set_authorizer(&long_name_db_authorizer,
                                const_cast<AuthorizerPolicy*>(&kReadWrite)));
        SQLiteStatement attacher(db, "attach database ? as secondary;");
        attacher.bind_text(1, to_dir_db);
        attacher.step();
    }
    exec_schema_init(db_,
                     absl::StrCat(kCreateTableInMainDb, ";\n", kCreateTableInSecondaryDb).c_str());
}

void DoubleLongNameLookupTable::remove_mapping_from_from_db(std::string_view keyed_hash)
{
    SQLiteStatement q(db_, kDeleteFromMainMapping);
    q.reset();
    q.bind_text(1, keyed_hash);
    q.step();
}

void DoubleLongNameLookupTable::update_mapping_to_to_db(std::string_view keyed_hash,
                                                        std::string_view encrypted_long_name)
{
    SQLiteStatement q(db_, is_same_db_ ? kUpdateMainMapping : kUpdateSecondaryMapping);
    q.reset();
    q.bind_text(1, keyed_hash);
    q.bind_text(2, encrypted_long_name);
    q.step();
}

}    // namespace securefs
