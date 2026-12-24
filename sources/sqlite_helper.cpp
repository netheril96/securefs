#include "sqlite_helper.h"
#include "myutils.h"

#include <absl/strings/str_format.h>

namespace securefs
{

SQLiteException::SQLiteException(int code)
    : runtime_error(absl::StrFormat("SQLite error %d: %s", code, sqlite3_errstr(code)))
{
}

SQLiteException::SQLiteException(sqlite3* db, int code)
    : runtime_error(absl::StrFormat("SQLite error %d: %s", code, sqlite3_errmsg(db)))
{
}

void check_sqlite_call(int code)
{
    if (code != SQLITE_OK)
        throw SQLiteException(code);
}
void check_sqlite_call(sqlite3* db, int code)
{
    if (code != SQLITE_OK)
        throw SQLiteException(db, code);
}

SQLiteDB::SQLiteDB(const char* filename, int flags, const char* vfs)
{
    ptr_ = std::make_shared<SQLiteDBWrapper>();
    check_sqlite_call(sqlite3_open_v2(filename, &ptr_->db, flags, vfs));

#ifdef SQLITE_DBCONFIG_DEFENSIVE
    check_sqlite_call(ptr_->db, sqlite3_db_config(ptr_->db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr));
#endif
#ifdef SQLITE_DBCONFIG_TRUSTED_SCHEMA
    check_sqlite_call(ptr_->db,
                      sqlite3_db_config(ptr_->db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr));
#endif
#ifdef SQLITE_DBCONFIG_ENABLE_TRIGGER
    check_sqlite_call(ptr_->db,
                      sqlite3_db_config(ptr_->db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, nullptr));
#endif
#ifdef SQLITE_DBCONFIG_ENABLE_VIEW
    check_sqlite_call(ptr_->db,
                      sqlite3_db_config(ptr_->db, SQLITE_DBCONFIG_ENABLE_VIEW, 0, nullptr));
#endif
#ifdef SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION
    check_sqlite_call(
        ptr_->db, sqlite3_db_config(ptr_->db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, nullptr));
#endif
#ifdef SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER
    check_sqlite_call(
        ptr_->db, sqlite3_db_config(ptr_->db, SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, 0, nullptr));
#endif

    sqlite3_limit(ptr_->db, SQLITE_LIMIT_LENGTH, 1 << 20);
    sqlite3_limit(ptr_->db, SQLITE_LIMIT_SQL_LENGTH, 65536);
    sqlite3_limit(ptr_->db, SQLITE_LIMIT_EXPR_DEPTH, 32);
    sqlite3_limit(ptr_->db, SQLITE_LIMIT_COMPOUND_SELECT, 4);
    sqlite3_limit(ptr_->db, SQLITE_LIMIT_ATTACHED, 1);
    sqlite3_limit(ptr_->db, SQLITE_LIMIT_TRIGGER_DEPTH, 0);
}

void SQLiteDB::set_timeout(int ms) { check_sqlite_call(get(), sqlite3_busy_timeout(get(), ms)); }

void SQLiteDB::set_authorizer(
    int (*xAuth)(void*, int, const char*, const char*, const char*, const char*), void* user_data)
{
    check_sqlite_call(get(), sqlite3_set_authorizer(get(), xAuth, user_data));
}

void SQLiteDB::exec(const char* sql)
{
    check_sqlite_call(sqlite3_exec(get(), sql, nullptr, nullptr, nullptr));
}

SQLiteStatement::SQLiteStatement(SQLiteDB db, std::string sql)
    : db_(std::move(db)), sql_(std::move(sql))
{
}

void SQLiteStatement::reset()
{
    if (holder_.get())
    {
        check_sqlite_call(db_.get(), sqlite3_reset(holder_.get()));
    }
    else
    {
        prologue();
    }
}

bool SQLiteStatement::step()
{
    prologue();

    int rc = sqlite3_step(holder_.get());
    switch (rc)
    {
    case SQLITE_ROW:
        return true;
    case SQLITE_DONE:
    case SQLITE_OK:
        return false;
    default:
        throw SQLiteException(db_.get(), rc);
    }
}

void SQLiteStatement::bind_int(int column, int64_t value)
{
    prologue();
    check_sqlite_call(db_.get(), sqlite3_bind_int64(holder_.get(), column, value));
}

void SQLiteStatement::bind_text(int column, std::string_view value)
{
    prologue();
    check_sqlite_call(
        db_.get(),
        sqlite3_bind_text64(
            holder_.get(), column, value.data(), value.size(), SQLITE_STATIC, SQLITE_UTF8));
}

void SQLiteStatement::bind_blob(int column, absl::Span<const unsigned char> value)
{
    prologue();
    check_sqlite_call(
        db_.get(),
        sqlite3_bind_blob64(holder_.get(), column, value.data(), value.size(), SQLITE_STATIC));
}

int64_t SQLiteStatement::get_int(int column) { return sqlite3_column_int64(holder_.get(), column); }

std::string_view SQLiteStatement::get_text(int column)
{
    return {reinterpret_cast<const char*>(sqlite3_column_text(holder_.get(), column)),
            checked_cast<size_t>(sqlite3_column_bytes(holder_.get(), column))};
}

absl::Span<const unsigned char> SQLiteStatement::get_blob(int column)
{
    return {static_cast<const unsigned char*>(sqlite3_column_blob(holder_.get(), column)),
            checked_cast<size_t>(sqlite3_column_bytes(holder_.get(), column))};
}

bool SQLiteStatement::is_null(int column)
{
    return sqlite3_column_type(holder_.get(), column) == SQLITE_NULL;
}

void SQLiteStatement::prologue()
{
    if (!holder_.get())
    {
        sqlite3_stmt* stmt = nullptr;
        check_sqlite_call(
            db_.get(),
            sqlite3_prepare_v2(
                db_.get(), sql_.data(), checked_cast<int>(sql_.size()), &stmt, nullptr));
        holder_.reset(stmt);
    }
}

SQLiteDB::SQLiteDBWrapper::~SQLiteDBWrapper()
{
    if (db)
    {
        sqlite3_close(db);
    }
}

}    // namespace securefs
