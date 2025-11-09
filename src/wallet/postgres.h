#ifndef SYSCOIN_WALLET_POSTGRES_H
#define SYSCOIN_WALLET_POSTGRES_H

#include <wallet/db.h>
#include <wallet/db_constants.h>

#include <cassert>
#include <memory>
#include <string>
#include <vector>

struct PGconn;
struct PGresult;

namespace wallet {

class PostgresDatabase;

class PostgresCursor : public DatabaseCursor
{
public:
    explicit PostgresCursor(PGresult* result);
    ~PostgresCursor() override;

    Status Next(DataStream& key, DataStream& value) override;

private:
    PGresult* m_result{nullptr};
    int m_row{0};
};

class PostgresBatch : public DatabaseBatch
{
public:
    explicit PostgresBatch(PostgresDatabase& database);
    ~PostgresBatch() override { Close(); }

    void Flush() override {}
    void Close() override;

    std::unique_ptr<DatabaseCursor> GetNewCursor() override;
    std::unique_ptr<DatabaseCursor> GetNewPrefixCursor(Span<const std::byte> prefix) override;
    bool TxnBegin() override;
    bool TxnCommit() override;
    bool TxnAbort() override;

private:
    bool ReadKey(DataStream&& key, DataStream& value) override;
    bool WriteKey(DataStream&& key, DataStream&& value, bool overwrite = true) override;
    bool EraseKey(DataStream&& key) override;
    bool HasKey(DataStream&& key) override;
    bool ErasePrefix(Span<const std::byte> prefix) override;

    PostgresDatabase& m_database;
    bool m_in_tx{false};

    bool ExecWrite(const std::string& sql, DataStream& key, DataStream* value, bool expect_result) const;
    std::unique_ptr<DatabaseCursor> MakeCursor(const std::string& sql, Span<const std::byte> prefix);
};

class PostgresDatabase : public WalletDatabase
{
public:
    PostgresDatabase(const fs::path& wallet_dir, std::string wallet_display_name, const DatabaseOptions& options);
    ~PostgresDatabase() override;

    void Open() override;
    void Close() override;

    void AddRef() override { assert(false); }
    void RemoveRef() override { assert(false); }

    bool Rewrite(const char* skip = nullptr) override;
    bool Backup(const std::string& dest) const override;
    void Flush() override {}
    bool PeriodicFlush() override { return false; }
    void ReloadDbEnv() override {}
    void IncrementUpdateCounter() override { ++nUpdateCounter; }

    std::string Filename() override { return m_display_path; }
    std::string Format() override { return "postgres"; }

    std::unique_ptr<DatabaseBatch> MakeBatch(bool flush_on_close = true) override;

    PGconn* Connection() const { return m_conn; }
    const std::string& MainTable() const { return m_main_table; }
    const std::string& DeletePrefixSql() const { return m_delete_prefix_sql; }
    const std::string& InsertSql(bool overwrite) const { return overwrite ? m_overwrite_sql : m_insert_sql; }
    const std::string& ReadSql() const { return m_read_sql; }
    const std::string& DeleteSql() const { return m_delete_sql; }
    const std::string& CursorSql() const { return m_cursor_sql; }
    const std::string& PrefixCursorSql() const { return m_prefix_cursor_sql; }
    bool ExecSimple(const std::string& sql) const;
    PGresult* ExecParams(const std::string& sql,
                         int n_params,
                         const char* const* values,
                         const int* lengths,
                         const int* formats,
                         int result_format) const;

    const std::string& WalletId() const { return m_wallet_id; }

private:
    void EnsureSchema();
    void InitializeSqlStatements();
    void Verify(bilingual_str& error);

    PGconn* m_conn{nullptr};
    const std::string m_conninfo;
    const std::string m_display_path;
    const std::string m_wallet_id;
    const fs::path m_wallet_dir;

    std::string m_main_table;
    std::string m_meta_table;
    std::string m_read_sql;
    std::string m_insert_sql;
    std::string m_overwrite_sql;
    std::string m_delete_sql;
    std::string m_delete_prefix_sql;
    std::string m_cursor_sql;
    std::string m_prefix_cursor_sql;
};

std::unique_ptr<PostgresDatabase> MakePostgresDatabase(const fs::path& path, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error);

std::string PostgresLibraryVersion();

} // namespace wallet

#endif // SYSCOIN_WALLET_POSTGRES_H
