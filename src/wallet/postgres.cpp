#include <wallet/postgres.h>

#include <chainparams.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <logging.h>
#include <sync.h>
#include <uint256.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <libpq-fe.h>

#include <optional>
#include <stdexcept>

namespace wallet {
namespace {

std::string ComputeWalletId(const std::string& path)
{
    CSHA256 hasher;
    hasher.Write(reinterpret_cast<const unsigned char*>(path.data()), path.size());
    uint256 digest;
    hasher.Finalize(digest.begin());
    // Use the first 16 hex chars for readability while keeping collisions unlikely.
    return HexStr(Span{digest.begin(), digest.begin() + 8});
}

const char* NonNullData(const DataStream& stream)
{
    return stream.empty() ? "" : stream.data();
}

} // namespace

PostgresCursor::PostgresCursor(PGresult* result) : m_result(result) {}

PostgresCursor::~PostgresCursor()
{
    if (m_result) {
        PQclear(m_result);
        m_result = nullptr;
    }
}

DatabaseCursor::Status PostgresCursor::Next(DataStream& key, DataStream& value)
{
    if (!m_result) return Status::FAIL;
    if (m_row >= PQntuples(m_result)) {
        return Status::DONE;
    }
    key.clear();
    value.clear();
    const int key_length = PQgetlength(m_result, m_row, 0);
    const char* key_ptr = PQgetvalue(m_result, m_row, 0);
    key.write(Span<const unsigned char>(reinterpret_cast<const unsigned char*>(key_ptr), key_length));

    const int value_length = PQgetlength(m_result, m_row, 1);
    const char* value_ptr = PQgetvalue(m_result, m_row, 1);
    value.write(Span<const unsigned char>(reinterpret_cast<const unsigned char*>(value_ptr), value_length));
    ++m_row;
    return Status::MORE;
}

PostgresBatch::PostgresBatch(PostgresDatabase& database) : m_database(database) {}

void PostgresBatch::Close()
{
    if (m_in_tx) {
        TxnAbort();
    }
}

std::unique_ptr<DatabaseCursor> PostgresBatch::MakeCursor(const std::string& sql, Span<const std::byte> prefix)
{
    PGresult* result = nullptr;
    if (prefix.empty()) {
        result = m_database.ExecParams(sql, 0, nullptr, nullptr, nullptr, 1);
    } else {
        std::string len_str = std::to_string(prefix.size());
        const char* values[2];
        int lengths[2];
        int formats[2];
        values[0] = len_str.c_str();
        lengths[0] = len_str.size();
        formats[0] = 0; // text
        values[1] = reinterpret_cast<const char*>(prefix.data());
        lengths[1] = prefix.size();
        formats[1] = 1; // binary
        result = m_database.ExecParams(sql, 2, values, lengths, formats, 1);
    }
    if (!result) return nullptr;
    if (PQresultStatus(result) != PGRES_TUPLES_OK) {
        LogPrintf("Postgres wallet cursor query failed: %s\n", PQresultErrorMessage(result));
        PQclear(result);
        return nullptr;
    }
    return std::make_unique<PostgresCursor>(result);
}

std::unique_ptr<DatabaseCursor> PostgresBatch::GetNewCursor()
{
    return MakeCursor(m_database.CursorSql(), {});
}

std::unique_ptr<DatabaseCursor> PostgresBatch::GetNewPrefixCursor(Span<const std::byte> prefix)
{
    return MakeCursor(m_database.PrefixCursorSql(), prefix);
}

bool PostgresBatch::TxnBegin()
{
    if (m_in_tx) return true;
    if (!m_database.ExecSimple("BEGIN")) return false;
    m_in_tx = true;
    return true;
}

bool PostgresBatch::TxnCommit()
{
    if (!m_in_tx) return true;
    if (!m_database.ExecSimple("COMMIT")) return false;
    m_in_tx = false;
    return true;
}

bool PostgresBatch::TxnAbort()
{
    if (!m_in_tx) return true;
    bool ok = m_database.ExecSimple("ROLLBACK");
    m_in_tx = false;
    return ok;
}

bool PostgresBatch::ExecWrite(const std::string& sql, DataStream& key, DataStream* value, bool expect_result) const
{
    const char* params[2];
    int lengths[2];
    int formats[2];
    params[0] = NonNullData(key);
    lengths[0] = key.size();
    formats[0] = 1;
    int param_count = 1;
    if (value != nullptr) {
        params[1] = NonNullData(*value);
        lengths[1] = value->size();
        formats[1] = 1;
        param_count = 2;
    }
    PGresult* res = m_database.ExecParams(sql, param_count, params, lengths, formats, expect_result ? 1 : 0);
    if (!res) return false;
    const auto status = PQresultStatus(res);
    const bool ok = status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK;
    if (!ok) {
        LogPrintf("Postgres wallet write failed: %s\n", PQresultErrorMessage(res));
    }
    PQclear(res);
    return ok;
}

bool PostgresBatch::ReadKey(DataStream&& key, DataStream& value)
{
    const char* params[1] = {NonNullData(key)};
    int lengths[1] = {static_cast<int>(key.size())};
    int formats[1] = {1};
    PGresult* res = m_database.ExecParams(m_database.ReadSql(), 1, params, lengths, formats, 1);
    if (!res) return false;
    const auto status = PQresultStatus(res);
    if (status != PGRES_TUPLES_OK) {
        LogPrintf("Postgres wallet read failed: %s\n", PQresultErrorMessage(res));
        PQclear(res);
        return false;
    }
    const bool found = PQntuples(res) == 1;
    if (found) {
        const int val_len = PQgetlength(res, 0, 0);
        const char* ptr = PQgetvalue(res, 0, 0);
        value.clear();
        value.write(Span<const unsigned char>(reinterpret_cast<const unsigned char*>(ptr), val_len));
    }
    PQclear(res);
    return found;
}

bool PostgresBatch::WriteKey(DataStream&& key, DataStream&& value, bool overwrite)
{
    DataStream local_key = key;
    DataStream local_value = value;
    return ExecWrite(m_database.InsertSql(overwrite), local_key, &local_value, false);
}

bool PostgresBatch::EraseKey(DataStream&& key)
{
    DataStream local_key = key;
    return ExecWrite(m_database.DeleteSql(), local_key, nullptr, false);
}

bool PostgresBatch::HasKey(DataStream&& key)
{
    DataStream dummy;
    return ReadKey(std::move(key), dummy);
}

bool PostgresBatch::ErasePrefix(Span<const std::byte> prefix)
{
    std::string len_str = std::to_string(prefix.size());
    const char* params[2];
    int lengths[2];
    int formats[2];
    params[0] = len_str.c_str();
    lengths[0] = len_str.size();
    formats[0] = 0;
    params[1] = reinterpret_cast<const char*>(prefix.data());
    lengths[1] = prefix.size();
    formats[1] = 1;
    PGresult* res = m_database.ExecParams(m_database.DeletePrefixSql(), 2, params, lengths, formats, 0);
    if (!res) return false;
    const auto status = PQresultStatus(res);
    const bool ok = status == PGRES_COMMAND_OK;
    if (!ok) {
        LogPrintf("Postgres wallet erase prefix failed: %s\n", PQresultErrorMessage(res));
    }
    PQclear(res);
    return ok;
}

PostgresDatabase::PostgresDatabase(const fs::path& wallet_dir,
                                   std::string wallet_display_name,
                                   const DatabaseOptions& options)
    : m_conninfo(options.postgres_conninfo.value_or("")),
      m_display_path(std::move(wallet_display_name)),
      m_wallet_id(ComputeWalletId(fs::PathToString(wallet_dir))),
      m_wallet_dir(wallet_dir)
{
}

PostgresDatabase::~PostgresDatabase()
{
    Close();
}

void PostgresDatabase::Verify(bilingual_str& error)
{
    // Validate schema version
    const std::string query = strprintf("SELECT value FROM %s WHERE name = $1", m_meta_table);
    const std::string version_key = "schema_version";
    const char* params[1] = {version_key.c_str()};
    int lengths[1] = {static_cast<int>(version_key.size())};
    int formats[1] = {0};
    PGresult* res = ExecParams(query, 1, params, lengths, formats, 0);
    if (!res) {
        throw std::runtime_error("Postgres wallet: unable to read schema version");
    }
    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        error = Untranslated(strprintf("Postgres wallet metadata query failed: %s", PQresultErrorMessage(res)));
        PQclear(res);
        throw std::runtime_error(error.original);
    }
    if (PQntuples(res) == 0) {
        PQclear(res);
        const char* insert_params[2];
        int insert_lengths[2];
        int insert_formats[2];
        insert_params[0] = version_key.c_str();
        insert_lengths[0] = version_key.size();
        insert_formats[0] = 0;
        const std::string version_value = std::to_string(WALLET_SCHEMA_VERSION);
        insert_params[1] = version_value.c_str();
        insert_lengths[1] = version_value.size();
        insert_formats[1] = 0;
        PGresult* insert_res = ExecParams(strprintf("INSERT INTO %s(name, value) VALUES($1, $2)", m_meta_table),
                                          2, insert_params, insert_lengths, insert_formats, 0);
        if (!insert_res || PQresultStatus(insert_res) != PGRES_COMMAND_OK) {
            error = Untranslated("Postgres wallet failed to initialize schema metadata");
            if (insert_res) PQclear(insert_res);
            throw std::runtime_error(error.original);
        }
        PQclear(insert_res);
    } else {
        const int stored_version = std::stoi(PQgetvalue(res, 0, 0));
        PQclear(res);
        if (stored_version != WALLET_SCHEMA_VERSION) {
            error = Untranslated(strprintf("Unsupported wallet schema version %d (expected %d)", stored_version, WALLET_SCHEMA_VERSION));
            throw std::runtime_error(error.original);
        }
    }

    const std::string network_key = "network_magic";
    params[0] = network_key.c_str();
    lengths[0] = network_key.size();
    res = ExecParams(query, 1, params, lengths, formats, 0);
    if (!res) {
        throw std::runtime_error("Postgres wallet: unable to read network metadata");
    }
    if (PQresultStatus(res) != PGRES_TUPLES_OK) {
        error = Untranslated(strprintf("Postgres wallet metadata query failed: %s", PQresultErrorMessage(res)));
        PQclear(res);
        throw std::runtime_error(error.original);
    }
    const uint32_t net_magic = ReadBE32(Params().MessageStart().data());
    if (PQntuples(res) == 0) {
        PQclear(res);
        const std::string net_value = std::to_string(net_magic);
        const char* insert_params[2] = {network_key.c_str(), net_value.c_str()};
        int insert_lengths[2] = {static_cast<int>(network_key.size()), static_cast<int>(net_value.size())};
        int insert_formats[2] = {0, 0};
        PGresult* insert_res = ExecParams(strprintf("INSERT INTO %s(name, value) VALUES($1, $2)", m_meta_table),
                                          2, insert_params, insert_lengths, insert_formats, 0);
        if (!insert_res || PQresultStatus(insert_res) != PGRES_COMMAND_OK) {
            error = Untranslated("Postgres wallet failed to initialize network metadata");
            if (insert_res) PQclear(insert_res);
            throw std::runtime_error(error.original);
        }
        PQclear(insert_res);
    } else {
        const uint32_t stored_magic = static_cast<uint32_t>(std::stoul(PQgetvalue(res, 0, 0)));
        PQclear(res);
        if (stored_magic != net_magic) {
            error = Untranslated("Postgres wallet data belongs to a different network");
            throw std::runtime_error(error.original);
        }
    }
}

void PostgresDatabase::EnsureSchema()
{
    const std::string main_sql = strprintf("CREATE TABLE IF NOT EXISTS %s (key BYTEA PRIMARY KEY, value BYTEA NOT NULL)", m_main_table);
    const std::string meta_sql = strprintf("CREATE TABLE IF NOT EXISTS %s (name TEXT PRIMARY KEY, value BIGINT NOT NULL)", m_meta_table);
    if (!ExecSimple(main_sql) || !ExecSimple(meta_sql)) {
        throw std::runtime_error("Postgres wallet: failed to ensure schema");
    }
    bilingual_str error;
    Verify(error);
}

bool PostgresDatabase::ExecSimple(const std::string& sql) const
{
    PGresult* res = PQexec(m_conn, sql.c_str());
    if (!res) return false;
    const auto status = PQresultStatus(res);
    const bool ok = status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK;
    if (!ok) {
        LogPrintf("Postgres wallet statement failed: %s\n", PQresultErrorMessage(res));
    }
    PQclear(res);
    return ok;
}

PGresult* PostgresDatabase::ExecParams(const std::string& sql,
                                       int n_params,
                                       const char* const* values,
                                       const int* lengths,
                                       const int* formats,
                                       int result_format) const
{
    return PQexecParams(m_conn, sql.c_str(), n_params, nullptr, values, lengths, formats, result_format);
}

void PostgresDatabase::InitializeSqlStatements()
{
    m_main_table = strprintf("wallet_main_%s", m_wallet_id);
    m_meta_table = strprintf("wallet_meta_%s", m_wallet_id);
    m_read_sql = strprintf("SELECT value FROM %s WHERE key = $1", m_main_table);
    m_insert_sql = strprintf("INSERT INTO %s(key, value) VALUES($1, $2)", m_main_table);
    m_overwrite_sql = strprintf("INSERT INTO %s(key, value) VALUES($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", m_main_table);
    m_delete_sql = strprintf("DELETE FROM %s WHERE key = $1", m_main_table);
    m_delete_prefix_sql = strprintf("DELETE FROM %s WHERE SUBSTRING(key FROM 1 FOR $1::int) = $2", m_main_table);
    m_cursor_sql = strprintf("SELECT key, value FROM %s", m_main_table);
    m_prefix_cursor_sql = strprintf("SELECT key, value FROM %s WHERE SUBSTRING(key FROM 1 FOR $1::int) = $2", m_main_table);
}

void PostgresDatabase::Open()
{
    if (m_conn) return;
    if (!m_wallet_dir.empty()) {
        TryCreateDirectories(m_wallet_dir);
    }
    InitializeSqlStatements();
    m_conn = PQconnectdb(m_conninfo.c_str());
    if (!m_conn || PQstatus(m_conn) != CONNECTION_OK) {
        const std::string err = m_conn ? PQerrorMessage(m_conn) : "Unknown connection error";
        Close();
        throw std::runtime_error(strprintf("Failed to connect to Postgres wallet backend: %s", err));
    }
    LogPrintf("Using libpq %s (server version %d) for wallet %s\n", PostgresLibraryVersion(), PQserverVersion(m_conn), m_display_path);
    EnsureSchema();
}

void PostgresDatabase::Close()
{
    if (m_conn) {
        PQfinish(m_conn);
        m_conn = nullptr;
    }
}

bool PostgresDatabase::Rewrite(const char* /*skip*/)
{
    return ExecSimple(strprintf("VACUUM (FULL, ANALYZE) %s", m_main_table));
}

bool PostgresDatabase::Backup(const std::string& /*dest*/) const
{
    LogPrintf("Postgres wallet backups are not handled via RPC. Please use pg_dump or database-native tooling instead.\n");
    return false;
}

std::unique_ptr<DatabaseBatch> PostgresDatabase::MakeBatch(bool /*flush_on_close*/)
{
    Open();
    return std::make_unique<PostgresBatch>(*this);
}

std::unique_ptr<PostgresDatabase> MakePostgresDatabase(const fs::path& path, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error)
{
    try {
        auto db = std::make_unique<PostgresDatabase>(path, fs::PathToString(path), options);
        db->Open();
        status = DatabaseStatus::SUCCESS;
        return db;
    } catch (const std::runtime_error& e) {
        error = Untranslated(e.what());
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
}

std::string PostgresLibraryVersion()
{
    return strprintf("%d", PQlibVersion());
}

} // namespace wallet
