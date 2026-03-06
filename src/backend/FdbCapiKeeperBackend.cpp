#include "backend/FdbCapiKeeperBackend.h"

#if FDBKEEPER_HAS_FDB_C_API

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <set>
#include <unordered_map>
#include <vector>

namespace
{
constexpr char kNodeFormatV1 = '\x01';
constexpr char kNodeFormatV2 = '\x02';
constexpr char kNodeFormatV3 = '\x03';
constexpr char kNodeFormatV4 = '\x04';

void appendU64(std::string & out, uint64_t v)
{
    for (int i = 7; i >= 0; --i)
        out.push_back(static_cast<char>((v >> (i * 8)) & 0xFFU));
}

uint64_t readU64(const char * p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | static_cast<uint64_t>(static_cast<unsigned char>(p[i]));
    return v;
}

void appendU32(std::string & out, uint32_t v)
{
    for (int i = 3; i >= 0; --i)
        out.push_back(static_cast<char>((v >> (i * 8)) & 0xFFU));
}

uint32_t readU32(const char * p)
{
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i)
        v = (v << 8) | static_cast<uint32_t>(static_cast<unsigned char>(p[i]));
    return v;
}

int64_t nowMs()
{
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::string encodeNodeValue(bool is_ephemeral, int64_t owner_session_id, int32_t version, const std::string & data, const zk::Stat * stat = nullptr)
{
    std::string out;
    if (stat)
    {
        out.reserve(data.size() + 66);
        out.push_back(kNodeFormatV4);
        out.push_back(is_ephemeral ? '\x01' : '\x00');
        appendU64(out, static_cast<uint64_t>(owner_session_id));
        appendU32(out, static_cast<uint32_t>(version));
        appendU64(out, static_cast<uint64_t>(stat->ctime));
        appendU64(out, static_cast<uint64_t>(stat->mtime));
        appendU64(out, static_cast<uint64_t>(stat->czxid));
        appendU64(out, static_cast<uint64_t>(stat->mzxid));
        appendU32(out, static_cast<uint32_t>(stat->cversion));
        appendU32(out, static_cast<uint32_t>(stat->aversion));
        appendU32(out, static_cast<uint32_t>(stat->numChildren));
        appendU64(out, static_cast<uint64_t>(stat->pzxid));
        out.append(data);
        return out;
    }
    out.reserve(data.size() + 14);
    out.push_back(kNodeFormatV3);
    out.push_back(is_ephemeral ? '\x01' : '\x00');
    appendU64(out, static_cast<uint64_t>(owner_session_id));
    appendU32(out, static_cast<uint32_t>(version));
    out.append(data);
    return out;
}

void decodeNodeValue(
    const std::string & raw,
    bool & is_ephemeral,
    int64_t & owner_session_id,
    int32_t & version,
    std::string & data,
    zk::Stat * stat = nullptr)
{
    if (raw.size() >= 66 && raw[0] == kNodeFormatV4)
    {
        is_ephemeral = raw[1] != 0;
        owner_session_id = static_cast<int64_t>(readU64(raw.data() + 2));
        version = static_cast<int32_t>(readU32(raw.data() + 10));
        if (stat)
        {
            stat->ctime = static_cast<int64_t>(readU64(raw.data() + 14));
            stat->mtime = static_cast<int64_t>(readU64(raw.data() + 22));
            stat->czxid = static_cast<int64_t>(readU64(raw.data() + 30));
            stat->mzxid = static_cast<int64_t>(readU64(raw.data() + 38));
            stat->cversion = static_cast<int32_t>(readU32(raw.data() + 46));
            stat->aversion = static_cast<int32_t>(readU32(raw.data() + 50));
            stat->numChildren = static_cast<int32_t>(readU32(raw.data() + 54));
            stat->pzxid = static_cast<int64_t>(readU64(raw.data() + 58));
            stat->version = version;
            stat->ephemeralOwner = is_ephemeral ? owner_session_id : 0;
        }
        data.assign(raw.data() + 66, raw.size() - 66);
        if (stat)
            stat->dataLength = static_cast<int32_t>(data.size());
        return;
    }

    if (raw.size() >= 14 && raw[0] == kNodeFormatV3)
    {
        is_ephemeral = raw[1] != 0;
        owner_session_id = static_cast<int64_t>(readU64(raw.data() + 2));
        version = static_cast<int32_t>(readU32(raw.data() + 10));
        data.assign(raw.data() + 14, raw.size() - 14);
        if (stat)
        {
            stat->version = version;
            stat->dataLength = static_cast<int32_t>(data.size());
            stat->ephemeralOwner = is_ephemeral ? owner_session_id : 0;
        }
        return;
    }

    if (raw.size() >= 10 && raw[0] == kNodeFormatV2)
    {
        is_ephemeral = raw[1] != 0;
        owner_session_id = static_cast<int64_t>(readU64(raw.data() + 2));
        version = 0;
        data.assign(raw.data() + 10, raw.size() - 10);
        if (stat)
        {
            stat->version = version;
            stat->dataLength = static_cast<int32_t>(data.size());
            stat->ephemeralOwner = is_ephemeral ? owner_session_id : 0;
        }
        return;
    }

    if (raw.size() >= 2 && raw[0] == kNodeFormatV1)
    {
        is_ephemeral = raw[1] != 0;
        owner_session_id = is_ephemeral ? 1 : 0;
        version = 0;
        data.assign(raw.data() + 2, raw.size() - 2);
        if (stat)
        {
            stat->version = version;
            stat->dataLength = static_cast<int32_t>(data.size());
            stat->ephemeralOwner = is_ephemeral ? owner_session_id : 0;
        }
        return;
    }

    // Backward-compatible fallback for old plain-value layout.
    is_ephemeral = false;
    owner_session_id = 0;
    version = 0;
    data = raw;

    if (stat)
    {
        stat->version = version;
        stat->dataLength = static_cast<int32_t>(data.size());
        stat->ephemeralOwner = is_ephemeral ? owner_session_id : 0;
    }
}

std::string rangeEndForPrefix(std::string prefix)
{
    prefix.push_back(static_cast<char>(0xFF));
    return prefix;
}

std::string parentPath(const std::string & path)
{
    if (path == "/")
        return "/";
    const auto pos = path.find_last_of('/');
    if (pos == 0)
        return "/";
    return path.substr(0, pos);
}

std::string keyForMeta(const std::string & prefix, const std::string & key)
{
    return prefix + "__meta__/" + key;
}

fdb_error_t waitFutureError(FDBFuture * f)
{
    if (!f)
        return 1;
    const auto wait_err = fdb_future_block_until_ready(f);
    if (wait_err != 0)
        return wait_err;
    return fdb_future_get_error(f);
}
} // namespace

namespace zk
{

FdbCapiKeeperBackend::FdbCapiKeeperBackend(std::string cluster_file_) : cluster_file(std::move(cluster_file_))
{
    if (cluster_file.empty())
    {
        if (const char * env_cluster = std::getenv("FDB_CLUSTER_FILE"))
            cluster_file = env_cluster;
    }
    if (const char * env_prefix = std::getenv("FDBKEEPER_KEY_PREFIX"))
    {
        key_prefix = env_prefix;
        if (key_prefix.empty())
            key_prefix = "fdbkeeper-service/";
        else if (key_prefix.back() != '/')
            key_prefix.push_back('/');
    }
    if (const char * env_timeout = std::getenv("FDBKEEPER_FDB_TIMEOUT_MS"))
    {
        long long parsed = std::atoll(env_timeout);
        if (parsed > 0 && parsed <= std::numeric_limits<int64_t>::max())
            transaction_timeout_ms = static_cast<int64_t>(parsed);
    }
    if (const char * env_retry = std::getenv("FDBKEEPER_FDB_RETRY_LIMIT"))
    {
        long long parsed = std::atoll(env_retry);
        if (parsed >= 0 && parsed <= std::numeric_limits<int64_t>::max())
            transaction_retry_limit = static_cast<int64_t>(parsed);
    }
}

FdbCapiKeeperBackend::~FdbCapiKeeperBackend()
{
    std::unique_ptr<std::thread> thread_to_join;
    {
        std::lock_guard lock(mutex);
        if (atomic_tr)
        {
            fdb_transaction_destroy(atomic_tr);
            atomic_tr = nullptr;
        }
        if (db)
        {
            fdb_database_destroy(db);
            db = nullptr;
        }
        if (network_started)
        {
            (void)fdb_stop_network();
            network_started = false;
        }
        thread_to_join = std::move(network_thread);
    }

    if (thread_to_join && thread_to_join->joinable())
        thread_to_join->join();
}

std::string FdbCapiKeeperBackend::keyForPath(const std::string & prefix, const std::string & path)
{
    if (path == "/")
        return prefix + "root";
    return prefix + path;
}

bool FdbCapiKeeperBackend::validPath(const std::string & path)
{
    if (path.empty() || path[0] != '/')
        return false;
    if (path.size() == 1)
        return true;
    if (path.back() == '/')
        return false;

    for (char ch : path)
    {
        if (ch == '\0')
            return false;
    }

    size_t start = 1;
    while (start < path.size())
    {
        size_t end = path.find('/', start);
        if (end == std::string::npos)
            end = path.size();

        const size_t len = end - start;
        if (len == 0)
            return false;
        if (len == 1 && path[start] == '.')
            return false;
        if (len == 2 && path[start] == '.' && path[start + 1] == '.')
            return false;

        start = end + 1;
    }

    return true;
}

Error FdbCapiKeeperBackend::toError(fdb_error_t e)
{
    if (e == 0)
        return Error::ZOK;
    return Error::ZSYSTEMERROR;
}

bool FdbCapiKeeperBackend::waitFutureOk(FDBFuture * f, Error & out_error)
{
    if (!f)
    {
        out_error = Error::ZSYSTEMERROR;
        return false;
    }

    const auto wait_err = fdb_future_block_until_ready(f);
    if (wait_err != 0)
    {
        out_error = toError(wait_err);
        return false;
    }
    const auto err = fdb_future_get_error(f);
    out_error = toError(err);
    return err == 0;
}

Error FdbCapiKeeperBackend::initIfNeeded()
{
    if (db)
        return Error::ZOK;

    if (!network_started)
    {
        if (fdb_select_api_version(FDB_API_VERSION) != 0)
            return Error::ZSYSTEMERROR;
        if (fdb_setup_network() != 0)
            return Error::ZSYSTEMERROR;

        network_thread = std::make_unique<std::thread>([]
                                                       { (void)fdb_run_network(); });
        network_started = true;
    }

    if (fdb_create_database(cluster_file.empty() ? nullptr : cluster_file.c_str(), &db) != 0)
    {
        if (network_started)
        {
            (void)fdb_stop_network();
            network_started = false;
        }
        if (network_thread && network_thread->joinable())
            network_thread->join();
        network_thread.reset();
        return Error::ZSYSTEMERROR;
    }

    // Ensure root node exists for ZooKeeper-like parent checks.
    bool root_present = false;
    std::string root_value;
    Error re = readValue(keyForPath(key_prefix, "/"), root_present, root_value);
    if (re != Error::ZOK)
        return re;
    if (!root_present)
    {
        zk::Stat root_stat;
        root_stat.ctime = nowMs();
        root_stat.mtime = root_stat.ctime;
        root_stat.czxid = 1;
        root_stat.mzxid = 1;
        root_stat.pzxid = 1;
        root_stat.version = 0;
        root_stat.cversion = 0;
        root_stat.aversion = 0;
        root_stat.numChildren = 0;
        root_stat.dataLength = 0;
        root_stat.ephemeralOwner = 0;
        re = writeValue(keyForPath(key_prefix, "/"), encodeNodeValue(false, 0, 0, "", &root_stat));
        if (re != Error::ZOK)
            return re;
        (void)writeValue(keyForMeta(key_prefix, "sys:stat:zxid"), "1");
    }
    else
    {
        bool root_ephemeral = false;
        int64_t root_owner = 0;
        int32_t root_version = 0;
        std::string root_data;
        zk::Stat root_stat;
        decodeNodeValue(root_value, root_ephemeral, root_owner, root_version, root_data, &root_stat);
        if (root_stat.ctime == 0 || root_stat.czxid == 0)
        {
            root_stat.ctime = nowMs();
            root_stat.mtime = root_stat.ctime;
            root_stat.czxid = 1;
            root_stat.mzxid = 1;
            root_stat.pzxid = 1;
            root_stat.version = root_version;
            root_stat.dataLength = static_cast<int32_t>(root_data.size());
            root_stat.ephemeralOwner = 0;
            re = writeValue(keyForPath(key_prefix, "/"), encodeNodeValue(false, 0, root_version, root_data, &root_stat));
            if (re != Error::ZOK)
                return re;
        }
        bool zx_present = false;
        std::string zx_raw;
        re = readValue(keyForMeta(key_prefix, "sys:stat:zxid"), zx_present, zx_raw);
        if (re != Error::ZOK)
            return re;
        if (!zx_present)
            (void)writeValue(keyForMeta(key_prefix, "sys:stat:zxid"), "1");
    }

    return Error::ZOK;
}

void FdbCapiKeeperBackend::applyTransactionOptions(FDBTransaction * tr) const
{
    if (!tr)
        return;
    const int64_t timeout = transaction_timeout_ms;
    const int64_t retry_limit = transaction_retry_limit;
    (void)fdb_transaction_set_option(
        tr,
        FDB_TR_OPTION_TIMEOUT,
        reinterpret_cast<const uint8_t *>(&timeout),
        static_cast<int>(sizeof(timeout)));
    (void)fdb_transaction_set_option(
        tr,
        FDB_TR_OPTION_RETRY_LIMIT,
        reinterpret_cast<const uint8_t *>(&retry_limit),
        static_cast<int>(sizeof(retry_limit)));
}

Error FdbCapiKeeperBackend::readValue(const std::string & key, bool & present, std::string & value)
{
    if (atomic_tr)
        return readValueInTransaction(atomic_tr, key, present, value);

    FDBTransaction * tr = nullptr;
    if (fdb_database_create_transaction(db, &tr) != 0)
        return Error::ZSYSTEMERROR;
    applyTransactionOptions(tr);

    Error wait_error = Error::ZOK;
    FDBFuture * f = fdb_transaction_get(tr, reinterpret_cast<const uint8_t *>(key.data()), static_cast<int>(key.size()), 0);
    if (!waitFutureOk(f, wait_error))
    {
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        return wait_error;
    }

    fdb_bool_t exists = 0;
    const uint8_t * ptr = nullptr;
    int len = 0;
    if (fdb_future_get_value(f, &exists, &ptr, &len) != 0)
    {
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        return Error::ZSYSTEMERROR;
    }

    present = exists;
    if (present)
        value.assign(reinterpret_cast<const char *>(ptr), static_cast<size_t>(len));

    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);
    return Error::ZOK;
}

Error FdbCapiKeeperBackend::writeValue(const std::string & key, const std::string & value)
{
    if (atomic_tr)
    {
        fdb_transaction_set(
            atomic_tr,
            reinterpret_cast<const uint8_t *>(key.data()), static_cast<int>(key.size()),
            reinterpret_cast<const uint8_t *>(value.data()), static_cast<int>(value.size()));
        return Error::ZOK;
    }

    FDBTransaction * tr = nullptr;
    if (fdb_database_create_transaction(db, &tr) != 0)
        return Error::ZSYSTEMERROR;
    applyTransactionOptions(tr);

    fdb_transaction_set(
        tr,
        reinterpret_cast<const uint8_t *>(key.data()), static_cast<int>(key.size()),
        reinterpret_cast<const uint8_t *>(value.data()), static_cast<int>(value.size()));

    Error wait_error = Error::ZOK;
    FDBFuture * f = fdb_transaction_commit(tr);
    const bool ok = waitFutureOk(f, wait_error);
    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);
    return ok ? Error::ZOK : wait_error;
}

Error FdbCapiKeeperBackend::clearValue(const std::string & key)
{
    if (atomic_tr)
    {
        fdb_transaction_clear(atomic_tr, reinterpret_cast<const uint8_t *>(key.data()), static_cast<int>(key.size()));
        return Error::ZOK;
    }

    FDBTransaction * tr = nullptr;
    if (fdb_database_create_transaction(db, &tr) != 0)
        return Error::ZSYSTEMERROR;
    applyTransactionOptions(tr);

    fdb_transaction_clear(tr, reinterpret_cast<const uint8_t *>(key.data()), static_cast<int>(key.size()));

    Error wait_error = Error::ZOK;
    FDBFuture * f = fdb_transaction_commit(tr);
    const bool ok = waitFutureOk(f, wait_error);
    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);
    return ok ? Error::ZOK : wait_error;
}

Error FdbCapiKeeperBackend::readAllByPrefix(const std::string & prefix, std::unordered_map<std::string, std::string> & out)
{
    out.clear();

    if (atomic_tr)
    {
        std::vector<std::pair<std::string, std::string>> rows;
        const Error e = getRangeInTransaction(atomic_tr, prefix, rangeEndForPrefix(prefix), 0, rows);
        if (e != Error::ZOK)
            return e;
        out.reserve(rows.size());
        for (auto & kv : rows)
            out.emplace(std::move(kv.first), std::move(kv.second));
        return Error::ZOK;
    }

    FDBTransaction * tr = nullptr;
    if (fdb_database_create_transaction(db, &tr) != 0)
        return Error::ZSYSTEMERROR;
    applyTransactionOptions(tr);

    const std::string end = rangeEndForPrefix(prefix);
    Error wait_error = Error::ZOK;
    FDBFuture * f = fdb_transaction_get_range(
        tr,
        reinterpret_cast<const uint8_t *>(prefix.data()), static_cast<int>(prefix.size()), 0, 1,
        reinterpret_cast<const uint8_t *>(end.data()), static_cast<int>(end.size()), 0, 1,
        0, 0, FDB_STREAMING_MODE_WANT_ALL, 1, 1, 0);
    if (!waitFutureOk(f, wait_error))
    {
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        return wait_error;
    }

    const FDBKeyValue * kvs = nullptr;
    int count = 0;
    fdb_bool_t more = 0;
    if (fdb_future_get_keyvalue_array(f, &kvs, &count, &more) != 0)
    {
        (void)more;
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        return Error::ZSYSTEMERROR;
    }

    out.reserve(static_cast<size_t>(count));
    for (int i = 0; i < count; ++i)
    {
        const auto & kv = kvs[i];
        std::string key(reinterpret_cast<const char *>(kv.key), static_cast<size_t>(kv.key_length));
        std::string value(reinterpret_cast<const char *>(kv.value), static_cast<size_t>(kv.value_length));
        out.emplace(std::move(key), std::move(value));
    }

    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);
    return Error::ZOK;
}

Error FdbCapiKeeperBackend::runTransactionWithRetry(const std::function<Error(FDBTransaction *)> & body)
{
    if (atomic_tr)
        return body(atomic_tr);

    FDBTransaction * tr = nullptr;
    if (fdb_database_create_transaction(db, &tr) != 0)
        return Error::ZSYSTEMERROR;
    applyTransactionOptions(tr);

    for (;;)
    {
        const Error body_error = body(tr);
        if (body_error != Error::ZOK)
        {
            fdb_transaction_destroy(tr);
            return body_error;
        }

        FDBFuture * commit_future = fdb_transaction_commit(tr);
        const fdb_error_t commit_err = waitFutureError(commit_future);
        fdb_future_destroy(commit_future);
        if (commit_err == 0)
        {
            fdb_transaction_destroy(tr);
            return Error::ZOK;
        }

        FDBFuture * retry_future = fdb_transaction_on_error(tr, commit_err);
        const fdb_error_t retry_err = waitFutureError(retry_future);
        fdb_future_destroy(retry_future);
        if (retry_err != 0)
        {
            fdb_transaction_destroy(tr);
            return toError(commit_err);
        }
    }
}

Error FdbCapiKeeperBackend::readValueInTransaction(FDBTransaction * tr, const std::string & key, bool & present, std::string & value)
{
    if (!tr)
        return Error::ZSYSTEMERROR;

    FDBFuture * f = fdb_transaction_get(tr, reinterpret_cast<const uint8_t *>(key.data()), static_cast<int>(key.size()), 0);
    const fdb_error_t read_err = waitFutureError(f);
    if (read_err != 0)
    {
        fdb_future_destroy(f);
        return toError(read_err);
    }

    fdb_bool_t exists = 0;
    const uint8_t * ptr = nullptr;
    int len = 0;
    if (fdb_future_get_value(f, &exists, &ptr, &len) != 0)
    {
        fdb_future_destroy(f);
        return Error::ZSYSTEMERROR;
    }

    present = exists;
    value.clear();
    if (present)
        value.assign(reinterpret_cast<const char *>(ptr), static_cast<size_t>(len));
    fdb_future_destroy(f);
    return Error::ZOK;
}

Error FdbCapiKeeperBackend::getRangeInTransaction(
    FDBTransaction * tr,
    const std::string & begin,
    const std::string & end,
    int limit,
    std::vector<std::pair<std::string, std::string>> & out)
{
    if (!tr)
        return Error::ZSYSTEMERROR;

    FDBFuture * f = fdb_transaction_get_range(
        tr,
        reinterpret_cast<const uint8_t *>(begin.data()), static_cast<int>(begin.size()), 0, 1,
        reinterpret_cast<const uint8_t *>(end.data()), static_cast<int>(end.size()), 0, 1,
        limit, 0, FDB_STREAMING_MODE_WANT_ALL, 1, 1, 0);
    const fdb_error_t range_err = waitFutureError(f);
    if (range_err != 0)
    {
        fdb_future_destroy(f);
        return toError(range_err);
    }

    const FDBKeyValue * kvs = nullptr;
    int count = 0;
    fdb_bool_t more = 0;
    if (fdb_future_get_keyvalue_array(f, &kvs, &count, &more) != 0)
    {
        fdb_future_destroy(f);
        return Error::ZSYSTEMERROR;
    }
    (void)more;

    out.clear();
    out.reserve(static_cast<size_t>(count));
    for (int i = 0; i < count; ++i)
    {
        const auto & kv = kvs[i];
        out.emplace_back(
            std::string(reinterpret_cast<const char *>(kv.key), static_cast<size_t>(kv.key_length)),
            std::string(reinterpret_cast<const char *>(kv.value), static_cast<size_t>(kv.value_length)));
    }

    fdb_future_destroy(f);
    return Error::ZOK;
}

Error FdbCapiKeeperBackend::bumpZxidInTransaction(FDBTransaction * tr, int64_t & next_zxid)
{
    const std::string zxid_key = keyForMeta(key_prefix, "sys:stat:zxid");
    bool zx_present = false;
    std::string zx_raw;
    Error e = readValueInTransaction(tr, zxid_key, zx_present, zx_raw);
    if (e != Error::ZOK)
        return e;

    int64_t cur = 1;
    if (zx_present)
    {
        try
        {
            cur = std::stoll(zx_raw);
        }
        catch (...)
        {
            cur = 1;
        }
    }
    next_zxid = cur + 1;
    const std::string raw = std::to_string(next_zxid);
    fdb_transaction_set(
        tr,
        reinterpret_cast<const uint8_t *>(zxid_key.data()),
        static_cast<int>(zxid_key.size()),
        reinterpret_cast<const uint8_t *>(raw.data()),
        static_cast<int>(raw.size()));
    return Error::ZOK;
}

bool FdbCapiKeeperBackend::beginAtomic()
{
    std::lock_guard lock(mutex);
    if (initIfNeeded() != Error::ZOK)
        return false;
    if (atomic_tr)
        return false;
    if (fdb_database_create_transaction(db, &atomic_tr) != 0)
    {
        atomic_tr = nullptr;
        return false;
    }
    applyTransactionOptions(atomic_tr);
    return true;
}

bool FdbCapiKeeperBackend::commitAtomic()
{
    std::lock_guard lock(mutex);
    if (!atomic_tr)
        return false;
    FDBFuture * f = fdb_transaction_commit(atomic_tr);
    const fdb_error_t err = waitFutureError(f);
    if (err != 0 && std::getenv("FDBKEEPER_DEBUG_ERRORS"))
        std::cerr << "[fdb] commitAtomic err=" << err << " msg=" << fdb_get_error(err) << "\n";
    fdb_future_destroy(f);
    fdb_transaction_destroy(atomic_tr);
    atomic_tr = nullptr;
    return err == 0;
}

bool FdbCapiKeeperBackend::rollbackAtomic()
{
    std::lock_guard lock(mutex);
    if (!atomic_tr)
        return false;
    fdb_transaction_destroy(atomic_tr);
    atomic_tr = nullptr;
    return true;
}

CreateResult FdbCapiKeeperBackend::create(
    const std::string & path,
    const std::string & data,
    bool is_ephemeral,
    bool is_sequential,
    bool ignore_exists,
    int64_t session_id)
{
    std::lock_guard lock(mutex);
    CreateResult out;

    if (!validPath(path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }
    if (data.size() > static_cast<size_t>(kMaxNodeDataSize))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;
    std::string created_path;
    out.error = runTransactionWithRetry([&](FDBTransaction * tr) -> Error
    {
        std::string path_to_create = path;
        if (path != "/")
        {
            const std::string parent = parentPath(path);
            bool parent_present = false;
            std::string parent_raw;
            Error e = readValueInTransaction(tr, keyForPath(key_prefix, parent), parent_present, parent_raw);
            if (e != Error::ZOK)
                return e;
            if (!parent_present)
                return Error::ZNONODE;

            bool parent_ephemeral = false;
            int64_t parent_owner = 0;
            int32_t parent_version = 0;
            std::string parent_data;
            decodeNodeValue(parent_raw, parent_ephemeral, parent_owner, parent_version, parent_data);
            (void)parent_owner;
            (void)parent_version;
            (void)parent_data;
            if (parent_ephemeral)
                return Error::ZNOCHILDRENFOREPHEMERALS;
        }

        if (is_sequential && path_to_create != "/")
        {
            const std::string seq_key = keyForMeta(key_prefix, "sys:seq:" + parentPath(path_to_create));
            bool seq_present = false;
            std::string seq_raw;
            Error e = readValueInTransaction(tr, seq_key, seq_present, seq_raw);
            if (e != Error::ZOK)
                return e;

            uint32_t seq = 0;
            if (seq_present)
            {
                try
                {
                    seq = static_cast<uint32_t>(std::stoul(seq_raw));
                }
                catch (...)
                {
                    seq = 0;
                }
            }

            char buf[16];
            std::snprintf(buf, sizeof(buf), "%010u", seq);
            path_to_create += buf;
            const std::string next_seq = std::to_string(static_cast<uint64_t>(seq) + 1);
            fdb_transaction_set(
                tr,
                reinterpret_cast<const uint8_t *>(seq_key.data()),
                static_cast<int>(seq_key.size()),
                reinterpret_cast<const uint8_t *>(next_seq.data()),
                static_cast<int>(next_seq.size()));
        }

        const std::string key = keyForPath(key_prefix, path_to_create);
        bool present = false;
        std::string old;
        Error e = readValueInTransaction(tr, key, present, old);
        if (e != Error::ZOK)
            return e;
        if (present && !ignore_exists)
            return Error::ZNODEEXISTS;
        if (present && ignore_exists)
        {
            created_path = path_to_create;
            return Error::ZOK;
        }

        int64_t zx = 0;
        e = bumpZxidInTransaction(tr, zx);
        if (e != Error::ZOK)
            return e;

        zk::Stat node_stat;
        node_stat.ctime = nowMs();
        node_stat.mtime = node_stat.ctime;
        node_stat.czxid = zx;
        node_stat.mzxid = zx;
        node_stat.pzxid = zx;
        node_stat.version = 0;
        node_stat.cversion = 0;
        node_stat.aversion = 0;
        node_stat.numChildren = 0;
        node_stat.dataLength = static_cast<int32_t>(data.size());
        node_stat.ephemeralOwner = is_ephemeral ? session_id : 0;

        const std::string node_raw = encodeNodeValue(is_ephemeral, is_ephemeral ? session_id : 0, 0, data, &node_stat);
        fdb_transaction_set(
            tr,
            reinterpret_cast<const uint8_t *>(key.data()),
            static_cast<int>(key.size()),
            reinterpret_cast<const uint8_t *>(node_raw.data()),
            static_cast<int>(node_raw.size()));

        if (path_to_create != "/")
        {
            const std::string parent = parentPath(path_to_create);
            bool parent_present = false;
            std::string parent_raw;
            e = readValueInTransaction(tr, keyForPath(key_prefix, parent), parent_present, parent_raw);
            if (e != Error::ZOK)
                return e;
            if (!parent_present)
                return Error::ZNONODE;

            bool parent_ephemeral = false;
            int64_t parent_owner = 0;
            int32_t parent_version = 0;
            std::string parent_data;
            zk::Stat parent_stat;
            decodeNodeValue(parent_raw, parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat);
            parent_stat.cversion += 1;
            parent_stat.numChildren += 1;
            parent_stat.pzxid = zx;
            parent_stat.dataLength = static_cast<int32_t>(parent_data.size());
            parent_stat.version = parent_version;
            parent_stat.ephemeralOwner = parent_ephemeral ? parent_owner : 0;

            const std::string parent_key = keyForPath(key_prefix, parent);
            const std::string parent_new_raw = encodeNodeValue(parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat);
            fdb_transaction_set(
                tr,
                reinterpret_cast<const uint8_t *>(parent_key.data()),
                static_cast<int>(parent_key.size()),
                reinterpret_cast<const uint8_t *>(parent_new_raw.data()),
                static_cast<int>(parent_new_raw.size()));
        }

        created_path = path_to_create;
        return Error::ZOK;
    });

    if (out.error == Error::ZOK)
        out.path_created = created_path;
    return out;
}

RemoveResult FdbCapiKeeperBackend::remove(const std::string & path, int32_t version)
{
    std::lock_guard lock(mutex);
    RemoveResult out;
    if (!validPath(path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }
    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;
    out.error = runTransactionWithRetry([&](FDBTransaction * tr) -> Error
    {
        const std::string key = keyForPath(key_prefix, path);
        bool present = false;
        std::string old;
        Error e = readValueInTransaction(tr, key, present, old);
        if (e != Error::ZOK)
            return e;
        if (!present)
            return Error::ZNONODE;

        bool is_ephemeral = false;
        int64_t owner_session_id = 0;
        int32_t cur_version = 0;
        std::string node_data;
        decodeNodeValue(old, is_ephemeral, owner_session_id, cur_version, node_data);
        (void)is_ephemeral;
        (void)owner_session_id;
        (void)node_data;
        if (version >= 0 && cur_version != version)
            return Error::ZBADVERSION;

        const std::string scan_prefix = (path == "/") ? (key_prefix + "/") : (key_prefix + path + "/");
        const std::string scan_end = rangeEndForPrefix(scan_prefix);
        std::vector<std::pair<std::string, std::string>> children;
        e = getRangeInTransaction(tr, scan_prefix, scan_end, 1, children);
        if (e != Error::ZOK)
            return e;
        if (!children.empty())
            return Error::ZNOTEMPTY;

        int64_t zx = 0;
        e = bumpZxidInTransaction(tr, zx);
        if (e != Error::ZOK)
            return e;

        fdb_transaction_clear(tr, reinterpret_cast<const uint8_t *>(key.data()), static_cast<int>(key.size()));

        const std::string parent = parentPath(path);
        bool parent_present = false;
        std::string parent_raw;
        e = readValueInTransaction(tr, keyForPath(key_prefix, parent), parent_present, parent_raw);
        if (e != Error::ZOK)
            return e;
        if (parent_present)
        {
            bool parent_ephemeral = false;
            int64_t parent_owner = 0;
            int32_t parent_version = 0;
            std::string parent_data;
            zk::Stat parent_stat;
            decodeNodeValue(parent_raw, parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat);
            parent_stat.cversion += 1;
            parent_stat.numChildren = std::max<int32_t>(0, parent_stat.numChildren - 1);
            parent_stat.pzxid = zx;
            parent_stat.dataLength = static_cast<int32_t>(parent_data.size());
            parent_stat.version = parent_version;
            parent_stat.ephemeralOwner = parent_ephemeral ? parent_owner : 0;

            const std::string parent_key = keyForPath(key_prefix, parent);
            const std::string parent_new_raw = encodeNodeValue(parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat);
            fdb_transaction_set(
                tr,
                reinterpret_cast<const uint8_t *>(parent_key.data()),
                static_cast<int>(parent_key.size()),
                reinterpret_cast<const uint8_t *>(parent_new_raw.data()),
                static_cast<int>(parent_new_raw.size()));
        }
        return Error::ZOK;
    });
    return out;
}

ExistsResult FdbCapiKeeperBackend::exists(const std::string & path)
{
    std::lock_guard lock(mutex);
    ExistsResult out;
    if (!validPath(path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }
    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;

    bool present = false;
    std::string value;
    out.error = readValue(keyForPath(key_prefix, path), present, value);
    if (out.error != Error::ZOK)
        return out;
    if (!present)
    {
        out.error = Error::ZNONODE;
        return out;
    }

    bool is_ephemeral = false;
    int64_t owner_session_id = 0;
    int32_t version = 0;
    std::string data;
    decodeNodeValue(value, is_ephemeral, owner_session_id, version, data, &out.stat);
    out.stat.version = version;
    out.stat.dataLength = static_cast<int32_t>(data.size());
    out.stat.ephemeralOwner = is_ephemeral ? owner_session_id : 0;
    return out;
}

GetResult FdbCapiKeeperBackend::get(const std::string & path)
{
    std::lock_guard lock(mutex);
    GetResult out;
    if (!validPath(path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }
    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;

    bool present = false;
    std::string raw;
    out.error = readValue(keyForPath(key_prefix, path), present, raw);
    if (out.error != Error::ZOK)
        return out;
    if (!present)
    {
        out.error = Error::ZNONODE;
        return out;
    }

    bool is_ephemeral = false;
    int64_t owner_session_id = 0;
    int32_t version = 0;
    decodeNodeValue(raw, is_ephemeral, owner_session_id, version, out.data, &out.stat);
    out.stat.version = version;
    out.stat.dataLength = static_cast<int32_t>(out.data.size());
    out.stat.ephemeralOwner = is_ephemeral ? owner_session_id : 0;
    return out;
}

SetResult FdbCapiKeeperBackend::set(const std::string & path, const std::string & data, int32_t version)
{
    std::lock_guard lock(mutex);
    SetResult out;
    if (!validPath(path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }
    if (data.size() > static_cast<size_t>(kMaxNodeDataSize))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }
    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;
    zk::Stat final_stat;
    out.error = runTransactionWithRetry([&](FDBTransaction * tr) -> Error
    {
        bool present = false;
        std::string old;
        Error e = readValueInTransaction(tr, keyForPath(key_prefix, path), present, old);
        if (e != Error::ZOK)
            return e;
        if (!present)
            return Error::ZNONODE;

        bool is_ephemeral = false;
        int64_t owner_session_id = 0;
        int32_t cur_version = 0;
        std::string prev_data;
        zk::Stat node_stat;
        decodeNodeValue(old, is_ephemeral, owner_session_id, cur_version, prev_data, &node_stat);
        if (version >= 0 && cur_version != version)
            return Error::ZBADVERSION;

        int64_t zx = 0;
        e = bumpZxidInTransaction(tr, zx);
        if (e != Error::ZOK)
            return e;

        const int32_t next_version = cur_version + 1;
        node_stat.version = next_version;
        node_stat.dataLength = static_cast<int32_t>(data.size());
        node_stat.mtime = nowMs();
        node_stat.mzxid = zx;
        node_stat.ephemeralOwner = is_ephemeral ? owner_session_id : 0;
        const std::string updated = encodeNodeValue(is_ephemeral, owner_session_id, next_version, data, &node_stat);
        const std::string key = keyForPath(key_prefix, path);
        fdb_transaction_set(
            tr,
            reinterpret_cast<const uint8_t *>(key.data()),
            static_cast<int>(key.size()),
            reinterpret_cast<const uint8_t *>(updated.data()),
            static_cast<int>(updated.size()));
        final_stat = node_stat;
        return Error::ZOK;
    });
    if (out.error == Error::ZOK)
        out.stat = final_stat;
    return out;
}

ListResult FdbCapiKeeperBackend::list(const std::string & path, ListRequestType type)
{
    std::lock_guard lock(mutex);
    ListResult out;

    if (!validPath(path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;

    if (path != "/")
    {
        bool parent_present = false;
        std::string parent_raw;
        out.error = readValue(keyForPath(key_prefix, path), parent_present, parent_raw);
        if (out.error != Error::ZOK)
            return out;
        if (!parent_present)
        {
            out.error = Error::ZNONODE;
            return out;
        }

        bool parent_ephemeral = false;
        int64_t parent_owner = 0;
        int32_t parent_version = 0;
        std::string parent_data;
        decodeNodeValue(parent_raw, parent_ephemeral, parent_owner, parent_version, parent_data, &out.stat);
        out.stat.version = parent_version;
        out.stat.dataLength = static_cast<int32_t>(parent_data.size());
        out.stat.ephemeralOwner = parent_ephemeral ? parent_owner : 0;
    }
    else
    {
        bool root_present = false;
        std::string root_raw;
        out.error = readValue(keyForPath(key_prefix, "/"), root_present, root_raw);
        if (out.error != Error::ZOK)
            return out;
        if (root_present)
        {
            bool root_ephemeral = false;
            int64_t root_owner = 0;
            int32_t root_version = 0;
            std::string root_data;
            decodeNodeValue(root_raw, root_ephemeral, root_owner, root_version, root_data, &out.stat);
            out.stat.version = root_version;
            out.stat.dataLength = static_cast<int32_t>(root_data.size());
            out.stat.ephemeralOwner = root_ephemeral ? root_owner : 0;
        }
    }

    const std::string scan_prefix = (path == "/") ? (key_prefix + "/") : (key_prefix + path + "/");
    const std::string scan_end = rangeEndForPrefix(scan_prefix);

    FDBTransaction * tr = nullptr;
    if (fdb_database_create_transaction(db, &tr) != 0)
    {
        out.error = Error::ZSYSTEMERROR;
        return out;
    }
    applyTransactionOptions(tr);

    Error wait_error = Error::ZOK;
    FDBFuture * f = fdb_transaction_get_range(
        tr,
        reinterpret_cast<const uint8_t *>(scan_prefix.data()), static_cast<int>(scan_prefix.size()), 0, 1,
        reinterpret_cast<const uint8_t *>(scan_end.data()), static_cast<int>(scan_end.size()), 0, 1,
        0, 0, FDB_STREAMING_MODE_WANT_ALL, 1, 1, 0);
    if (!waitFutureOk(f, wait_error))
    {
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        out.error = wait_error;
        return out;
    }

    const FDBKeyValue * kvs = nullptr;
    int count = 0;
    fdb_bool_t more = 0;
    if (fdb_future_get_keyvalue_array(f, &kvs, &count, &more) != 0)
    {
        (void)more;
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        out.error = Error::ZSYSTEMERROR;
        return out;
    }

    std::set<std::string> candidate_names;
    for (int i = 0; i < count; ++i)
    {
        const auto & kv = kvs[i];
        const std::string key(reinterpret_cast<const char *>(kv.key), static_cast<size_t>(kv.key_length));
        if (key.rfind(scan_prefix, 0) != 0)
            continue;

        std::string suffix = key.substr(scan_prefix.size());
        if (suffix.empty())
            continue;

        const auto slash = suffix.find('/');
        if (slash != std::string::npos)
            suffix = suffix.substr(0, slash);
        if (!suffix.empty())
            candidate_names.insert(suffix);
    }

    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);

    for (const auto & name : candidate_names)
    {
        const std::string child_path = (path == "/") ? ("/" + name) : (path + "/" + name);
        bool child_present = false;
        std::string child_raw;
        out.error = readValue(keyForPath(key_prefix, child_path), child_present, child_raw);
        if (out.error != Error::ZOK)
            return out;
        if (!child_present)
            continue;

        bool is_ephemeral = false;
        int64_t owner_session_id = 0;
        int32_t child_version = 0;
        std::string child_data;
        decodeNodeValue(child_raw, is_ephemeral, owner_session_id, child_version, child_data);
        (void)child_version;
        (void)child_data;

        if (type == ListRequestType::ALL
            || (type == ListRequestType::EPHEMERAL_ONLY && is_ephemeral)
            || (type == ListRequestType::PERSISTENT_ONLY && !is_ephemeral))
        {
            out.names.push_back(name);
        }
    }

    std::sort(out.names.begin(), out.names.end());
    out.error = Error::ZOK;
    return out;
}

CheckResult FdbCapiKeeperBackend::check(const std::string & path, int32_t version, bool not_exists)
{
    std::lock_guard lock(mutex);
    if (!validPath(path))
        return {.error = Error::ZBADARGUMENTS};
    const Error init = initIfNeeded();
    if (init != Error::ZOK)
        return {.error = init};

    bool present = false;
    std::string raw;
    const Error read = readValue(keyForPath(key_prefix, path), present, raw);
    if (read != Error::ZOK)
        return {.error = read};

    if (!present)
        return {.error = not_exists ? Error::ZOK : Error::ZNONODE};

    bool is_ephemeral = false;
    int64_t owner_session_id = 0;
    int32_t cur_version = 0;
    std::string data;
    decodeNodeValue(raw, is_ephemeral, owner_session_id, cur_version, data);
    (void)is_ephemeral;
    (void)owner_session_id;
    (void)data;

    if (not_exists)
    {
        if (version < 0 || cur_version == version)
            return {.error = Error::ZNODEEXISTS};
        return {.error = Error::ZOK};
    }
    if (version >= 0 && cur_version != version)
        return {.error = Error::ZBADVERSION};
    return {.error = Error::ZOK};
}

SyncResult FdbCapiKeeperBackend::sync(const std::string & path)
{
    if (!validPath(path))
        return {.error = Error::ZBADARGUMENTS};
    return {.error = Error::ZOK, .path = path};
}

MetaGetResult FdbCapiKeeperBackend::metaGet(const std::string & key)
{
    std::lock_guard lock(mutex);
    MetaGetResult out;
    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;

    out.error = readValue(keyForMeta(key_prefix, key), out.found, out.value);
    return out;
}

MetaWriteResult FdbCapiKeeperBackend::metaSet(const std::string & key, const std::string & value)
{
    std::lock_guard lock(mutex);
    MetaWriteResult out;
    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;

    out.error = writeValue(keyForMeta(key_prefix, key), value);
    return out;
}

MetaWriteResult FdbCapiKeeperBackend::metaDelete(const std::string & key)
{
    std::lock_guard lock(mutex);
    MetaWriteResult out;
    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;

    out.error = clearValue(keyForMeta(key_prefix, key));
    return out;
}

MetaListResult FdbCapiKeeperBackend::metaListPrefix(const std::string & prefix)
{
    std::lock_guard lock(mutex);
    MetaListResult out;
    out.error = initIfNeeded();
    if (out.error != Error::ZOK)
        return out;

    std::unordered_map<std::string, std::string> rows;
    const std::string physical_prefix = keyForMeta(key_prefix, prefix);
    out.error = readAllByPrefix(physical_prefix, rows);
    if (out.error != Error::ZOK)
        return out;

    const std::string meta_base = keyForMeta(key_prefix, "");
    for (const auto & [k, v] : rows)
    {
        if (k.rfind(meta_base, 0) != 0)
            continue;
        const std::string logical_key = k.substr(meta_base.size());
        out.entries.emplace_back(logical_key, v);
    }
    return out;
}

void FdbCapiKeeperBackend::onSessionClosed(int64_t session_id)
{
    std::lock_guard lock(mutex);

    if (initIfNeeded() != Error::ZOK)
        return;

    const std::string scan_prefix = key_prefix;
    const std::string scan_end = rangeEndForPrefix(scan_prefix);

    FDBTransaction * tr = nullptr;
    if (fdb_database_create_transaction(db, &tr) != 0)
        return;
    applyTransactionOptions(tr);

    Error wait_error = Error::ZOK;
    FDBFuture * f = fdb_transaction_get_range(
        tr,
        reinterpret_cast<const uint8_t *>(scan_prefix.data()), static_cast<int>(scan_prefix.size()), 0, 1,
        reinterpret_cast<const uint8_t *>(scan_end.data()), static_cast<int>(scan_end.size()), 0, 1,
        0, 0, FDB_STREAMING_MODE_WANT_ALL, 1, 1, 0);
    if (!waitFutureOk(f, wait_error))
    {
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        return;
    }

    const FDBKeyValue * kvs = nullptr;
    int count = 0;
    fdb_bool_t more = 0;
    if (fdb_future_get_keyvalue_array(f, &kvs, &count, &more) != 0)
    {
        (void)more;
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        return;
    }

    std::vector<std::string> to_clear;
    to_clear.reserve(static_cast<size_t>(count));
    const bool debug_errors = std::getenv("FDBKEEPER_DEBUG_ERRORS") != nullptr;
    for (int i = 0; i < count; ++i)
    {
        const auto & kv = kvs[i];
        std::string raw_value(reinterpret_cast<const char *>(kv.value), static_cast<size_t>(kv.value_length));
        bool is_ephemeral = false;
        int64_t owner_session_id = 0;
        int32_t version = 0;
        std::string data;
        decodeNodeValue(raw_value, is_ephemeral, owner_session_id, version, data);
        (void)version;
        (void)data;
        if (is_ephemeral && owner_session_id == session_id)
        {
            const std::string full_key(reinterpret_cast<const char *>(kv.key), static_cast<size_t>(kv.key_length));
            const std::string root_key = keyForPath(key_prefix, "/");
            if (full_key == root_key)
                continue;
            if (full_key.rfind(key_prefix, 0) != 0)
                continue;
            const std::string logical_path = full_key.substr(key_prefix.size());
            if (debug_errors)
                std::cerr << "[fdb] session-close sid=" << session_id << " queue " << logical_path << "\n";
            to_clear.push_back(logical_path);
        }
    }

    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);

    static constexpr size_t kCleanupBatch = 128;
    for (size_t begin = 0; begin < to_clear.size(); begin += kCleanupBatch)
    {
        const size_t end = std::min(to_clear.size(), begin + kCleanupBatch);
        if (debug_errors)
            std::cerr << "[fdb] session-close sid=" << session_id << " cleanup-batch size=" << (end - begin) << "\n";
        Error cleanup_err = Error::ZSYSTEMERROR;
        for (int attempt = 0; attempt < 6; ++attempt)
        {
            cleanup_err = runTransactionWithRetry([&](FDBTransaction * txn) -> Error
            {
            bool zx_present = false;
            std::string zx_raw;
            Error e = readValueInTransaction(txn, keyForMeta(key_prefix, "sys:stat:zxid"), zx_present, zx_raw);
            if (e != Error::ZOK)
                return e;
            int64_t zx = 1;
            if (zx_present)
            {
                try
                {
                    zx = std::stoll(zx_raw);
                }
                catch (...)
                {
                    zx = 1;
                }
            }

            for (size_t i = begin; i < end; ++i)
            {
                const std::string & path = to_clear[i];
                const std::string key = keyForPath(key_prefix, path);

                bool present = false;
                std::string raw;
                e = readValueInTransaction(txn, key, present, raw);
                if (e != Error::ZOK)
                    return e;
                if (!present)
                    continue;

                bool is_ephemeral = false;
                int64_t owner_session_id = 0;
                int32_t version = 0;
                std::string data;
                decodeNodeValue(raw, is_ephemeral, owner_session_id, version, data);
                if (!is_ephemeral || owner_session_id != session_id)
                    continue;

                ++zx;
                if (debug_errors)
                    std::cerr << "[fdb] session-close sid=" << session_id << " clear " << path << "\n";
                fdb_transaction_clear(txn, reinterpret_cast<const uint8_t *>(key.data()), static_cast<int>(key.size()));
                const std::string acl_key = keyForMeta(key_prefix, "acl:" + path);
                const std::string aclv_key = keyForMeta(key_prefix, "aclv:" + path);
                const std::string ctr_key = keyForMeta(key_prefix, "ctr:" + path);
                fdb_transaction_clear(txn, reinterpret_cast<const uint8_t *>(acl_key.data()), static_cast<int>(acl_key.size()));
                fdb_transaction_clear(txn, reinterpret_cast<const uint8_t *>(aclv_key.data()), static_cast<int>(aclv_key.size()));
                fdb_transaction_clear(txn, reinterpret_cast<const uint8_t *>(ctr_key.data()), static_cast<int>(ctr_key.size()));

                const std::string parent = parentPath(path);
                bool parent_present = false;
                std::string parent_raw;
                e = readValueInTransaction(txn, keyForPath(key_prefix, parent), parent_present, parent_raw);
                if (e != Error::ZOK)
                    return e;
                if (!parent_present)
                    continue;

                bool parent_ephemeral = false;
                int64_t parent_owner = 0;
                int32_t parent_version = 0;
                std::string parent_data;
                zk::Stat parent_stat;
                decodeNodeValue(parent_raw, parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat);
                parent_stat.cversion += 1;
                parent_stat.numChildren = std::max<int32_t>(0, parent_stat.numChildren - 1);
                parent_stat.pzxid = zx;
                parent_stat.version = parent_version;
                parent_stat.dataLength = static_cast<int32_t>(parent_data.size());
                parent_stat.ephemeralOwner = parent_ephemeral ? parent_owner : 0;
                const std::string parent_key = keyForPath(key_prefix, parent);
                const std::string updated_parent = encodeNodeValue(parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat);
                fdb_transaction_set(
                    txn,
                    reinterpret_cast<const uint8_t *>(parent_key.data()),
                    static_cast<int>(parent_key.size()),
                    reinterpret_cast<const uint8_t *>(updated_parent.data()),
                    static_cast<int>(updated_parent.size()));
            }

            const std::string zxid_key = keyForMeta(key_prefix, "sys:stat:zxid");
            const std::string zxid_value = std::to_string(zx);
            fdb_transaction_set(
                txn,
                reinterpret_cast<const uint8_t *>(zxid_key.data()),
                static_cast<int>(zxid_key.size()),
                reinterpret_cast<const uint8_t *>(zxid_value.data()),
                static_cast<int>(zxid_value.size()));
                return Error::ZOK;
            });
            if (cleanup_err == Error::ZOK)
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        if (debug_errors && cleanup_err != Error::ZOK)
            std::cerr << "[fdb] session-close sid=" << session_id << " cleanup-batch failed err=" << static_cast<int>(cleanup_err) << "\n";
    }
}

} // namespace zk

#endif
