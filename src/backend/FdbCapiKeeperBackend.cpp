#include "backend/FdbCapiKeeperBackend.h"

#if FDBKEEPER_HAS_FDB_C_API

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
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
    if (path.size() > 1 && path.back() == '/')
        return false;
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

bool FdbCapiKeeperBackend::beginAtomic()
{
    std::lock_guard lock(mutex);
    if (initIfNeeded() != Error::ZOK)
        return false;

    std::unordered_map<std::string, std::string> snap;
    if (readAllByPrefix(key_prefix, snap) != Error::ZOK)
        return false;
    snapshot = std::move(snap);
    return true;
}

bool FdbCapiKeeperBackend::commitAtomic()
{
    std::lock_guard lock(mutex);
    snapshot.reset();
    return true;
}

bool FdbCapiKeeperBackend::rollbackAtomic()
{
    std::lock_guard lock(mutex);
    if (!snapshot.has_value())
        return false;
    if (initIfNeeded() != Error::ZOK)
        return false;

    FDBTransaction * tr = nullptr;
    if (fdb_database_create_transaction(db, &tr) != 0)
        return false;
    applyTransactionOptions(tr);

    const std::string end = rangeEndForPrefix(key_prefix);
    fdb_transaction_clear_range(
        tr,
        reinterpret_cast<const uint8_t *>(key_prefix.data()), static_cast<int>(key_prefix.size()),
        reinterpret_cast<const uint8_t *>(end.data()), static_cast<int>(end.size()));

    for (const auto & [k, v] : *snapshot)
    {
        fdb_transaction_set(
            tr,
            reinterpret_cast<const uint8_t *>(k.data()), static_cast<int>(k.size()),
            reinterpret_cast<const uint8_t *>(v.data()), static_cast<int>(v.size()));
    }

    Error wait_error = Error::ZOK;
    FDBFuture * f = fdb_transaction_commit(tr);
    const bool ok = waitFutureOk(f, wait_error);
    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);
    if (!ok)
        return false;

    snapshot.reset();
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

    if (path != "/")
    {
        const std::string parent = parentPath(path);
        bool parent_present = false;
        std::string parent_raw;
        out.error = readValue(keyForPath(key_prefix, parent), parent_present, parent_raw);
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
        decodeNodeValue(parent_raw, parent_ephemeral, parent_owner, parent_version, parent_data);
        (void)parent_version;
        (void)parent_owner;
        if (parent_ephemeral)
        {
            out.error = Error::ZNOCHILDRENFOREPHEMERALS;
            return out;
        }
    }

    std::string path_to_create = path;
    if (is_sequential && path_to_create != "/")
    {
        const std::string seq_key = keyForMeta(key_prefix, "sys:seq:" + parentPath(path_to_create));
        bool seq_present = false;
        std::string seq_raw;
        out.error = readValue(seq_key, seq_present, seq_raw);
        if (out.error != Error::ZOK)
            return out;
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
        out.error = writeValue(seq_key, std::to_string(static_cast<uint64_t>(seq) + 1));
        if (out.error != Error::ZOK)
            return out;
    }

    const std::string key = keyForPath(key_prefix, path_to_create);
    bool present = false;
    std::string old;
    out.error = readValue(key, present, old);
    if (out.error != Error::ZOK)
        return out;

    if (present && !ignore_exists)
    {
        out.error = Error::ZNODEEXISTS;
        return out;
    }

    if (present && ignore_exists)
    {
        out.path_created = path_to_create;
        return out;
    }

    auto alloc_zxid = [&]() -> std::pair<Error, int64_t>
    {
        bool zx_present = false;
        std::string zx_raw;
        Error e = readValue(keyForMeta(key_prefix, "sys:stat:zxid"), zx_present, zx_raw);
        if (e != Error::ZOK)
            return {e, 0};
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
        const int64_t next = cur + 1;
        e = writeValue(keyForMeta(key_prefix, "sys:stat:zxid"), std::to_string(next));
        if (e != Error::ZOK)
            return {e, 0};
        return {Error::ZOK, next};
    };

    const auto [zx_err, zx] = alloc_zxid();
    if (zx_err != Error::ZOK)
    {
        out.error = zx_err;
        return out;
    }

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

    out.error = writeValue(key, encodeNodeValue(is_ephemeral, is_ephemeral ? session_id : 0, 0, data, &node_stat));
    if (out.error != Error::ZOK)
        return out;

    if (path_to_create != "/")
    {
        const std::string parent = parentPath(path_to_create);
        bool parent_present = false;
        std::string parent_raw;
        out.error = readValue(keyForPath(key_prefix, parent), parent_present, parent_raw);
        if (out.error != Error::ZOK)
            return out;
        if (parent_present)
        {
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
            out.error = writeValue(
                keyForPath(key_prefix, parent),
                encodeNodeValue(parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat));
            if (out.error != Error::ZOK)
                return out;
        }
    }

    out.path_created = path_to_create;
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

    const std::string key = keyForPath(key_prefix, path);
    bool present = false;
    std::string old;
    out.error = readValue(key, present, old);
    if (out.error != Error::ZOK)
        return out;
    if (!present)
    {
        out.error = Error::ZNONODE;
        return out;
    }
    bool is_ephemeral = false;
    int64_t owner_session_id = 0;
    int32_t cur_version = 0;
    std::string node_data;
    zk::Stat node_stat;
    decodeNodeValue(old, is_ephemeral, owner_session_id, cur_version, node_data, &node_stat);
    (void)is_ephemeral;
    (void)owner_session_id;
    (void)node_data;

    if (version >= 0 && cur_version != version)
    {
        out.error = Error::ZBADVERSION;
        return out;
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
        1, 0, FDB_STREAMING_MODE_WANT_ALL, 1, 1, 0);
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
        (void)kvs;
        (void)more;
        fdb_future_destroy(f);
        fdb_transaction_destroy(tr);
        out.error = Error::ZSYSTEMERROR;
        return out;
    }

    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);

    if (count > 0)
    {
        out.error = Error::ZNOTEMPTY;
        return out;
    }

    auto alloc_zxid = [&]() -> std::pair<Error, int64_t>
    {
        bool zx_present = false;
        std::string zx_raw;
        Error e = readValue(keyForMeta(key_prefix, "sys:stat:zxid"), zx_present, zx_raw);
        if (e != Error::ZOK)
            return {e, 0};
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
        const int64_t next = cur + 1;
        e = writeValue(keyForMeta(key_prefix, "sys:stat:zxid"), std::to_string(next));
        if (e != Error::ZOK)
            return {e, 0};
        return {Error::ZOK, next};
    };
    const auto [zx_err, zx] = alloc_zxid();
    if (zx_err != Error::ZOK)
    {
        out.error = zx_err;
        return out;
    }

    out.error = clearValue(key);
    if (out.error != Error::ZOK)
        return out;

    const std::string parent = parentPath(path);
    bool parent_present = false;
    std::string parent_raw;
    out.error = readValue(keyForPath(key_prefix, parent), parent_present, parent_raw);
    if (out.error != Error::ZOK)
        return out;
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
        out.error = writeValue(
            keyForPath(key_prefix, parent),
            encodeNodeValue(parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat));
        if (out.error != Error::ZOK)
            return out;
    }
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

    bool present = false;
    std::string old;
    out.error = readValue(keyForPath(key_prefix, path), present, old);
    if (out.error != Error::ZOK)
        return out;
    if (!present)
    {
        out.error = Error::ZNONODE;
        return out;
    }

    bool is_ephemeral = false;
    int64_t owner_session_id = 0;
    int32_t cur_version = 0;
    std::string prev_data;
    zk::Stat node_stat;
    decodeNodeValue(old, is_ephemeral, owner_session_id, cur_version, prev_data, &node_stat);

    if (version >= 0 && cur_version != version)
    {
        out.error = Error::ZBADVERSION;
        return out;
    }

    auto alloc_zxid = [&]() -> std::pair<Error, int64_t>
    {
        bool zx_present = false;
        std::string zx_raw;
        Error e = readValue(keyForMeta(key_prefix, "sys:stat:zxid"), zx_present, zx_raw);
        if (e != Error::ZOK)
            return {e, 0};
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
        const int64_t next = cur + 1;
        e = writeValue(keyForMeta(key_prefix, "sys:stat:zxid"), std::to_string(next));
        if (e != Error::ZOK)
            return {e, 0};
        return {Error::ZOK, next};
    };
    const auto [zx_err, zx] = alloc_zxid();
    if (zx_err != Error::ZOK)
    {
        out.error = zx_err;
        return out;
    }

    const int32_t next_version = cur_version + 1;
    node_stat.version = next_version;
    node_stat.dataLength = static_cast<int32_t>(data.size());
    node_stat.mtime = nowMs();
    node_stat.mzxid = zx;
    node_stat.ephemeralOwner = is_ephemeral ? owner_session_id : 0;
    out.error = writeValue(keyForPath(key_prefix, path), encodeNodeValue(is_ephemeral, owner_session_id, next_version, data, &node_stat));
    if (out.error == Error::ZOK)
    {
        out.stat = node_stat;
    }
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
    auto g = get(path);
    if (not_exists)
    {
        if (g.error == Error::ZNONODE)
            return {.error = Error::ZOK};
        if (g.error == Error::ZOK)
        {
            if (version < 0 || g.stat.version == version)
                return {.error = Error::ZNODEEXISTS};
            return {.error = Error::ZOK};
        }
        return {.error = g.error};
    }

    if (g.error != Error::ZOK)
        return {.error = g.error};
    if (version >= 0 && g.stat.version != version)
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
            to_clear.push_back(logical_path);
        }
    }

    fdb_future_destroy(f);
    fdb_transaction_destroy(tr);

    auto alloc_zxid = [&]() -> std::pair<Error, int64_t>
    {
        bool zx_present = false;
        std::string zx_raw;
        Error e = readValue(keyForMeta(key_prefix, "sys:stat:zxid"), zx_present, zx_raw);
        if (e != Error::ZOK)
            return {e, 0};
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
        const int64_t next = cur + 1;
        e = writeValue(keyForMeta(key_prefix, "sys:stat:zxid"), std::to_string(next));
        if (e != Error::ZOK)
            return {e, 0};
        return {Error::ZOK, next};
    };

    for (const auto & path : to_clear)
    {
        const auto [zx_err, zx] = alloc_zxid();
        if (zx_err != Error::ZOK)
            break;
        (void)clearValue(keyForPath(key_prefix, path));
        const std::string parent = parentPath(path);
        bool parent_present = false;
        std::string parent_raw;
        if (readValue(keyForPath(key_prefix, parent), parent_present, parent_raw) != Error::ZOK || !parent_present)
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
        (void)writeValue(
            keyForPath(key_prefix, parent),
            encodeNodeValue(parent_ephemeral, parent_owner, parent_version, parent_data, &parent_stat));
    }
}

} // namespace zk

#endif
