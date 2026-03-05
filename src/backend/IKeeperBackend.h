#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace zk
{

static constexpr int32_t kMaxNodeDataSize = 1024 * 1024;

enum class Error : int32_t
{
    ZOK = 0,
    ZSYSTEMERROR = -1,
    ZRUNTIMEINCONSISTENCY = -2,
    ZDATAINCONSISTENCY = -3,
    ZCONNECTIONLOSS = -4,
    ZMARSHALLINGERROR = -5,
    ZUNIMPLEMENTED = -6,
    ZOPERATIONTIMEOUT = -7,
    ZBADARGUMENTS = -8,
    ZINVALIDSTATE = -9,
    ZAPIERROR = -100,
    ZNONODE = -101,
    ZNOAUTH = -102,
    ZBADVERSION = -103,
    ZNOCHILDRENFOREPHEMERALS = -108,
    ZNODEEXISTS = -110,
    ZNOTEMPTY = -111,
    ZSESSIONEXPIRED = -112,
    ZINVALIDACL = -114,
    ZAUTHFAILED = -115,
    ZNOWATCHER = -316,
    ZNOTREADONLY = -119,
};

struct Stat
{
    int64_t czxid = 0;
    int64_t mzxid = 0;
    int64_t ctime = 0;
    int64_t mtime = 0;
    int32_t version = 0;
    int32_t cversion = 0;
    int32_t aversion = 0;
    int64_t ephemeralOwner = 0;
    int32_t dataLength = 0;
    int32_t numChildren = 0;
    int64_t pzxid = 0;
};

struct CreateResult
{
    Error error = Error::ZOK;
    std::string path_created;
};

struct RemoveResult
{
    Error error = Error::ZOK;
};

struct ExistsResult
{
    Error error = Error::ZOK;
    Stat stat;
};

struct GetResult
{
    Error error = Error::ZOK;
    std::string data;
    Stat stat;
};

struct SetResult
{
    Error error = Error::ZOK;
    Stat stat;
};

struct ListResult
{
    Error error = Error::ZOK;
    std::vector<std::string> names;
    Stat stat;
};

enum class ListRequestType : uint8_t
{
    ALL = 0,
    PERSISTENT_ONLY = 1,
    EPHEMERAL_ONLY = 2,
};

struct CheckResult
{
    Error error = Error::ZOK;
};

struct SyncResult
{
    Error error = Error::ZOK;
    std::string path;
};

struct MetaGetResult
{
    Error error = Error::ZOK;
    bool found = false;
    std::string value;
};

struct MetaWriteResult
{
    Error error = Error::ZOK;
};

struct MetaListResult
{
    Error error = Error::ZOK;
    std::vector<std::pair<std::string, std::string>> entries;
};

class IKeeperBackend
{
public:
    virtual ~IKeeperBackend() = default;

    virtual CreateResult create(
        const std::string & path,
        const std::string & data,
        bool is_ephemeral,
        bool is_sequential,
        bool ignore_exists,
        int64_t session_id) = 0;
    virtual RemoveResult remove(const std::string & path, int32_t version) = 0;
    virtual ExistsResult exists(const std::string & path) = 0;
    virtual GetResult get(const std::string & path) = 0;
    virtual SetResult set(const std::string & path, const std::string & data, int32_t version) = 0;
    virtual ListResult list(const std::string & path, ListRequestType type) = 0;
    virtual CheckResult check(const std::string & path, int32_t version, bool not_exists) = 0;
    virtual SyncResult sync(const std::string & path) = 0;
    virtual MetaGetResult metaGet(const std::string & key) = 0;
    virtual MetaWriteResult metaSet(const std::string & key, const std::string & value) = 0;
    virtual MetaWriteResult metaDelete(const std::string & key) = 0;
    virtual MetaListResult metaListPrefix(const std::string & prefix) = 0;
    virtual bool beginAtomic() { return false; }
    virtual bool commitAtomic() { return false; }
    virtual bool rollbackAtomic() { return false; }
    virtual void onSessionClosed(int64_t) {}
};

} // namespace zk
