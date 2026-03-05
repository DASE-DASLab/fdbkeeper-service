#pragma once

#include "backend/IKeeperBackend.h"

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace zk
{

class InMemoryKeeperBackend final : public IKeeperBackend
{
public:
    InMemoryKeeperBackend();

    CreateResult create(
        const std::string & path,
        const std::string & data,
        bool is_ephemeral,
        bool is_sequential,
        bool ignore_exists,
        int64_t session_id) override;
    RemoveResult remove(const std::string & path, int32_t version) override;
    ExistsResult exists(const std::string & path) override;
    GetResult get(const std::string & path) override;
    SetResult set(const std::string & path, const std::string & data, int32_t version) override;
    ListResult list(const std::string & path, ListRequestType type) override;
    CheckResult check(const std::string & path, int32_t version, bool not_exists) override;
    SyncResult sync(const std::string & path) override;
    MetaGetResult metaGet(const std::string & key) override;
    MetaWriteResult metaSet(const std::string & key, const std::string & value) override;
    MetaWriteResult metaDelete(const std::string & key) override;
    MetaListResult metaListPrefix(const std::string & prefix) override;
    bool beginAtomic() override;
    bool commitAtomic() override;
    bool rollbackAtomic() override;
    void onSessionClosed(int64_t session_id) override;

private:
    struct Node
    {
        std::string data;
        Stat stat;
        bool ephemeral = false;
        int64_t owner_session_id = 0;
        uint32_t seq = 0;
    };

    std::mutex mutex;
    std::unordered_map<std::string, Node> nodes;
    std::unordered_map<std::string, std::string> metadata;
    int64_t zxid = 1;
    struct Snapshot
    {
        std::unordered_map<std::string, Node> nodes;
        std::unordered_map<std::string, std::string> metadata;
        int64_t zxid = 1;
    };
    std::optional<Snapshot> snapshot;

    static bool isValidPath(const std::string & path);
    static std::string normalizePath(std::string path);
    static std::string parentPath(const std::string & path);
    static std::string leafName(const std::string & path);
    static bool hasChildPath(const std::unordered_map<std::string, Node> & map, const std::string & path);
    void removeNodeInternal(const std::string & path, int64_t zx);

    int64_t nextZxid();
    static int64_t nowMs();
};

} // namespace zk
