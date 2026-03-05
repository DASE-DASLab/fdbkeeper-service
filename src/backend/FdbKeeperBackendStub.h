#pragma once

#include "backend/IKeeperBackend.h"

namespace zk
{

class FdbKeeperBackendStub final : public IKeeperBackend
{
public:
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
};

} // namespace zk
