#include "backend/FdbKeeperBackendStub.h"

namespace zk
{

CreateResult FdbKeeperBackendStub::create(const std::string &, const std::string &, bool, bool, bool, int64_t)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

RemoveResult FdbKeeperBackendStub::remove(const std::string &, int32_t)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

ExistsResult FdbKeeperBackendStub::exists(const std::string &)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

GetResult FdbKeeperBackendStub::get(const std::string &)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

SetResult FdbKeeperBackendStub::set(const std::string &, const std::string &, int32_t)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

ListResult FdbKeeperBackendStub::list(const std::string &, ListRequestType)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

CheckResult FdbKeeperBackendStub::check(const std::string &, int32_t, bool)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

SyncResult FdbKeeperBackendStub::sync(const std::string &)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

MetaGetResult FdbKeeperBackendStub::metaGet(const std::string &)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

MetaWriteResult FdbKeeperBackendStub::metaSet(const std::string &, const std::string &)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

MetaWriteResult FdbKeeperBackendStub::metaDelete(const std::string &)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

MetaListResult FdbKeeperBackendStub::metaListPrefix(const std::string &)
{
    return {.error = Error::ZUNIMPLEMENTED};
}

} // namespace zk
