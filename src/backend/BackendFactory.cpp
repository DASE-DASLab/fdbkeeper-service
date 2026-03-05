#include "backend/BackendFactory.h"

#if FDBKEEPER_HAS_FDB_C_API
#include "backend/FdbCapiKeeperBackend.h"
#endif
#include "backend/InMemoryKeeperBackend.h"

namespace zk
{

std::unique_ptr<IKeeperBackend> BackendFactory::create(const std::string & type, std::string & error)
{
    error.clear();

    if (type == "memory")
        return std::make_unique<InMemoryKeeperBackend>();

    if (type == "fdb")
#if FDBKEEPER_HAS_FDB_C_API
        return std::make_unique<FdbCapiKeeperBackend>();
#else
    {
        error = "FDB backend unavailable: this build does not include FoundationDB C API (fdb_c). Rebuild with -DFDBKEEPER_ENABLE_FDB_C_API=ON and installed fdb_c.";
        return nullptr;
    }
#endif

    error = "Unknown backend type: " + type + ". Supported backends: memory, fdb";
    return nullptr;
}

} // namespace zk
