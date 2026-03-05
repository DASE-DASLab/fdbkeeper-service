#include <cstdlib>
#include <iostream>
#include <string>

#include "backend/BackendFactory.h"

static void check(bool ok, const char * msg)
{
    if (!ok)
    {
        std::cerr << "FAIL: " << msg << "\n";
        std::exit(1);
    }
}

int main()
{
    std::string err;

    auto mem = zk::BackendFactory::create("memory", err);
    check(mem != nullptr, "memory backend exists");
    check(err.empty(), "memory backend has no error");

    auto fdb = zk::BackendFactory::create("fdb", err);
#if FDBKEEPER_HAS_FDB_C_API
    check(fdb != nullptr, "fdb backend exists");
    check(err.empty(), "fdb backend has no error");
#else
    check(fdb == nullptr, "fdb backend unavailable without fdb_c");
    check(!err.empty(), "fdb backend reports unavailable reason");
#endif

    auto bad = zk::BackendFactory::create("bad", err);
    check(bad == nullptr, "bad backend rejected");
    check(!err.empty(), "bad backend has error");

    std::cout << "ok\n";
    return 0;
}
