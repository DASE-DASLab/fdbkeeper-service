#include <cstdlib>
#include <iostream>
#include <string>

#include "backend/InMemoryKeeperBackend.h"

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
    zk::InMemoryKeeperBackend bk;

    {
        auto r = bk.create("/a", "v1", false, false, false, 0);
        check(r.error == zk::Error::ZOK, "create /a");
    }

    {
        auto r = bk.create("/a//b", "v", false, false, false, 0);
        check(r.error == zk::Error::ZBADARGUMENTS, "reject double-slash path");
    }

    {
        auto r = bk.create("/.", "v", false, false, false, 0);
        check(r.error == zk::Error::ZBADARGUMENTS, "reject dot path segment");
    }

    {
        auto r = bk.create("/..", "v", false, false, false, 0);
        check(r.error == zk::Error::ZBADARGUMENTS, "reject dotdot path segment");
    }

    {
        auto r = bk.get("/a");
        check(r.error == zk::Error::ZOK, "get /a");
        check(r.data == "v1", "get /a data");
    }

    {
        auto r = bk.set("/a", "v2", -1);
        check(r.error == zk::Error::ZOK, "set /a");
        check(r.stat.version == 1, "set /a version");
    }

    {
        auto r = bk.set("/a", "v3", 99);
        check(r.error == zk::Error::ZBADVERSION, "set bad version");
    }

    {
        std::string big(1024 * 1024 + 1, 'x');
        auto r = bk.create("/too_big", big, false, false, false, 0);
        check(r.error == zk::Error::ZBADARGUMENTS, "create too big");
    }

    {
        std::string big(1024 * 1024 + 1, 'x');
        auto r = bk.set("/a", big, -1);
        check(r.error == zk::Error::ZBADARGUMENTS, "set too big");
    }

    {
        auto r = bk.list("/", zk::ListRequestType::ALL);
        check(r.error == zk::Error::ZOK, "list /");
        check(!r.names.empty() && r.names[0] == "a", "list / contains a");
    }

    {
        auto r = bk.remove("/a", -1);
        check(r.error == zk::Error::ZOK, "remove /a");
    }

    {
        auto r = bk.get("/a");
        check(r.error == zk::Error::ZNONODE, "get removed /a");
    }

    std::cout << "ok\n";
    return 0;
}
