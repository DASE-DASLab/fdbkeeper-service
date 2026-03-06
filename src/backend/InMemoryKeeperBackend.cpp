#include "backend/InMemoryKeeperBackend.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <set>
#include <vector>

namespace zk
{

InMemoryKeeperBackend::InMemoryKeeperBackend()
{
    Node root;
    root.stat.ctime = nowMs();
    root.stat.mtime = root.stat.ctime;
    nodes.emplace("/", root);
}

bool InMemoryKeeperBackend::isValidPath(const std::string & path)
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

std::string InMemoryKeeperBackend::normalizePath(std::string path)
{
    if (path.empty())
        return "/";
    if (path[0] != '/')
        path.insert(path.begin(), '/');
    if (path.size() > 1 && path.back() == '/')
        path.pop_back();
    return path;
}

std::string InMemoryKeeperBackend::parentPath(const std::string & path)
{
    if (path == "/")
        return "/";
    const auto pos = path.find_last_of('/');
    if (pos == 0)
        return "/";
    return path.substr(0, pos);
}

std::string InMemoryKeeperBackend::leafName(const std::string & path)
{
    if (path == "/")
        return "/";
    const auto pos = path.find_last_of('/');
    return path.substr(pos + 1);
}

bool InMemoryKeeperBackend::hasChildPath(const std::unordered_map<std::string, Node> & map, const std::string & path)
{
    if (path == "/")
    {
        for (const auto & [p, _] : map)
        {
            if (p != "/")
                return true;
        }
        return false;
    }

    const std::string prefix = path + "/";
    for (const auto & [p, _] : map)
    {
        if (p.size() > prefix.size() && p.rfind(prefix, 0) == 0)
            return true;
    }
    return false;
}

int64_t InMemoryKeeperBackend::nextZxid()
{
    return zxid++;
}

int64_t InMemoryKeeperBackend::nowMs()
{
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

CreateResult InMemoryKeeperBackend::create(
    const std::string & raw_path,
    const std::string & data,
    bool is_ephemeral,
    bool is_sequential,
    bool ignore_exists,
    int64_t session_id)
{
    std::lock_guard lock(mutex);

    CreateResult out;
    if (!isValidPath(raw_path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }
    if (data.size() > static_cast<size_t>(kMaxNodeDataSize))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    std::string path = normalizePath(raw_path);
    if (path == "/")
    {
        out.error = ignore_exists ? Error::ZOK : Error::ZNODEEXISTS;
        out.path_created = "/";
        return out;
    }

    const std::string parent = parentPath(path);
    auto pit = nodes.find(parent);
    if (pit == nodes.end())
    {
        out.error = Error::ZNONODE;
        return out;
    }
    if (pit->second.ephemeral)
    {
        out.error = Error::ZNOCHILDRENFOREPHEMERALS;
        return out;
    }

    if (is_sequential)
    {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%010u", pit->second.seq++);
        path += buf;
    }

    auto existing = nodes.find(path);
    if (existing != nodes.end())
    {
        if (ignore_exists)
        {
            out.error = Error::ZOK;
            out.path_created = path;
            return out;
        }
        out.error = Error::ZNODEEXISTS;
        return out;
    }

    Node node;
    node.data = data;
    node.ephemeral = is_ephemeral;
    node.stat.dataLength = static_cast<int32_t>(data.size());
    node.stat.ctime = nowMs();
    node.stat.mtime = node.stat.ctime;
    node.stat.czxid = nextZxid();
    node.stat.mzxid = node.stat.czxid;
    node.stat.pzxid = node.stat.czxid;
    node.stat.ephemeralOwner = is_ephemeral ? session_id : 0;
    node.owner_session_id = is_ephemeral ? session_id : 0;

    nodes.emplace(path, node);

    pit = nodes.find(parent);
    pit->second.stat.numChildren += 1;
    pit->second.stat.cversion += 1;
    pit->second.stat.pzxid = node.stat.czxid;

    out.error = Error::ZOK;
    out.path_created = path;
    return out;
}

RemoveResult InMemoryKeeperBackend::remove(const std::string & raw_path, int32_t version)
{
    std::lock_guard lock(mutex);

    RemoveResult out;
    if (!isValidPath(raw_path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    const std::string path = normalizePath(raw_path);
    if (path == "/")
    {
        out.error = Error::ZNOTEMPTY;
        return out;
    }

    auto it = nodes.find(path);
    if (it == nodes.end())
    {
        out.error = Error::ZNONODE;
        return out;
    }

    if (version >= 0 && it->second.stat.version != version)
    {
        out.error = Error::ZBADVERSION;
        return out;
    }

    if (hasChildPath(nodes, path))
    {
        out.error = Error::ZNOTEMPTY;
        return out;
    }

    const std::string parent = parentPath(path);
    const int64_t zx = nextZxid();

    nodes.erase(it);

    auto pit = nodes.find(parent);
    if (pit != nodes.end())
    {
        pit->second.stat.numChildren = std::max(0, pit->second.stat.numChildren - 1);
        pit->second.stat.cversion += 1;
        pit->second.stat.pzxid = zx;
    }

    out.error = Error::ZOK;
    return out;
}

ExistsResult InMemoryKeeperBackend::exists(const std::string & raw_path)
{
    std::lock_guard lock(mutex);

    ExistsResult out;
    if (!isValidPath(raw_path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    const std::string path = normalizePath(raw_path);
    auto it = nodes.find(path);
    if (it == nodes.end())
    {
        out.error = Error::ZNONODE;
        return out;
    }

    out.error = Error::ZOK;
    out.stat = it->second.stat;
    return out;
}

GetResult InMemoryKeeperBackend::get(const std::string & raw_path)
{
    std::lock_guard lock(mutex);

    GetResult out;
    if (!isValidPath(raw_path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    const std::string path = normalizePath(raw_path);
    auto it = nodes.find(path);
    if (it == nodes.end())
    {
        out.error = Error::ZNONODE;
        return out;
    }

    out.error = Error::ZOK;
    out.data = it->second.data;
    out.stat = it->second.stat;
    return out;
}

SetResult InMemoryKeeperBackend::set(const std::string & raw_path, const std::string & data, int32_t version)
{
    std::lock_guard lock(mutex);

    SetResult out;
    if (!isValidPath(raw_path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }
    if (data.size() > static_cast<size_t>(kMaxNodeDataSize))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    const std::string path = normalizePath(raw_path);
    auto it = nodes.find(path);
    if (it == nodes.end())
    {
        out.error = Error::ZNONODE;
        return out;
    }

    if (version >= 0 && it->second.stat.version != version)
    {
        out.error = Error::ZBADVERSION;
        return out;
    }

    it->second.data = data;
    it->second.stat.version += 1;
    it->second.stat.dataLength = static_cast<int32_t>(data.size());
    it->second.stat.mtime = nowMs();
    it->second.stat.mzxid = nextZxid();

    out.error = Error::ZOK;
    out.stat = it->second.stat;
    return out;
}

ListResult InMemoryKeeperBackend::list(const std::string & raw_path, ListRequestType type)
{
    std::lock_guard lock(mutex);

    ListResult out;
    if (!isValidPath(raw_path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    const std::string path = normalizePath(raw_path);
    auto it = nodes.find(path);
    if (it == nodes.end())
    {
        out.error = Error::ZNONODE;
        return out;
    }

    std::set<std::string> names;
    auto include_child = [&](const std::string & child_path) -> bool
    {
        auto cit = nodes.find(child_path);
        if (cit == nodes.end())
            return false;
        if (type == ListRequestType::ALL)
            return true;
        if (type == ListRequestType::EPHEMERAL_ONLY)
            return cit->second.ephemeral;
        return !cit->second.ephemeral;
    };

    if (path == "/")
    {
        for (const auto & [p, _] : nodes)
        {
            if (p == "/")
                continue;
            const auto pos = p.find('/', 1);
            const std::string child = (pos == std::string::npos) ? p : p.substr(0, pos);
            if (include_child(child))
                names.insert(child.substr(1));
        }
    }
    else
    {
        const std::string prefix = path + "/";
        for (const auto & [p, _] : nodes)
        {
            if (p.rfind(prefix, 0) != 0)
                continue;
            std::string suffix = p.substr(prefix.size());
            if (suffix.empty())
                continue;
            const auto pos = suffix.find('/');
            if (pos != std::string::npos)
                suffix = suffix.substr(0, pos);
            const std::string child_path = path + "/" + suffix;
            if (include_child(child_path))
                names.insert(suffix);
        }
    }

    out.error = Error::ZOK;
    out.names.assign(names.begin(), names.end());
    out.stat = it->second.stat;
    return out;
}

CheckResult InMemoryKeeperBackend::check(const std::string & raw_path, int32_t version, bool not_exists)
{
    std::lock_guard lock(mutex);

    CheckResult out;
    if (!isValidPath(raw_path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    const std::string path = normalizePath(raw_path);
    auto it = nodes.find(path);

    if (not_exists)
    {
        if (it == nodes.end())
        {
            out.error = Error::ZOK;
            return out;
        }

        if (version < 0 || it->second.stat.version == version)
            out.error = Error::ZNODEEXISTS;
        else
            out.error = Error::ZOK;
        return out;
    }

    if (it == nodes.end())
    {
        out.error = Error::ZNONODE;
        return out;
    }

    if (version >= 0 && it->second.stat.version != version)
    {
        out.error = Error::ZBADVERSION;
        return out;
    }

    out.error = Error::ZOK;
    return out;
}

SyncResult InMemoryKeeperBackend::sync(const std::string & raw_path)
{
    SyncResult out;
    if (!isValidPath(raw_path))
    {
        out.error = Error::ZBADARGUMENTS;
        return out;
    }

    out.error = Error::ZOK;
    out.path = normalizePath(raw_path);
    return out;
}

MetaGetResult InMemoryKeeperBackend::metaGet(const std::string & key)
{
    std::lock_guard lock(mutex);
    MetaGetResult out;
    auto it = metadata.find(key);
    if (it == metadata.end())
        return out;
    out.found = true;
    out.value = it->second;
    return out;
}

MetaWriteResult InMemoryKeeperBackend::metaSet(const std::string & key, const std::string & value)
{
    std::lock_guard lock(mutex);
    metadata[key] = value;
    return {};
}

MetaWriteResult InMemoryKeeperBackend::metaDelete(const std::string & key)
{
    std::lock_guard lock(mutex);
    metadata.erase(key);
    return {};
}

MetaListResult InMemoryKeeperBackend::metaListPrefix(const std::string & prefix)
{
    std::lock_guard lock(mutex);
    MetaListResult out;
    for (const auto & [k, v] : metadata)
    {
        if (k.rfind(prefix, 0) == 0)
            out.entries.emplace_back(k, v);
    }
    return out;
}

bool InMemoryKeeperBackend::beginAtomic()
{
    std::lock_guard lock(mutex);
    snapshot = Snapshot{nodes, metadata, zxid};
    return true;
}

bool InMemoryKeeperBackend::commitAtomic()
{
    std::lock_guard lock(mutex);
    snapshot.reset();
    return true;
}

bool InMemoryKeeperBackend::rollbackAtomic()
{
    std::lock_guard lock(mutex);
    if (!snapshot.has_value())
        return false;
    nodes = snapshot->nodes;
    metadata = snapshot->metadata;
    zxid = snapshot->zxid;
    snapshot.reset();
    return true;
}

void InMemoryKeeperBackend::removeNodeInternal(const std::string & path, int64_t zx)
{
    auto it = nodes.find(path);
    if (it == nodes.end() || path == "/")
        return;

    nodes.erase(it);
    const std::string parent = parentPath(path);
    auto pit = nodes.find(parent);
    if (pit != nodes.end())
    {
        pit->second.stat.numChildren = std::max(0, pit->second.stat.numChildren - 1);
        pit->second.stat.cversion += 1;
        pit->second.stat.pzxid = zx;
    }
}

void InMemoryKeeperBackend::onSessionClosed(int64_t session_id)
{
    std::lock_guard lock(mutex);

    std::vector<std::string> ephemeral_nodes;
    ephemeral_nodes.reserve(nodes.size());
    for (const auto & [path, node] : nodes)
    {
        if (path == "/")
            continue;
        if (node.ephemeral && node.owner_session_id == session_id)
            ephemeral_nodes.push_back(path);
    }

    std::sort(ephemeral_nodes.begin(), ephemeral_nodes.end());
    for (const auto & path : ephemeral_nodes)
    {
        metadata.erase("acl:" + path);
        metadata.erase("aclv:" + path);
        metadata.erase("ctr:" + path);
        removeNodeInternal(path, nextZxid());
    }
}

} // namespace zk
