#include "protocol/ZkProtocolServer.h"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <functional>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <netinet/in.h>
#include <string>
#include <chrono>
#include <sys/socket.h>
#include <sys/types.h>
#include <thread>
#include <unordered_set>
#include <unistd.h>
#include <vector>
#include <zlib.h>

#include "backend/BackendFactory.h"

namespace
{
constexpr int32_t kZkProtocolVersion = 0;
constexpr int32_t kZkProtocolVersionWithCompression = 10;
constexpr int32_t kProtocolVersionConnectionReject = 42;
constexpr int32_t kClientHandshakeLength = 44;
constexpr int32_t kClientHandshakeLengthReadonly = 45;
constexpr int32_t kServerHandshakeLength = 36;
constexpr int32_t kServerHandshakeLengthReadonly = 37;
constexpr int32_t kPasswordLength = 16;
constexpr int32_t kDefaultSessionTimeoutMs = 30000;
constexpr int32_t kMaxPacketSize = 1 << 28;
constexpr int32_t kCloseXid = 0x7FFFFFFF;
constexpr int32_t kCloseOpNum = -11;
constexpr int32_t kPingXid = -2;
constexpr int32_t kPingOpNum = 11;
constexpr uint32_t kRuokCmd = 0x72756f6bU; // "ruok"
constexpr uint32_t kMntrCmd = 0x6d6e7472U; // "mntr"
constexpr uint32_t kStatCmd = 0x73746174U; // "stat"
constexpr uint32_t kIsroCmd = 0x6973726fU; // "isro"
constexpr uint32_t kConfCmd = 0x636f6e66U; // "conf"
constexpr uint32_t kConsCmd = 0x636f6e73U; // "cons"
constexpr uint32_t kSrvrCmd = 0x73727672U; // "srvr"
constexpr uint32_t kWchsCmd = 0x77636873U; // "wchs"
constexpr uint32_t kWchcCmd = 0x77636863U; // "wchc"
constexpr uint32_t kWchpCmd = 0x77636870U; // "wchp"
constexpr uint32_t kEnviCmd = 0x656e7669U; // "envi"
constexpr uint32_t kDumpCmd = 0x64756d70U; // "dump"
constexpr uint32_t kSrstCmd = 0x73727374U; // "srst"
constexpr uint32_t kCrstCmd = 0x63727374U; // "crst"
constexpr uint32_t kDirsCmd = 0x64697273U; // "dirs"
constexpr uint32_t kRcvrCmd = 0x72637672U; // "rcvr"
constexpr uint32_t kApivCmd = 0x61706976U; // "apiv"
constexpr uint32_t kCsnpCmd = 0x63736e70U; // "csnp"
constexpr uint32_t kLgifCmd = 0x6c676966U; // "lgif"
constexpr uint32_t kRqldCmd = 0x72716c64U; // "rqld"
constexpr uint32_t kRclcCmd = 0x72636c63U; // "rclc"
constexpr uint32_t kClrsCmd = 0x636c7273U; // "clrs"
constexpr uint32_t kFtflCmd = 0x6674666cU; // "ftfl"
constexpr uint32_t kYdldCmd = 0x79646c64U; // "ydld"
constexpr uint32_t kRaftCmd = 0x72616674U; // "raft"
constexpr uint32_t kRplgCmd = 0x72706c67U; // "rplg" internal replication snapshot
constexpr uint32_t kRhbTCmd = 0x72686274U; // "rhbt" internal leader heartbeat
constexpr uint32_t kRVotCmd = 0x72766f74U; // "rvot" internal vote request

constexpr int32_t kOpCreate = 1;
constexpr int32_t kOpRemove = 2;
constexpr int32_t kOpExists = 3;
constexpr int32_t kOpGet = 4;
constexpr int32_t kOpSet = 5;
constexpr int32_t kOpGetAcl = 6;
constexpr int32_t kOpSetAcl = 7;
constexpr int32_t kOpSimpleList = 8;
constexpr int32_t kOpSync = 9;
constexpr int32_t kOpList = 12;
constexpr int32_t kOpCheck = 13;
constexpr int32_t kOpReconfig = 16;
constexpr int32_t kOpCheckWatches = 17;
constexpr int32_t kOpRemoveWatches = 18;
constexpr int32_t kOpCreateContainer = 19;
constexpr int32_t kOpDeleteContainer = 20;
constexpr int32_t kOpCreateTTL = 21;
constexpr int32_t kOpCreate2 = 15;
constexpr int32_t kOpMulti = 14;
constexpr int32_t kOpMultiRead = 22;
constexpr int32_t kOpFilteredList = 500;
constexpr int32_t kOpCheckNotExists = 501;
constexpr int32_t kOpAuth = 100;
constexpr int32_t kOpSetWatches = 101;
constexpr int32_t kOpAddWatch = 106;
constexpr int32_t kOpSessionID = 997;
constexpr int32_t kOpCreateIfNotExists = 502;
constexpr int32_t kOpError = -1;
constexpr int32_t kWatchXid = -1;
constexpr int32_t kWatchEventNodeCreated = 1;
constexpr int32_t kWatchEventNodeDeleted = 2;
constexpr int32_t kWatchEventNodeDataChanged = 3;
constexpr int32_t kWatchEventNodeChildrenChanged = 4;
constexpr int32_t kWatchStateSyncConnected = 3;
constexpr int32_t kSetWatchKindData = 0;
constexpr int32_t kSetWatchKindExist = 1;
constexpr int32_t kSetWatchKindChild = 2;
constexpr int32_t kAddWatchModePersistent = 0;
constexpr int32_t kAddWatchModePersistentRecursive = 1;

constexpr int32_t kListTypeAll = 0;
constexpr int32_t kListTypePersistentOnly = 1;
constexpr int32_t kListTypeEphemeralOnly = 2;

constexpr int32_t kPermRead = 1;
constexpr int32_t kPermWrite = 2;
constexpr int32_t kPermCreate = 4;
constexpr int32_t kPermDelete = 8;
constexpr int32_t kPermAdmin = 16;
constexpr size_t kMaxReplicationLogEntries = 4096;
constexpr const char * k2pcCoordPrefix = "sys:2pc:coord:";
constexpr const char * k2pcPendingPrefix = "sys:2pc:pending:";
constexpr const char * k2pcFollowerStatePrefix = "sys:2pc:fstate:";

constexpr std::array<char, 64> kBase64Table{
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H',
    'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
    'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X',
    'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
    'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n',
    'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
    'w', 'x', 'y', 'z', '0', '1', '2', '3',
    '4', '5', '6', '7', '8', '9', '+', '/'};

std::string base64Encode(const std::string & in)
{
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < in.size())
    {
        const uint32_t n = (static_cast<uint32_t>(static_cast<unsigned char>(in[i])) << 16)
            | (static_cast<uint32_t>(static_cast<unsigned char>(in[i + 1])) << 8)
            | static_cast<uint32_t>(static_cast<unsigned char>(in[i + 2]));
        out.push_back(kBase64Table[(n >> 18) & 63U]);
        out.push_back(kBase64Table[(n >> 12) & 63U]);
        out.push_back(kBase64Table[(n >> 6) & 63U]);
        out.push_back(kBase64Table[n & 63U]);
        i += 3;
    }

    const size_t rem = in.size() - i;
    if (rem == 1)
    {
        const uint32_t n = static_cast<uint32_t>(static_cast<unsigned char>(in[i])) << 16;
        out.push_back(kBase64Table[(n >> 18) & 63U]);
        out.push_back(kBase64Table[(n >> 12) & 63U]);
        out.push_back('=');
        out.push_back('=');
    }
    else if (rem == 2)
    {
        const uint32_t n = (static_cast<uint32_t>(static_cast<unsigned char>(in[i])) << 16)
            | (static_cast<uint32_t>(static_cast<unsigned char>(in[i + 1])) << 8);
        out.push_back(kBase64Table[(n >> 18) & 63U]);
        out.push_back(kBase64Table[(n >> 12) & 63U]);
        out.push_back(kBase64Table[(n >> 6) & 63U]);
        out.push_back('=');
    }
    return out;
}

bool base64Decode(const std::string & in, std::string & out)
{
    out.clear();
    if ((in.size() % 4) != 0)
        return false;

    std::array<int, 256> inv{};
    inv.fill(-1);
    for (size_t i = 0; i < kBase64Table.size(); ++i)
        inv[static_cast<unsigned char>(kBase64Table[i])] = static_cast<int>(i);

    for (size_t i = 0; i < in.size(); i += 4)
    {
        const char c0 = in[i];
        const char c1 = in[i + 1];
        const char c2 = in[i + 2];
        const char c3 = in[i + 3];

        if (inv[static_cast<unsigned char>(c0)] < 0 || inv[static_cast<unsigned char>(c1)] < 0)
            return false;
        const int v0 = inv[static_cast<unsigned char>(c0)];
        const int v1 = inv[static_cast<unsigned char>(c1)];
        const int v2 = (c2 == '=') ? 0 : inv[static_cast<unsigned char>(c2)];
        const int v3 = (c3 == '=') ? 0 : inv[static_cast<unsigned char>(c3)];
        if (v2 < 0 || v3 < 0)
            return false;

        const uint32_t n = (static_cast<uint32_t>(v0) << 18) | (static_cast<uint32_t>(v1) << 12)
            | (static_cast<uint32_t>(v2) << 6) | static_cast<uint32_t>(v3);
        out.push_back(static_cast<char>((n >> 16) & 0xFFU));
        if (c2 != '=')
            out.push_back(static_cast<char>((n >> 8) & 0xFFU));
        if (c3 != '=')
            out.push_back(static_cast<char>(n & 0xFFU));
    }
    return true;
}

std::array<uint32_t, 80> sha1Schedule(const uint8_t * chunk)
{
    std::array<uint32_t, 80> w{};
    for (int i = 0; i < 16; ++i)
    {
        w[i] = (static_cast<uint32_t>(chunk[i * 4]) << 24)
            | (static_cast<uint32_t>(chunk[i * 4 + 1]) << 16)
            | (static_cast<uint32_t>(chunk[i * 4 + 2]) << 8)
            | static_cast<uint32_t>(chunk[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i)
    {
        const uint32_t v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (v << 1) | (v >> 31);
    }
    return w;
}

std::array<uint8_t, 20> sha1(const std::string & input)
{
    uint64_t bit_len = static_cast<uint64_t>(input.size()) * 8U;
    std::string msg = input;
    msg.push_back(static_cast<char>(0x80));
    while ((msg.size() % 64) != 56)
        msg.push_back('\0');
    for (int i = 7; i >= 0; --i)
        msg.push_back(static_cast<char>((bit_len >> (i * 8)) & 0xFFU));

    uint32_t h0 = 0x67452301U;
    uint32_t h1 = 0xEFCDAB89U;
    uint32_t h2 = 0x98BADCFEU;
    uint32_t h3 = 0x10325476U;
    uint32_t h4 = 0xC3D2E1F0U;

    for (size_t off = 0; off < msg.size(); off += 64)
    {
        const auto w = sha1Schedule(reinterpret_cast<const uint8_t *>(msg.data() + off));
        uint32_t a = h0;
        uint32_t b = h1;
        uint32_t c = h2;
        uint32_t d = h3;
        uint32_t e = h4;

        for (int i = 0; i < 80; ++i)
        {
            uint32_t f = 0;
            uint32_t k = 0;
            if (i < 20)
            {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999U;
            }
            else if (i < 40)
            {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1U;
            }
            else if (i < 60)
            {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCU;
            }
            else
            {
                f = b ^ c ^ d;
                k = 0xCA62C1D6U;
            }

            const uint32_t temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
            e = d;
            d = c;
            c = (b << 30) | (b >> 2);
            b = a;
            a = temp;
        }

        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
        h4 += e;
    }

    std::array<uint8_t, 20> out{};
    auto write_u32 = [&](size_t pos, uint32_t v)
    {
        out[pos] = static_cast<uint8_t>((v >> 24) & 0xFFU);
        out[pos + 1] = static_cast<uint8_t>((v >> 16) & 0xFFU);
        out[pos + 2] = static_cast<uint8_t>((v >> 8) & 0xFFU);
        out[pos + 3] = static_cast<uint8_t>(v & 0xFFU);
    };
    write_u32(0, h0);
    write_u32(4, h1);
    write_u32(8, h2);
    write_u32(12, h3);
    write_u32(16, h4);
    return out;
}

std::string zkDigestId(const std::string & user, const std::string & pass)
{
    const std::string raw = user + ":" + pass;
    const auto digest = sha1(raw);
    const std::string binary(reinterpret_cast<const char *>(digest.data()), digest.size());
    return user + ":" + base64Encode(binary);
}

std::string sessionIdHex(int64_t sid)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(sid));
    return std::string(buf);
}

bool parseSchemeId(const std::string & token, std::string & scheme, std::string & id)
{
    const auto pos = token.find(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= token.size())
        return false;
    scheme = token.substr(0, pos);
    id = token.substr(pos + 1);
    return true;
}

std::array<uint8_t, 16> generateSessionPassword()
{
    std::array<uint8_t, 16> out{};
    std::random_device rd;
    for (auto & b : out)
        b = static_cast<uint8_t>(rd());
    return out;
}

std::string raftLogMetaKey(int64_t idx)
{
    char buf[64];
    std::snprintf(buf, sizeof(buf), "sys:raft:log:%020lld", static_cast<long long>(idx));
    return std::string(buf);
}

bool parseRaftLogMetaKey(const std::string & key, int64_t & idx)
{
    static constexpr const char * kPrefix = "sys:raft:log:";
    if (key.rfind(kPrefix, 0) != 0)
        return false;
    try
    {
        idx = std::stoll(key.substr(std::strlen(kPrefix)));
        return idx > 0;
    }
    catch (...)
    {
        return false;
    }
}

std::string sessionMetaKey(int64_t session_id)
{
    return "sys:session:" + std::to_string(session_id);
}

std::string sessionAuthMetaKey(int64_t session_id)
{
    return "sys:session_auth:" + std::to_string(session_id);
}

bool parseSessionMetaKey(const std::string & key, int64_t & session_id)
{
    static constexpr const char * kPrefix = "sys:session:";
    if (key.rfind(kPrefix, 0) != 0)
        return false;
    try
    {
        session_id = std::stoll(key.substr(std::strlen(kPrefix)));
        return session_id > 0;
    }
    catch (...)
    {
        return false;
    }
}

bool parseSessionAuthMetaKey(const std::string & key, int64_t & session_id)
{
    static constexpr const char * kPrefix = "sys:session_auth:";
    if (key.rfind(kPrefix, 0) != 0)
        return false;
    try
    {
        session_id = std::stoll(key.substr(std::strlen(kPrefix)));
        return session_id > 0;
    }
    catch (...)
    {
        return false;
    }
}

std::string encodeSessionMeta(int32_t timeout_ms, int64_t last_touch_ms, const std::array<uint8_t, 16> & passwd)
{
    const std::string raw_passwd(reinterpret_cast<const char *>(passwd.data()), passwd.size());
    return "timeout=" + std::to_string(timeout_ms)
        + ";last=" + std::to_string(last_touch_ms)
        + ";passwd=" + base64Encode(raw_passwd);
}

bool decodeSessionMeta(const std::string & value, int32_t & timeout_ms, int64_t & last_touch_ms, std::array<uint8_t, 16> & passwd)
{
    timeout_ms = 0;
    last_touch_ms = 0;
    passwd.fill(0);

    auto read_field = [&](const char * key, std::string & out) -> bool
    {
        const std::string k = std::string(key) + "=";
        const auto pos = value.find(k);
        if (pos == std::string::npos)
            return false;
        const auto begin = pos + k.size();
        const auto end = value.find(';', begin);
        out = value.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
        return !out.empty();
    };

    std::string timeout_s;
    std::string last_s;
    std::string passwd_b64;
    if (!read_field("timeout", timeout_s) || !read_field("last", last_s) || !read_field("passwd", passwd_b64))
        return false;

    try
    {
        timeout_ms = std::stoi(timeout_s);
        last_touch_ms = std::stoll(last_s);
    }
    catch (...)
    {
        return false;
    }
    if (timeout_ms <= 0 || last_touch_ms <= 0)
        return false;

    std::string raw_passwd;
    if (!base64Decode(passwd_b64, raw_passwd) || raw_passwd.size() != passwd.size())
        return false;
    std::memcpy(passwd.data(), raw_passwd.data(), passwd.size());
    return true;
}

std::string encodeSessionAuthMeta(const std::unordered_set<std::string> & auth_ids)
{
    std::vector<std::string> items(auth_ids.begin(), auth_ids.end());
    std::sort(items.begin(), items.end());
    std::string out;
    for (const auto & token : items)
    {
        out += base64Encode(token);
        out.push_back('\n');
    }
    return out;
}

bool decodeSessionAuthMeta(const std::string & value, std::unordered_set<std::string> & auth_ids)
{
    auth_ids.clear();
    if (value.empty())
        return true;

    size_t start = 0;
    while (start < value.size())
    {
        size_t end = value.find('\n', start);
        if (end == std::string::npos)
            end = value.size();
        const std::string line = value.substr(start, end - start);
        if (!line.empty())
        {
            std::string decoded;
            if (!base64Decode(line, decoded))
                return false;
            auth_ids.insert(std::move(decoded));
        }
        start = end + 1;
    }
    return true;
}

std::string txidFromPrefixedKey(const std::string & key, const std::string & prefix)
{
    if (key.rfind(prefix, 0) != 0)
        return "";
    return key.substr(prefix.size());
}

bool parseTxidTerm(const std::string & txid, int64_t & term_out)
{
    const auto dash = txid.find('-');
    if (dash == std::string::npos || dash == 0)
        return false;
    try
    {
        term_out = std::stoll(txid.substr(0, dash));
        return true;
    }
    catch (...)
    {
        return false;
    }
}
}

ZkProtocolServer::ZkProtocolServer(Options options_)
    : options(std::move(options_))
{
    backend = zk::BackendFactory::create(options.backend_type, startup_error);
    session_manager.setSessionTimeoutMs(options.session_timeout_ms);
    const int64_t base_timeout = 900 + static_cast<int64_t>((options.port % 7) * 120);
    election_timeout_ms.store(base_timeout);
    last_leader_contact_ms.store(nowMs());
    if (options.node_role == "leader")
    {
        node_role_code.store(static_cast<int>(NodeRole::Leader));
    }
    else if (options.node_role == "follower")
    {
        node_role_code.store(static_cast<int>(NodeRole::Follower));
    }
    else
        node_role_code.store(static_cast<int>(NodeRole::Standalone));
    setPeerEndpoints(splitPeers(options.peers));
}

int ZkProtocolServer::setupListener()
{
    listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0)
    {
        std::cerr << "socket() failed: " << std::strerror(errno) << "\n";
        return 1;
    }

    int reuse = 1;
    if (::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0)
    {
        std::cerr << "setsockopt(SO_REUSEADDR) failed: " << std::strerror(errno) << "\n";
        return 1;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    if (::inet_pton(AF_INET, options.bind_host.c_str(), &addr.sin_addr) != 1)
    {
        std::cerr << "Invalid --bind-host IPv4 address: " << options.bind_host << "\n";
        return 2;
    }
    addr.sin_port = htons(static_cast<uint16_t>(options.port));

    if (::bind(listen_fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
        std::cerr << "bind() failed on port " << options.port << ": " << std::strerror(errno) << "\n";
        return 1;
    }

    if (::listen(listen_fd, 64) != 0)
    {
        std::cerr << "listen() failed: " << std::strerror(errno) << "\n";
        return 1;
    }

    return 0;
}

int ZkProtocolServer::setupAuxListener(int & fd, int port)
{
    fd = -1;
    if (port <= 0)
        return 0;

    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
    {
        std::cerr << "socket() failed for auxiliary listener: " << std::strerror(errno) << "\n";
        return 1;
    }

    int opt = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    if (::inet_pton(AF_INET, options.bind_host.c_str(), &addr.sin_addr) != 1)
    {
        std::cerr << "Invalid --bind-host IPv4 address: " << options.bind_host << "\n";
        return 2;
    }
    addr.sin_port = htons(static_cast<uint16_t>(port));

    if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
        std::cerr << "bind() failed on auxiliary port " << port << ": " << std::strerror(errno) << "\n";
        return 1;
    }

    if (::listen(fd, 16) != 0)
    {
        std::cerr << "listen() failed for auxiliary listener: " << std::strerror(errno) << "\n";
        return 1;
    }

    return 0;
}

int ZkProtocolServer::run()
{
    if (!backend)
    {
        std::cerr << startup_error << "\n";
        return 2;
    }

    const int setup_status = setupListener();
    if (setup_status != 0)
        return setup_status;
    int http_control_fd = -1;
    int prometheus_fd = -1;
    const int http_setup_status = setupAuxListener(http_control_fd, options.http_control_port);
    if (http_setup_status != 0)
    {
        if (listen_fd >= 0)
            ::close(listen_fd);
        return http_setup_status;
    }
    const int prometheus_setup_status = setupAuxListener(prometheus_fd, options.prometheus_port);
    if (prometheus_setup_status != 0)
    {
        if (http_control_fd >= 0)
            ::close(http_control_fd);
        if (listen_fd >= 0)
            ::close(listen_fd);
        return prometheus_setup_status;
    }

    loadConsensusState();
    loadPersistedReplicationLog();
    loadPersistedSessions();
    purgeEphemeralsOnStartup();
    recoverPendingFollower2pcTransactions();
    ensureKeeperSystemNodes();

    // Enter role only after persisted consensus state is loaded, otherwise
    // leader/follower entry hooks may clobber persisted term/commit metadata.
    if (getNodeRole() == NodeRole::Leader)
    {
        if (current_term.load() <= 0)
            current_term.store(1);
        onBecameLeader();
        renewLeaderLease();
    }
    else if (getNodeRole() == NodeRole::Follower)
    {
        onBecameFollower();
    }

    // Prefer persisted dynamic-reconfig peer list when available.
    const auto persisted_cfg = backend->metaGet("sys:reconfig:payload");
    if (persisted_cfg.error == zk::Error::ZOK && persisted_cfg.found && !persisted_cfg.value.empty())
    {
        const auto peers = parseReconfigPeers(persisted_cfg.value);
        if (persisted_cfg.value.find("server.") != std::string::npos || !peers.empty())
            setPeerEndpoints(peers);
    }
    recoverCoordinator2pcTransactions();
    startPeerHeartbeatThread();
    startElectionThread();
    if (http_control_fd >= 0)
        std::thread([this, http_control_fd] { auxHttpAcceptLoop(http_control_fd, false); }).detach();
    if (prometheus_fd >= 0)
        std::thread([this, prometheus_fd] { auxHttpAcceptLoop(prometheus_fd, true); }).detach();

    if (!options.ready_file.empty())
    {
        std::ofstream ready(options.ready_file);
        ready << "ready\n";
    }

    int code = 0;
    do
    {
        code = acceptAndServe();
    } while (code == 0 && !options.once);

    if (listen_fd >= 0)
        ::close(listen_fd);
    if (http_control_fd >= 0)
        ::close(http_control_fd);
    if (prometheus_fd >= 0)
        ::close(prometheus_fd);
    stop_background.store(true);
    stopPeerHeartbeatThread();
    stopElectionThread();

    return code;
}

void ZkProtocolServer::auxHttpAcceptLoop(int listen_fd_local, bool metrics_mode)
{
    while (!stop_background.load())
    {
        sockaddr_in peer{};
        socklen_t peer_len = sizeof(peer);
        const int client_fd = ::accept(listen_fd_local, reinterpret_cast<sockaddr *>(&peer), &peer_len);
        if (client_fd < 0)
        {
            if (stop_background.load())
                break;
            continue;
        }
        std::thread([this, client_fd, metrics_mode]
                    {
                        serveAuxHttpConnection(client_fd, metrics_mode);
                        ::close(client_fd);
                    })
            .detach();
    }
}

std::string ZkProtocolServer::buildPrometheusMetrics() const
{
    const auto role = getNodeRoleString();
    return
        "# HELP fdbkeeper_up Process liveness indicator.\n"
        "# TYPE fdbkeeper_up gauge\n"
        "fdbkeeper_up 1\n"
        "# HELP fdbkeeper_sessions Active session count.\n"
        "# TYPE fdbkeeper_sessions gauge\n"
        "fdbkeeper_sessions " + std::to_string(session_manager.count()) + "\n"
        "# HELP fdbkeeper_requests_total Total ZooKeeper protocol requests.\n"
        "# TYPE fdbkeeper_requests_total counter\n"
        "fdbkeeper_requests_total " + std::to_string(total_requests.load()) + "\n"
        "# HELP fdbkeeper_errors_total Total ZooKeeper protocol errors.\n"
        "# TYPE fdbkeeper_errors_total counter\n"
        "fdbkeeper_errors_total " + std::to_string(total_errors.load()) + "\n"
        "# HELP fdbkeeper_watch_notifications_total Total emitted watch notifications.\n"
        "# TYPE fdbkeeper_watch_notifications_total counter\n"
        "fdbkeeper_watch_notifications_total " + std::to_string(total_watch_notifications.load()) + "\n"
        "# HELP fdbkeeper_role Current node role as labeled gauge.\n"
        "# TYPE fdbkeeper_role gauge\n"
        "fdbkeeper_role{role=\"" + role + "\"} 1\n"
        "# HELP fdbkeeper_term Current consensus term.\n"
        "# TYPE fdbkeeper_term gauge\n"
        "fdbkeeper_term " + std::to_string(current_term.load()) + "\n"
        "# HELP fdbkeeper_commit_index Current commit index.\n"
        "# TYPE fdbkeeper_commit_index gauge\n"
        "fdbkeeper_commit_index " + std::to_string(commit_index.load()) + "\n";
}

std::string ZkProtocolServer::buildReadinessJson() const
{
    return
        "{"
        "\"status\":\"ok\","
        "\"role\":\"" + getNodeRoleString() + "\","
        "\"backend\":\"" + options.backend_type + "\","
        "\"sessions\":" + std::to_string(session_manager.count()) + ","
        "\"read_only\":" + std::string(isReadOnlyMode() ? "true" : "false")
        + "}";
}

void ZkProtocolServer::serveAuxHttpConnection(int client_fd, bool metrics_mode)
{
    char req[2048]{};
    const ssize_t n = ::read(client_fd, req, sizeof(req) - 1);
    if (n <= 0)
        return;

    const std::string request(req, static_cast<size_t>(n));
    const auto line_end = request.find("\r\n");
    const std::string first_line = request.substr(0, line_end);
    std::istringstream iss(first_line);
    std::string method;
    std::string path;
    iss >> method >> path;

    std::string status = "200 OK";
    std::string content_type = metrics_mode ? "text/plain; version=0.0.4; charset=utf-8" : "application/json";
    std::string body;
    if (method != "GET")
    {
        status = "405 Method Not Allowed";
        content_type = "text/plain; charset=utf-8";
        body = "method not allowed\n";
    }
    else if (metrics_mode)
    {
        if (path == "/metrics" || path == "/")
            body = buildPrometheusMetrics();
        else
        {
            status = "404 Not Found";
            content_type = "text/plain; charset=utf-8";
            body = "not found\n";
        }
    }
    else if (path == "/ready" || path == "/readyz" || path == "/health" || path == "/ping")
    {
        body = buildReadinessJson();
    }
    else if (path == "/metrics")
    {
        content_type = "text/plain; version=0.0.4; charset=utf-8";
        body = buildPrometheusMetrics();
    }
    else
    {
        status = "404 Not Found";
        content_type = "text/plain; charset=utf-8";
        body = "not found\n";
    }

    const std::string response =
        "HTTP/1.1 " + status + "\r\n"
        "Content-Type: " + content_type + "\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n\r\n"
        + body;
    (void)writeExact(client_fd, response.data(), response.size());
}

void ZkProtocolServer::purgeEphemeralsOnStartup()
{
    if (!backend)
        return;

    std::vector<std::string> to_remove;
    std::function<void(const std::string &)> walk = [&](const std::string & path)
    {
        auto listed = backend->list(path, zk::ListRequestType::ALL);
        if (listed.error != zk::Error::ZOK)
            return;
        for (const auto & child : listed.names)
        {
            const std::string child_path = (path == "/") ? "/" + child : path + "/" + child;
            walk(child_path);
        }
        if (path != "/")
        {
            auto ex = backend->exists(path);
            if (ex.error == zk::Error::ZOK && ex.stat.ephemeralOwner != 0 && !session_manager.hasSession(ex.stat.ephemeralOwner))
                to_remove.push_back(path);
        }
    };

    walk("/");
    for (const auto & path : to_remove)
        (void)backend->remove(path, -1);
}

void ZkProtocolServer::ensureKeeperSystemNodes()
{
    if (!backend)
        return;

    const auto ensure_node = [&](const std::string & path, const std::string & data)
    {
        const auto created = backend->create(path, data, false, false, true, 0);
        if (created.error != zk::Error::ZOK)
            return;
        (void)backend->set(path, data, -1);
    };

    const auto persisted_cfg = backend->metaGet("sys:reconfig:payload");
    const std::string config_data = (persisted_cfg.error == zk::Error::ZOK && persisted_cfg.found) ? persisted_cfg.value : "";
    const char * az = std::getenv("FDBKEEPER_AVAILABILITY_ZONE");
    const std::string az_data = (az && *az) ? std::string(az) : "";
    const std::string feature_flags(1, static_cast<char>(0xF0)); // filtered_list + multi_read + check_not_exists + create_if_not_exists
    const auto readonly_acl_blob = [&]() -> std::string
    {
        std::vector<uint8_t> out;
        appendI32(out, 1); // one acl entry
        appendI32(out, 1); // READ
        appendString(out, "world");
        appendString(out, "anyone");
        return std::string(reinterpret_cast<const char *>(out.data()), out.size());
    }();
    const auto protect_keeper_node = [&](const std::string & path)
    {
        (void)backend->metaSet("acl:" + path, readonly_acl_blob);
        (void)backend->metaSet("aclv:" + path, "0");
    };

    ensure_node("/keeper", "");
    ensure_node("/keeper/api_version", "2");
    ensure_node("/keeper/feature_flags", feature_flags);
    ensure_node("/keeper/config", config_data);
    ensure_node("/keeper/availability_zone", az_data);
    protect_keeper_node("/keeper");
    protect_keeper_node("/keeper/api_version");
    protect_keeper_node("/keeper/feature_flags");
    protect_keeper_node("/keeper/config");
    protect_keeper_node("/keeper/availability_zone");
}

int ZkProtocolServer::acceptAndServe()
{
    sockaddr_in peer{};
    socklen_t peer_len = sizeof(peer);

    const int client_fd = ::accept(listen_fd, reinterpret_cast<sockaddr *>(&peer), &peer_len);
    if (client_fd < 0)
    {
        std::cerr << "accept() failed: " << std::strerror(errno) << "\n";
        return 1;
    }

    char peer_ip_buf[INET_ADDRSTRLEN]{};
    std::string client_ip = "127.0.0.1";
    if (::inet_ntop(AF_INET, &peer.sin_addr, peer_ip_buf, sizeof(peer_ip_buf)) != nullptr)
        client_ip = peer_ip_buf;

    if (options.once)
    {
        const int rc = serveConnection(client_fd, client_ip);
        ::close(client_fd);
        return rc;
    }

    std::thread([this, client_fd, client_ip = std::move(client_ip)]
                {
                    (void)serveConnection(client_fd, client_ip);
                    ::close(client_fd);
                })
        .detach();
    return 0;
}

int ZkProtocolServer::serveConnection(int client_fd, std::string client_ip)
{
    uint8_t header[4]{};
    if (!readExact(client_fd, header, sizeof(header)))
        return 0;

    const uint32_t first_u32 = readU32BE(header);
    const int32_t first_i32 = static_cast<int32_t>(first_u32);

    const bool effective_read_only = isReadOnlyMode();
    const std::string server_state = getNodeRoleString();

    if (first_u32 == kRuokCmd)
    {
        static constexpr char kImok[] = "imok";
        if (!writeExact(client_fd, kImok, sizeof(kImok) - 1))
            return 1;
        return 0;
    }
    if (first_u32 == kMntrCmd)
    {
        const std::string body =
            "zk_version\tfdbkeeper-service\n"
            "zk_server_state\t" + server_state + "\n"
            "zk_num_alive_connections\t" + std::to_string(session_manager.count()) + "\n"
            + "zk_outstanding_requests\t0\n"
            + "zk_packets_received\t" + std::to_string(total_requests.load()) + "\n"
            + "zk_packets_sent\t" + std::to_string(total_requests.load()) + "\n"
            + "zk_error_count\t" + std::to_string(total_errors.load()) + "\n"
            + "zk_watch_notifications\t" + std::to_string(total_watch_notifications.load()) + "\n"
            + "zk_current_term\t" + std::to_string(current_term.load()) + "\n"
            + "zk_last_committed_idx\t" + std::to_string(commit_index.load()) + "\n";
        if (!writeExact(client_fd, body.data(), body.size()))
            return 1;
        return 0;
    }
    if (first_u32 == kStatCmd)
    {
        const std::string body =
            "Zookeeper version: fdbkeeper-service\n"
            "Clients: " + std::to_string(session_manager.count()) + "\n"
            "Requests: " + std::to_string(total_requests.load()) + "\n"
            "Errors: " + std::to_string(total_errors.load()) + "\n";
        if (!writeExact(client_fd, body.data(), body.size()))
            return 1;
        return 0;
    }
    if (first_u32 == kRaftCmd)
    {
        const auto peer_snapshot = getPeerEndpointsSnapshot();
        size_t repl_log_size = 0;
        int64_t repl_next_idx = 1;
        int64_t repl_peer_min = 0;
        int64_t repl_peer_max = 0;
        size_t repl_peer_count = 0;
        {
            std::lock_guard lock(replication_mutex);
            repl_log_size = replication_log.size();
            repl_next_idx = replication_next_idx.load();
            repl_peer_count = peer_replicated_idx.size();
            bool first = true;
            for (const auto & [_, idx] : peer_replicated_idx)
            {
                if (first)
                {
                    repl_peer_min = idx;
                    repl_peer_max = idx;
                    first = false;
                }
                else
                {
                    repl_peer_min = std::min(repl_peer_min, idx);
                    repl_peer_max = std::max(repl_peer_max, idx);
                }
            }
        }
        const std::string body =
            "role=" + server_state + "\n"
            + "term=" + std::to_string(current_term.load()) + "\n"
            + "commit_index=" + std::to_string(commit_index.load()) + "\n"
            + "last_applied=" + std::to_string(last_applied.load()) + "\n"
            + "known_peers=" + std::to_string(peer_snapshot.size()) + "\n"
            + "alive_peers=" + std::to_string(alive_peers.load()) + "\n"
            + "replication_log_size=" + std::to_string(repl_log_size) + "\n"
            + "replication_next_idx=" + std::to_string(repl_next_idx) + "\n"
            + "replication_peer_count=" + std::to_string(repl_peer_count) + "\n"
            + "replication_peer_min_idx=" + std::to_string(repl_peer_min) + "\n"
            + "replication_peer_max_idx=" + std::to_string(repl_peer_max) + "\n"
            + "replication_force_snapshot=" + std::to_string(replication_force_snapshot.load() ? 1 : 0) + "\n";
        if (!writeExact(client_fd, body.data(), body.size()))
            return 1;
        return 0;
    }
    if (first_u32 == kRplgCmd)
    {
        uint8_t len_buf[4]{};
        if (!readExact(client_fd, len_buf, sizeof(len_buf)))
            return 1;
        const int32_t payload_len = readI32BE(len_buf);
        if (payload_len < 0 || payload_len > (1 << 20))
            return 1;
        std::vector<uint8_t> payload(static_cast<size_t>(payload_len));
        if (!readExact(client_fd, payload.data(), payload.size()))
            return 1;
        const std::string msg(payload.begin(), payload.end());

        auto parse_i64 = [&](const char * key, int64_t & out) -> bool
        {
            const std::string token = std::string(key) + "=";
            const auto p = msg.find(token);
            if (p == std::string::npos)
                return false;
            auto end = msg.find(';', p);
            if (end == std::string::npos)
                end = msg.size();
            try
            {
                out = std::stoll(msg.substr(p + token.size(), end - (p + token.size())));
                return true;
            }
            catch (...)
            {
                return false;
            }
        };

        int64_t peer_term = 0;
        int64_t peer_commit = 0;
        int64_t peer_applied = 0;
        if (!parse_i64("term", peer_term) || !parse_i64("commit", peer_commit) || !parse_i64("applied", peer_applied))
            return 1;
        auto parse_str = [&](const char * key, std::string & out) -> bool
        {
            const std::string token = std::string(key) + "=";
            const auto p = msg.find(token);
            if (p == std::string::npos)
                return false;
            auto end = msg.find(';', p);
            if (end == std::string::npos)
                end = msg.size();
            out = msg.substr(p + token.size(), end - (p + token.size()));
            return true;
        };
        std::string mode = "snapshot";
        {
            const std::string token = "mode=";
            const auto p = msg.find(token);
            if (p != std::string::npos)
            {
                auto end = msg.find(';', p);
                if (end == std::string::npos)
                    end = msg.size();
                mode = msg.substr(p + token.size(), end - (p + token.size()));
            }
        }
        const bool two_phase_mode = (mode == "tx_prepare" || mode == "tx_commit" || mode == "tx_abort");
        if (two_phase_mode && getNodeRole() != NodeRole::Follower)
        {
            static constexpr char kErr[] = "er";
            if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                return 1;
            return 0;
        }

        // Apply replicated snapshot only on follower nodes.
        // Payload format after header line(s): "n:<path>\t<base64_data>\n"
        if (getNodeRole() == NodeRole::Follower)
        {
            const int64_t local_term = current_term.load();
            if (peer_term < local_term)
            {
                static constexpr char kErr[] = "er";
                if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                    return 1;
                return 0;
            }
            if (peer_term > local_term)
            {
                current_term.store(peer_term);
                persistConsensusState();
            }

            if (mode == "tx_prepare")
            {
                std::string txid;
                if (!parse_str("txid", txid) || txid.empty())
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }

                const std::string pending_key = std::string(k2pcPendingPrefix) + txid;
                const std::string state_key = std::string(k2pcFollowerStatePrefix) + txid;
                const auto state = backend->metaGet(state_key);
                if (state.error != zk::Error::ZOK)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
                if (state.found && state.value == "committed")
                {
                    static constexpr char kAck[] = "ok";
                    if (!writeExact(client_fd, kAck, sizeof(kAck) - 1))
                        return 1;
                    return 0;
                }
                if (state.found && state.value == "aborted")
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }

                std::vector<std::string> lines;
                std::istringstream dss(msg);
                std::string dline;
                bool decode_ok = true;
                while (std::getline(dss, dline))
                {
                    if (dline.rfind("d:", 0) != 0)
                        continue;
                    std::string decoded;
                    if (!base64Decode(dline.substr(2), decoded))
                    {
                        decode_ok = false;
                        break;
                    }
                    lines.push_back(std::move(decoded));
                }
                if (!decode_ok)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }

                std::string pending;
                for (const auto & line : lines)
                {
                    pending += line;
                    pending.push_back('\n');
                }
                const auto w = backend->metaSet(pending_key, pending);
                if (w.error != zk::Error::ZOK)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
                const auto sw = backend->metaSet(state_key, "prepared");
                if (sw.error != zk::Error::ZOK)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
            }
            else if (mode == "tx_commit")
            {
                std::string txid;
                if (!parse_str("txid", txid) || txid.empty())
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
                const std::string pending_key = std::string(k2pcPendingPrefix) + txid;
                const std::string state_key = std::string(k2pcFollowerStatePrefix) + txid;
                const auto state = backend->metaGet(state_key);
                if (state.error != zk::Error::ZOK)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
                if (state.found && state.value == "committed")
                {
                    static constexpr char kAck[] = "ok";
                    if (!writeExact(client_fd, kAck, sizeof(kAck) - 1))
                        return 1;
                    return 0;
                }
                if (state.found && state.value == "aborted")
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }

                const auto got = backend->metaGet(pending_key);
                if (got.error != zk::Error::ZOK)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
                if (!got.found)
                {
                    // Do not ack out-of-order commit when prepare is missing.
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }

                {
                    std::vector<std::string> lines;
                    std::istringstream pss(got.value);
                    std::string line;
                    while (std::getline(pss, line))
                    {
                        if (!line.empty())
                            lines.push_back(line);
                    }

                    bool apply_ok = backend->beginAtomic();
                    bool session_meta_updated = false;
                    if (apply_ok)
                        apply_ok = applyReplicationDeltaLines(*backend, lines, session_meta_updated);
                    if (apply_ok)
                        apply_ok = backend->commitAtomic();
                    else
                        (void)backend->rollbackAtomic();

                    if (!apply_ok)
                    {
                        static constexpr char kErr[] = "er";
                        if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                            return 1;
                        return 0;
                    }

                    const auto sw = backend->metaSet(state_key, "committed");
                    if (sw.error != zk::Error::ZOK)
                    {
                        static constexpr char kErr[] = "er";
                        if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                            return 1;
                        return 0;
                    }
                    (void)backend->metaDelete(pending_key);
                    if (session_meta_updated)
                        reloadPersistedSessionsAndAuth();
                }
            }
            else if (mode == "tx_abort")
            {
                std::string txid;
                if (!parse_str("txid", txid) || txid.empty())
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
                const std::string pending_key = std::string(k2pcPendingPrefix) + txid;
                const std::string state_key = std::string(k2pcFollowerStatePrefix) + txid;
                const auto state = backend->metaGet(state_key);
                if (state.error != zk::Error::ZOK)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
                if (state.found && state.value == "committed")
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
                (void)backend->metaDelete(pending_key);
                const auto sw = backend->metaSet(state_key, "aborted");
                if (sw.error != zk::Error::ZOK)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
            }
            else
            {
            std::vector<std::pair<std::string, std::string>> replicated_nodes;
            std::vector<std::pair<std::string, std::string>> replicated_meta;
            std::istringstream iss(msg);
            std::string line;
            while (std::getline(iss, line))
            {
                if (line.rfind("n:", 0) != 0 && line.rfind("m:", 0) != 0)
                    continue;
                const auto tab = line.find('\t');
                if (tab == std::string::npos || tab <= 2)
                    continue;
                const std::string key = line.substr(2, tab - 2);
                std::string decoded;
                if (!base64Decode(line.substr(tab + 1), decoded))
                    continue;
                if (line.rfind("n:", 0) == 0)
                    replicated_nodes.emplace_back(key, decoded);
                else
                    replicated_meta.emplace_back(key, decoded);
            }

            if (mode == "delta")
            {
                bool delta_apply_ok = true;
                bool session_meta_updated = false;
                std::istringstream dss(msg);
                std::string dline;
                while (std::getline(dss, dline))
                {
                    if (dline.rfind("d:", 0) != 0)
                        continue;
                    std::string decoded;
                    if (!base64Decode(dline.substr(2), decoded))
                    {
                        delta_apply_ok = false;
                        break;
                    }
                    if (!applyReplicationDeltaLine(*backend, decoded, session_meta_updated))
                    {
                        delta_apply_ok = false;
                        break;
                    }
                }
                if (delta_apply_ok && session_meta_updated)
                    reloadPersistedSessionsAndAuth();
                if (!delta_apply_ok)
                {
                    static constexpr char kErr[] = "er";
                    if (!writeExact(client_fd, kErr, sizeof(kErr) - 1))
                        return 1;
                    return 0;
                }
            }
            else if (!replicated_nodes.empty() || !replicated_meta.empty())
            {
                std::vector<std::string> existing_paths;
                std::function<void(const std::string &)> collect_paths = [&](const std::string & path)
                {
                    const auto listed = backend->list(path, zk::ListRequestType::ALL);
                    if (listed.error != zk::Error::ZOK)
                        return;
                    for (const auto & child : listed.names)
                    {
                        const std::string child_path = (path == "/") ? "/" + child : path + "/" + child;
                        existing_paths.push_back(child_path);
                        collect_paths(child_path);
                    }
                };
                collect_paths("/");

                std::sort(existing_paths.begin(), existing_paths.end(), [](const std::string & a, const std::string & b)
                {
                    return a.size() > b.size();
                });
                for (const auto & p : existing_paths)
                {
                    (void)backend->remove(p, -1);
                    (void)backend->metaDelete("acl:" + p);
                    (void)backend->metaDelete("aclv:" + p);
                    (void)backend->metaDelete("ctr:" + p);
                }
                (void)backend->metaDelete("sys:reconfig:payload");
                (void)backend->metaDelete("sys:reconfig:version");
                const auto session_meta = backend->metaListPrefix("sys:session:");
                if (session_meta.error == zk::Error::ZOK)
                {
                    for (const auto & [k, _] : session_meta.entries)
                        (void)backend->metaDelete(k);
                }
                const auto session_auth_meta = backend->metaListPrefix("sys:session_auth:");
                if (session_auth_meta.error == zk::Error::ZOK)
                {
                    for (const auto & [k, _] : session_auth_meta.entries)
                        (void)backend->metaDelete(k);
                }
                const auto coord_meta = backend->metaListPrefix(k2pcCoordPrefix);
                if (coord_meta.error == zk::Error::ZOK)
                {
                    for (const auto & [k, _] : coord_meta.entries)
                        (void)backend->metaDelete(k);
                }
                const auto pending_meta = backend->metaListPrefix(k2pcPendingPrefix);
                if (pending_meta.error == zk::Error::ZOK)
                {
                    for (const auto & [k, _] : pending_meta.entries)
                        (void)backend->metaDelete(k);
                }
                const auto fstate_meta = backend->metaListPrefix(k2pcFollowerStatePrefix);
                if (fstate_meta.error == zk::Error::ZOK)
                {
                    for (const auto & [k, _] : fstate_meta.entries)
                        (void)backend->metaDelete(k);
                }

                std::sort(replicated_nodes.begin(), replicated_nodes.end(), [](const auto & a, const auto & b)
                {
                    return a.first.size() < b.first.size();
                });
                for (const auto & [path, data] : replicated_nodes)
                    (void)backend->create(path, data, false, false, true, 0);
                for (const auto & [meta_key, meta_val] : replicated_meta)
                    (void)backend->metaSet(meta_key, meta_val);
                reloadPersistedSessionsAndAuth();
            }
            }
        }

        if (peer_term > current_term.load())
        {
            current_term.store(peer_term);
            persistConsensusState();
        }
        if (peer_term >= current_term.load() && getNodeRole() != NodeRole::Leader)
            last_leader_contact_ms.store(nowMs());
        if (peer_commit > commit_index.load())
        {
            commit_index.store(peer_commit);
            persistConsensusState();
        }
        if (peer_applied > last_applied.load())
        {
            last_applied.store(peer_applied);
            persistConsensusState();
        }
        static constexpr char kAck[] = "ok";
        if (!writeExact(client_fd, kAck, sizeof(kAck) - 1))
            return 1;
        return 0;
    }
    if (first_u32 == kRhbTCmd)
    {
        uint8_t len_buf[4]{};
        if (!readExact(client_fd, len_buf, sizeof(len_buf)))
            return 1;
        const int32_t payload_len = readI32BE(len_buf);
        if (payload_len < 0 || payload_len > 4096)
            return 1;
        std::vector<uint8_t> payload(static_cast<size_t>(payload_len));
        if (!readExact(client_fd, payload.data(), payload.size()))
            return 1;
        const std::string msg(payload.begin(), payload.end());

        auto parse_i64 = [&](const char * key, int64_t & out) -> bool
        {
            const std::string token = std::string(key) + "=";
            const auto p = msg.find(token);
            if (p == std::string::npos)
                return false;
            auto end = msg.find(';', p);
            if (end == std::string::npos)
                end = msg.size();
            try
            {
                out = std::stoll(msg.substr(p + token.size(), end - (p + token.size())));
                return true;
            }
            catch (...)
            {
                return false;
            }
        };

        int64_t leader_term = 0;
        if (!parse_i64("term", leader_term))
            return 1;
        const auto self_role = getNodeRole();
        if (leader_term > current_term.load() || (leader_term == current_term.load() && self_role != NodeRole::Leader))
        {
            if (leader_term > current_term.load())
            {
                current_term.store(leader_term);
                persistConsensusState();
            }
            if (getNodeRole() != NodeRole::Follower)
            {
                node_role_code.store(static_cast<int>(NodeRole::Follower));
                onBecameFollower();
            }
            last_leader_contact_ms.store(nowMs());
            const std::string ack = "ok;term=" + std::to_string(current_term.load()) + ";";
            if (!writeExact(client_fd, ack.data(), ack.size()))
                return 1;
            return 0;
        }
        const std::string no = "no;term=" + std::to_string(current_term.load()) + ";";
        if (!writeExact(client_fd, no.data(), no.size()))
            return 1;
        return 0;
    }
    if (first_u32 == kRVotCmd)
    {
        uint8_t len_buf[4]{};
        if (!readExact(client_fd, len_buf, sizeof(len_buf)))
            return 1;
        const int32_t payload_len = readI32BE(len_buf);
        if (payload_len < 0 || payload_len > 4096)
            return 1;
        std::vector<uint8_t> payload(static_cast<size_t>(payload_len));
        if (!readExact(client_fd, payload.data(), payload.size()))
            return 1;
        const std::string msg(payload.begin(), payload.end());

        auto parse_i64 = [&](const char * key, int64_t & out) -> bool
        {
            const std::string token = std::string(key) + "=";
            const auto p = msg.find(token);
            if (p == std::string::npos)
                return false;
            auto end = msg.find(';', p);
            if (end == std::string::npos)
                end = msg.size();
            try
            {
                out = std::stoll(msg.substr(p + token.size(), end - (p + token.size())));
                return true;
            }
            catch (...)
            {
                return false;
            }
        };
        auto parse_str = [&](const char * key, std::string & out) -> bool
        {
            const std::string token = std::string(key) + "=";
            const auto p = msg.find(token);
            if (p == std::string::npos)
                return false;
            auto end = msg.find(';', p);
            if (end == std::string::npos)
                end = msg.size();
            out = msg.substr(p + token.size(), end - (p + token.size()));
            return true;
        };

        int64_t candidate_term = 0;
        std::string candidate_id;
        if (!parse_i64("term", candidate_term) || !parse_str("candidate", candidate_id))
            return 1;

        bool grant = false;
        {
            std::lock_guard lock(election_mutex);
            if (candidate_term > current_term.load())
            {
                current_term.store(candidate_term);
                voted_for_term.store(0);
                voted_for_candidate.clear();
                node_role_code.store(static_cast<int>(NodeRole::Follower));
                onBecameFollower();
                persistConsensusState();
            }
            if (candidate_term == current_term.load())
            {
                if (voted_for_term.load() < candidate_term || voted_for_candidate == candidate_id)
                {
                    voted_for_term.store(candidate_term);
                    voted_for_candidate = candidate_id;
                    grant = true;
                    last_leader_contact_ms.store(nowMs());
                    persistConsensusState();
                }
            }
        }

        const std::string resp = (grant ? "yes;term=" : "no;term=") + std::to_string(current_term.load()) + ";";
        if (!writeExact(client_fd, resp.data(), resp.size()))
            return 1;
        return 0;
    }
    if (first_u32 == kIsroCmd)
    {
        static constexpr char kRw[] = "rw";
        static constexpr char kRo[] = "ro";
        const char * msg = effective_read_only ? kRo : kRw;
        const size_t len = effective_read_only ? (sizeof(kRo) - 1) : (sizeof(kRw) - 1);
        if (!writeExact(client_fd, msg, len))
            return 1;
        return 0;
    }
    if (first_u32 == kConfCmd)
    {
        const std::string body =
            "server_id=1\n"
            "server_state=" + server_state + "\n"
            "session_timeout_ms=" + std::to_string(options.session_timeout_ms) + "\n";
        if (!writeExact(client_fd, body.data(), body.size()))
            return 1;
        return 0;
    }
    if (first_u32 == kConsCmd || first_u32 == kSrvrCmd || first_u32 == kWchsCmd || first_u32 == kWchcCmd || first_u32 == kWchpCmd || first_u32 == kEnviCmd || first_u32 == kDumpCmd
        || first_u32 == kSrstCmd || first_u32 == kCrstCmd || first_u32 == kDirsCmd || first_u32 == kRcvrCmd || first_u32 == kApivCmd || first_u32 == kCsnpCmd
        || first_u32 == kLgifCmd || first_u32 == kRqldCmd || first_u32 == kRclcCmd || first_u32 == kClrsCmd || first_u32 == kFtflCmd || first_u32 == kYdldCmd)
    {
        size_t data_watch_count = 0;
        size_t child_watch_count = 0;
        size_t persistent_watch_count = 0;
        size_t persistent_recursive_watch_count = 0;
        size_t data_watch_path_count = 0;
        size_t child_watch_path_count = 0;
        size_t persistent_watch_path_count = 0;
        size_t persistent_recursive_watch_path_count = 0;
        {
            std::lock_guard lock(watch_mutex);
            for (const auto & [_, sessions] : data_watches_by_path)
                data_watch_count += sessions.size();
            for (const auto & [_, sessions] : child_watches_by_path)
                child_watch_count += sessions.size();
            for (const auto & [_, sessions] : persistent_watches_by_path)
                persistent_watch_count += sessions.size();
            for (const auto & [_, sessions] : persistent_recursive_watches_by_path)
                persistent_recursive_watch_count += sessions.size();
            data_watch_path_count = data_watches_by_path.size();
            child_watch_path_count = child_watches_by_path.size();
            persistent_watch_path_count = persistent_watches_by_path.size();
            persistent_recursive_watch_path_count = persistent_recursive_watches_by_path.size();
        }

        std::string body;
        if (first_u32 == kConsCmd)
        {
            std::lock_guard lock(metadata_mutex);
            for (const auto & [sid, ip] : session_client_ips)
                body += "sid=0x" + sessionIdHex(sid) + " ip=" + ip + "\n";
            if (body.empty())
                body = "No client connections\n";
        }
        else if (first_u32 == kSrvrCmd)
        {
            std::function<int64_t(const std::string &)> count_nodes = [&](const std::string & path) -> int64_t
            {
                const auto listed = backend->list(path, zk::ListRequestType::ALL);
                if (listed.error != zk::Error::ZOK)
                    return 0;
                int64_t total = 1;
                for (const auto & child : listed.names)
                {
                    const std::string child_path = (path == "/") ? "/" + child : path + "/" + child;
                    total += count_nodes(child_path);
                }
                return total;
            };
            const int64_t node_count = count_nodes("/");
            body =
                "Zookeeper version: fdbkeeper-service\n"
                "Mode: " + server_state + "\n"
                "Node count: " + std::to_string(node_count) + "\n";
        }
        else if (first_u32 == kWchsCmd)
        {
            body =
                "watch_count\t" + std::to_string(data_watch_count + child_watch_count + persistent_watch_count + persistent_recursive_watch_count) + "\n"
                + "data_watch_path_count\t" + std::to_string(data_watch_path_count) + "\n"
                + "child_watch_path_count\t" + std::to_string(child_watch_path_count) + "\n"
                + "persistent_watch_path_count\t" + std::to_string(persistent_watch_path_count) + "\n"
                + "persistent_recursive_watch_path_count\t" + std::to_string(persistent_recursive_watch_path_count) + "\n";
        }
        else if (first_u32 == kWchcCmd)
        {
            std::lock_guard lock(watch_mutex);
            for (const auto & [sid, paths] : data_watch_paths_by_session)
            {
                body += "0x" + sessionIdHex(sid) + "\n";
                for (const auto & p : paths)
                    body += "\t" + p + "\n";
            }
            for (const auto & [sid, paths] : child_watch_paths_by_session)
            {
                body += "0x" + sessionIdHex(sid) + "\n";
                for (const auto & p : paths)
                    body += "\t" + p + " [child]\n";
            }
            for (const auto & [sid, paths] : persistent_watch_paths_by_session)
            {
                body += "0x" + sessionIdHex(sid) + "\n";
                for (const auto & p : paths)
                    body += "\t" + p + " [persistent]\n";
            }
            for (const auto & [sid, paths] : persistent_recursive_watch_paths_by_session)
            {
                body += "0x" + sessionIdHex(sid) + "\n";
                for (const auto & p : paths)
                    body += "\t" + p + " [persistent_recursive]\n";
            }
            if (body.empty())
                body = "No watches\n";
        }
        else if (first_u32 == kWchpCmd)
        {
            std::lock_guard lock(watch_mutex);
            for (const auto & [path, sessions] : data_watches_by_path)
            {
                body += path + "\n";
                for (const auto sid : sessions)
                    body += "\t0x" + sessionIdHex(sid) + "\n";
            }
            for (const auto & [path, sessions] : child_watches_by_path)
            {
                body += path + " [child]\n";
                for (const auto sid : sessions)
                    body += "\t0x" + sessionIdHex(sid) + "\n";
            }
            for (const auto & [path, sessions] : persistent_watches_by_path)
            {
                body += path + " [persistent]\n";
                for (const auto sid : sessions)
                    body += "\t0x" + sessionIdHex(sid) + "\n";
            }
            for (const auto & [path, sessions] : persistent_recursive_watches_by_path)
            {
                body += path + " [persistent_recursive]\n";
                for (const auto sid : sessions)
                    body += "\t0x" + sessionIdHex(sid) + "\n";
            }
            if (body.empty())
                body = "No watches\n";
        }
        else if (first_u32 == kEnviCmd)
        {
            body =
                "fdbkeeper.version=fdbkeeper-service\n"
                "os.name=unix\n"
                "session.timeout.ms=" + std::to_string(options.session_timeout_ms) + "\n"
                + "server.state=" + server_state + "\n";
        }
        else // dump
        {
            body =
                "Sessions(" + std::to_string(session_manager.count()) + "):\n"
                "Watches(data=" + std::to_string(data_watch_count) + ", child=" + std::to_string(child_watch_count) + ")\n";
        }
        if (first_u32 == kSrstCmd)
        {
            total_requests.store(0);
            total_errors.store(0);
            total_watch_notifications.store(0);
            body = "Server stats reset.\n";
        }
        else if (first_u32 == kCrstCmd)
        {
            body = "Connection stats reset.\n";
        }
        else if (first_u32 == kDirsCmd)
        {
            size_t log_bytes = 0;
            const auto logs = backend->metaListPrefix("sys:raft:log:");
            if (logs.error == zk::Error::ZOK)
            {
                for (const auto & [k, v] : logs.entries)
                    log_bytes += k.size() + v.size();
            }
            size_t snapshot_bytes = 0;
            const auto snap_meta = backend->metaGet("sys:raft:last_snapshot_payload");
            if (snap_meta.error == zk::Error::ZOK && snap_meta.found)
                snapshot_bytes = snap_meta.value.size();
            body =
                "snapshot_dir_size: " + std::to_string(snapshot_bytes) + "\n"
                + "log_dir_size: " + std::to_string(log_bytes) + "\n";
        }
        else if (first_u32 == kRcvrCmd)
        {
            replication_force_snapshot.store(true);
            body = "ok";
        }
        else if (first_u32 == kApivCmd)
        {
            // Keep compatibility with KeeperApiVersion::WITH_MULTI_READ.
            body = "2";
        }
        else if (first_u32 == kCsnpCmd)
        {
            const auto committed = commit_index.load();
            std::string payload =
                "term=" + std::to_string(current_term.load()) + ";"
                + "committed=" + std::to_string(committed) + ";"
                + "applied=" + std::to_string(last_applied.load()) + ";";
            (void)backend->metaSet("sys:raft:last_snapshot_idx", std::to_string(committed));
            (void)backend->metaSet("sys:raft:last_snapshot_payload", payload);
            body = std::to_string(committed);
        }
        else if (first_u32 == kLgifCmd)
        {
            const auto committed = commit_index.load();
            int64_t first_log_idx = 1;
            int64_t last_log_idx = committed;
            {
                std::lock_guard lock(replication_mutex);
                if (!replication_log.empty())
                {
                    first_log_idx = replication_log.front().idx;
                    last_log_idx = replication_log.back().idx;
                }
            }
            body =
                "first_log_idx\t" + std::to_string(first_log_idx) + "\n"
                + "first_log_term\t" + std::to_string(first_log_idx) + "\n"
                + "last_log_idx\t" + std::to_string(last_log_idx) + "\n"
                + "last_log_term\t" + std::to_string(current_term.load()) + "\n"
                + "last_committed_log_idx\t" + std::to_string(committed) + "\n"
                + "leader_committed_log_idx\t" + std::to_string(committed) + "\n"
                + "target_committed_log_idx\t" + std::to_string(committed) + "\n"
                + "last_snapshot_idx\t" + std::to_string([&]() -> int64_t
                {
                    const auto s = backend->metaGet("sys:raft:last_snapshot_idx");
                    if (s.error != zk::Error::ZOK || !s.found || s.value.empty())
                        return 0;
                    try
                    {
                        return std::stoll(s.value);
                    }
                    catch (...)
                    {
                        return 0;
                    }
                }()) + "\n";
        }
        else if (first_u32 == kRqldCmd)
        {
            const auto peers = getPeerEndpointsSnapshot();
            if (peers.empty())
            {
                node_role_code.store(static_cast<int>(NodeRole::Leader));
                current_term.fetch_add(1);
                onBecameLeader();
                renewLeaderLease();
                alive_peers.store(0);
            }
            else
            {
                bool elected = false;
                for (int attempt = 0; attempt < 3; ++attempt)
                {
                    if (runElectionRound())
                    {
                        elected = true;
                        break;
                    }
                    if (getNodeRole() == NodeRole::Leader)
                    {
                        elected = true;
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                if (!elected && getNodeRole() != NodeRole::Leader)
                {
                    // Keep historical rqld behavior: allow explicit local promotion
                    // even when peers are currently unreachable.
                    node_role_code.store(static_cast<int>(NodeRole::Leader));
                    current_term.fetch_add(1);
                    onBecameLeader();
                    elected = true;
                }
                if (elected && getNodeRole() == NodeRole::Leader)
                {
                    renewLeaderLease();
                    int64_t alive = 0;
                    for (const auto & peer : peers)
                    {
                        if (probePeer(peer))
                            ++alive;
                    }
                    alive_peers.store(alive);
                }
            }
            persistConsensusState();
            body = "Sent leadership request to leader.";
        }
        else if (first_u32 == kRclcCmd)
        {
            body = "ok";
        }
        else if (first_u32 == kClrsCmd)
        {
            body = "ok";
        }
        else if (first_u32 == kFtflCmd)
        {
            body =
                "filtered_list\t1\n"
                "multi_read\t1\n"
                "check_not_exists\t1\n"
                "create_if_not_exists\t1\n"
                "create_ttl\t1\n"
                "persistent_watch\t1\n"
                "persistent_recursive_watch\t1\n";
        }
        else if (first_u32 == kYdldCmd)
        {
            node_role_code.store(static_cast<int>(NodeRole::Follower));
            onBecameFollower();
            leader_lease_deadline_ms.store(0);
            body = "Sent yield leadership request to leader.";
        }

        if (!writeExact(client_fd, body.data(), body.size()))
            return 1;
        return 0;
    }

    if (first_i32 != kClientHandshakeLength && first_i32 != kClientHandshakeLengthReadonly)
    {
        std::cerr << "Unexpected first packet size/cmd: " << first_i32 << "\n";
        return 1;
    }

    std::vector<uint8_t> handshake(static_cast<size_t>(first_i32));
    if (!readExact(client_fd, handshake.data(), handshake.size()))
        return 1;

    if (handshake.size() < static_cast<size_t>(kClientHandshakeLength))
        return 1;

    const int32_t protocol_version = readI32BE(handshake.data());
    const bool compression_requested = (protocol_version == kZkProtocolVersionWithCompression);
    if (protocol_version != kZkProtocolVersion && !compression_requested)
    {
        std::cerr << "Unsupported protocol version: " << protocol_version << "\n";
        return 1;
    }
    const int32_t passwd_len = readI32BE(handshake.data() + 24);
    if (passwd_len != kPasswordLength)
    {
        std::cerr << "Unexpected password length in handshake: " << passwd_len << "\n";
        return 1;
    }

    int32_t requested_timeout_ms = readI32BE(handshake.data() + 12);
    if (requested_timeout_ms == 0)
        requested_timeout_ms = kDefaultSessionTimeoutMs;
    int32_t negotiated_timeout_ms = std::max(requested_timeout_ms, options.min_session_timeout_ms);
    negotiated_timeout_ms = std::min(negotiated_timeout_ms, options.max_session_timeout_ms);

    const int64_t requested_session_id = static_cast<int64_t>(readU64BE(handshake.data() + 16));
    std::array<uint8_t, 16> request_passwd{};
    std::memcpy(request_passwd.data(), handshake.data() + 28, request_passwd.size());
    int64_t session_id = 0;
    std::array<uint8_t, 16> session_passwd{};
    bool resume_failed = false;
    if (!options.reject_handshake)
    {
        auto load_persisted_session = [&](int64_t sid) -> bool
        {
            const auto persisted = backend->metaGet(sessionMetaKey(sid));
            if (persisted.error != zk::Error::ZOK || !persisted.found)
                return false;
            int32_t persisted_timeout_ms = 0;
            int64_t persisted_touch_ms = 0;
            std::array<uint8_t, 16> persisted_passwd{};
            if (!decodeSessionMeta(persisted.value, persisted_timeout_ms, persisted_touch_ms, persisted_passwd))
                return false;
            if (!session_manager.importSession(sid, persisted_touch_ms, persisted_timeout_ms))
                return false;
            {
                std::lock_guard lock(metadata_mutex);
                session_passwords[sid] = persisted_passwd;
                session_timeout_ms_by_id[sid] = persisted_timeout_ms;
                session_last_persist_ms[sid] = persisted_touch_ms;
            }
            const auto persisted_auth = backend->metaGet(sessionAuthMetaKey(sid));
            if (persisted_auth.error == zk::Error::ZOK && persisted_auth.found)
            {
                std::unordered_set<std::string> auth_ids;
                if (decodeSessionAuthMeta(persisted_auth.value, auth_ids) && !auth_ids.empty())
                {
                    std::lock_guard lock(metadata_mutex);
                    session_auth_ids[sid] = std::move(auth_ids);
                }
            }
            return true;
        };

        bool can_resume = false;
        if (requested_session_id > 0)
        {
            can_resume = session_manager.reopenSession(requested_session_id, negotiated_timeout_ms);
            if (!can_resume)
            {
                (void)load_persisted_session(requested_session_id);
                can_resume = session_manager.reopenSession(requested_session_id, negotiated_timeout_ms);
            }
        }

        if (requested_session_id > 0 && can_resume)
        {
            bool has_auth = false;
            {
                std::lock_guard lock(metadata_mutex);
                has_auth = session_auth_ids.contains(requested_session_id);
            }
            if (!has_auth)
            {
                const auto persisted_auth = backend->metaGet(sessionAuthMetaKey(requested_session_id));
                if (persisted_auth.error == zk::Error::ZOK && persisted_auth.found)
                {
                    std::unordered_set<std::string> auth_ids;
                    if (decodeSessionAuthMeta(persisted_auth.value, auth_ids) && !auth_ids.empty())
                    {
                        std::lock_guard lock(metadata_mutex);
                        session_auth_ids[requested_session_id] = std::move(auth_ids);
                    }
                }
            }
            bool passwd_ok = false;
            {
                std::lock_guard lock(metadata_mutex);
                auto it = session_passwords.find(requested_session_id);
                if (it != session_passwords.end() && it->second == request_passwd)
                {
                    passwd_ok = true;
                    session_passwd = it->second;
                }
            }
            if (passwd_ok)
            {
                session_id = requested_session_id;
                {
                    std::lock_guard lock(metadata_mutex);
                    session_timeout_ms_by_id[session_id] = negotiated_timeout_ms;
                    session_passwords[session_id] = session_passwd;
                }
                persistSessionState(session_id, negotiated_timeout_ms, session_passwd);
            }
            else
                resume_failed = true;
        }
        else
        {
            session_id = session_manager.openSession(negotiated_timeout_ms);
            session_passwd = generateSessionPassword();
            {
                std::lock_guard lock(metadata_mutex);
                session_passwords[session_id] = session_passwd;
                session_timeout_ms_by_id[session_id] = negotiated_timeout_ms;
            }
            persistSessionState(session_id, negotiated_timeout_ms, session_passwd);
        }
    }
    struct ConnectionGuard
    {
        ZkProtocolServer * server;
        int64_t sid;
        bool active = false;
        ~ConnectionGuard()
        {
            if (active)
                server->unregisterSessionConnection(sid);
        }
    } connection_guard{this, session_id, false};

    const bool client_has_readonly = (first_i32 == kClientHandshakeLengthReadonly);
    std::vector<uint8_t> reply;
    reply.resize(4 + (client_has_readonly ? kServerHandshakeLengthReadonly : kServerHandshakeLength), 0);
    writeI32BE(reply.data(), client_has_readonly ? kServerHandshakeLengthReadonly : kServerHandshakeLength);
    writeI32BE(reply.data() + 4, static_cast<uint32_t>(options.reject_handshake ? kProtocolVersionConnectionReject : (compression_requested ? kZkProtocolVersionWithCompression : kZkProtocolVersion)));
    writeI32BE(reply.data() + 8, static_cast<uint32_t>(negotiated_timeout_ms));
    writeU64BE(reply.data() + 12, static_cast<uint64_t>(session_id));
    if (session_id > 0)
        std::memcpy(reply.data() + 20, session_passwd.data(), session_passwd.size());
    if (client_has_readonly)
        reply[4 + kServerHandshakeLength] = 0;

    if (!writeExact(client_fd, reply.data(), reply.size()))
        return 1;
    if (options.reject_handshake)
        return 0;
    if (resume_failed || session_id == 0)
        return 0;
    registerSessionConnection(session_id, client_fd);
    connection_guard.active = true;
    {
        std::lock_guard lock(connections_mutex);
        auto it = session_connections.find(session_id);
        if (it != session_connections.end())
            it->second->compressed = compression_requested;
    }
    {
        std::lock_guard lock(metadata_mutex);
        session_client_ips[session_id] = std::move(client_ip);
    }

    while (true)
    {
        uint8_t len_buf[4]{};
        if (!readExact(client_fd, len_buf, sizeof(len_buf)))
            return 0;

        const int32_t packet_len = readI32BE(len_buf);
        if (packet_len <= 0 || packet_len > kMaxPacketSize)
        {
            std::cerr << "Invalid packet length: " << packet_len << "\n";
            return 1;
        }

        std::vector<uint8_t> packet_wire(static_cast<size_t>(packet_len));
        if (!readExact(client_fd, packet_wire.data(), packet_wire.size()))
            return 1;
        std::vector<uint8_t> packet;
        if (compression_requested)
        {
            if (!decompressPayload(packet_wire, packet))
                return 1;
        }
        else
        {
            packet = std::move(packet_wire);
        }

        std::vector<uint8_t> response;
        std::vector<std::vector<uint8_t>> watch_notifications;
        bool should_close = false;
        int rc = handleRequestPacket(session_id, packet, response, watch_notifications, should_close);
        if (rc != 0)
            return rc;

        if (!response.empty())
        {
            const bool sent = should_close
                ? writeExact(client_fd, response.data(), response.size())
                : sendFrameToSession(session_id, response);
            if (!sent)
                return 1;
        }

        for (const auto & frame : watch_notifications)
        {
            if (!sendFrameToSession(session_id, frame))
                return 1;
        }

        if (should_close)
        {
            connection_guard.active = false;
            clearSessionState(session_id);
            return 0;
        }
    }
}

int ZkProtocolServer::handleRequestPacket(
    int64_t session_id,
    const std::vector<uint8_t> & packet,
    std::vector<uint8_t> & response,
    std::vector<std::vector<uint8_t>> & watch_notifications,
    bool & should_close)
{
    maybeAutoDemoteLeader();
    reapExpiredSessions();
    total_requests.fetch_add(1);

    if (!session_manager.hasSession(session_id))
    {
        if (packet.size() >= 8)
        {
            const int32_t xid = readI32BE(packet.data());
            std::vector<uint8_t> frame;
            frame.reserve(4 + 16);
            appendI32(frame, 16);
            appendI32(frame, xid);
            appendI64(frame, 0);
            appendI32(frame, static_cast<int32_t>(zk::Error::ZSESSIONEXPIRED));
            response.swap(frame);
            total_errors.fetch_add(1);
        }
        should_close = true;
        return 0;
    }
    if (session_manager.touchSession(session_id))
        touchPersistedSession(session_id);

    if (packet.size() < 8)
        return 1;

    const int32_t xid = readI32BE(packet.data());
    const int32_t opnum = readI32BE(packet.data() + 4);
    should_close = false;
    std::unique_lock<std::mutex> state_lock;
    if (isStateChangingOp(opnum) || (xid == kCloseXid && opnum == kCloseOpNum))
        state_lock = std::unique_lock<std::mutex>(state_machine_mutex);
    struct StateChangingInflightGuard
    {
        std::atomic<int64_t> * counter = nullptr;
        explicit StateChangingInflightGuard(std::atomic<int64_t> * c) : counter(c)
        {
            if (counter)
                counter->fetch_add(1);
        }
        ~StateChangingInflightGuard()
        {
            if (counter)
                counter->fetch_sub(1);
        }
    } inflight_guard(state_lock.owns_lock() ? &state_changing_inflight : nullptr);

    if (xid == kCloseXid && opnum == kCloseOpNum)
    {
        should_close = true;
        return 0;
    }

    std::vector<uint8_t> payload;
    zk::Error error = zk::Error::ZOK;
    const bool state_changing_op = isStateChangingOp(opnum);
    // Keep single-op writes atomic so failed 2PC prepare can roll back locally.
    const bool atomic_single_write = true;
    bool atomic_single_started = false;
    bool atomic_multi_started = false;
    bool atomic_multi_defer_commit = false;
    std::string two_phase_txid;
    bool two_phase_prepare_ok = false;
    bool write_quorum_confirmed = false;
    const bool legacy_2pc_rpc = std::getenv("FDBKEEPER_2PC_LOG_COMMIT") == nullptr;
    const bool defer_local_commit_until_decision = state_changing_op && getNodeRole() == NodeRole::Leader && !legacy_2pc_rpc;
    const bool debug_errors = std::getenv("FDBKEEPER_DEBUG_ERRORS") != nullptr;
    size_t replication_log_mark_size = 0;
    int64_t replication_log_mark_next = 0;
    bool replication_log_marked = false;
    auto rollback_replication_log_to_mark = [&]()
    {
        if (!replication_log_marked)
            return;
        {
            std::lock_guard lock(replication_mutex);
            if (replication_log.size() > replication_log_mark_size)
                replication_log.resize(replication_log_mark_size);
            replication_next_idx.store(replication_log_mark_next);
            replication_force_snapshot.store(true);
        }
        truncatePersistedReplicationLogFrom(replication_log_mark_next);
    };

    if (options.fail_op_num != 0 && opnum == options.fail_op_num)
        error = zk::Error::ZSYSTEMERROR;
    if (error == zk::Error::ZOK && atomic_single_write)
        atomic_single_started = backend->beginAtomic();
    if (error == zk::Error::ZOK && state_changing_op && !atomic_single_started)
        error = zk::Error::ZCONNECTIONLOSS;
    if (error == zk::Error::ZOK && state_changing_op && getNodeRole() == NodeRole::Leader)
    {
        std::lock_guard lock(replication_mutex);
        replication_log_mark_size = replication_log.size();
        replication_log_mark_next = replication_next_idx.load();
        replication_log_marked = true;
    }

    size_t off = 8;
    std::vector<WatchEvent> pending_watch_events;
    auto default_acl = []() -> std::vector<AclEntry>
    {
        return {{31, "world", "anyone"}};
    };
    auto acl_meta_key = [](const std::string & path) -> std::string
    {
        return "acl:" + path;
    };
    auto acl_ver_meta_key = [](const std::string & path) -> std::string
    {
        return "aclv:" + path;
    };
    auto container_meta_key = [](const std::string & path) -> std::string
    {
        return "ctr:" + path;
    };
    auto read_acl_vector = [&](const std::vector<uint8_t> & in, size_t & offset, std::vector<AclEntry> & out) -> bool
    {
        if (offset + 4 > in.size())
            return false;
        const int32_t cnt = readI32BE(in.data() + offset);
        offset += 4;
        if (cnt < 0)
            return false;
        out.clear();
        out.reserve(static_cast<size_t>(cnt));
        for (int32_t i = 0; i < cnt; ++i)
        {
            if (offset + 4 > in.size())
                return false;
            AclEntry entry;
            entry.perms = readI32BE(in.data() + offset);
            offset += 4;
            if (!readString(in, offset, entry.scheme) || !readString(in, offset, entry.id))
                return false;
            out.push_back(std::move(entry));
        }
        return true;
    };
    auto encode_acl_vector = [&](const std::vector<AclEntry> & acl) -> std::string
    {
        std::vector<uint8_t> out;
        appendI32(out, static_cast<int32_t>(acl.size()));
        for (const auto & e : acl)
        {
            appendI32(out, e.perms);
            appendString(out, e.scheme);
            appendString(out, e.id);
        }
        return std::string(reinterpret_cast<const char *>(out.data()), out.size());
    };
    auto decode_acl_vector = [&](const std::string & encoded, std::vector<AclEntry> & out) -> bool
    {
        std::vector<uint8_t> tmp(encoded.begin(), encoded.end());
        size_t offset = 0;
        return read_acl_vector(tmp, offset, out) && offset == tmp.size();
    };
    auto get_acl_or_default = [&](const std::string & path, std::vector<AclEntry> & acl_out) -> zk::Error
    {
        auto mg = backend->metaGet(acl_meta_key(path));
        if (mg.error != zk::Error::ZOK)
            return mg.error;
        if (mg.found)
        {
            // If node data is already gone, ignore stale ACL metadata and fall back
            // to default ACL so read paths can return ZNONODE instead of ZNOAUTH.
            const auto ex = backend->exists(path);
            if (ex.error != zk::Error::ZOK && ex.error != zk::Error::ZNONODE)
                return ex.error;
            if (ex.error == zk::Error::ZNONODE)
            {
                acl_out = default_acl();
                return zk::Error::ZOK;
            }
        }
        if (!mg.found || mg.value.empty())
        {
            acl_out = default_acl();
            return zk::Error::ZOK;
        }
        if (!decode_acl_vector(mg.value, acl_out))
            acl_out = default_acl();
        return zk::Error::ZOK;
    };
    auto set_acl_for_path = [&](const std::string & path, const std::vector<AclEntry> & acl) -> zk::Error
    {
        auto mw = backend->metaSet(acl_meta_key(path), encode_acl_vector(acl));
        return mw.error;
    };
    auto erase_acl_for_path = [&](const std::string & path) -> zk::Error
    {
        auto mw = backend->metaDelete(acl_meta_key(path));
        return mw.error;
    };
    auto is_container_path = [&](const std::string & path, bool & is_container) -> zk::Error
    {
        is_container = false;
        auto mg = backend->metaGet(container_meta_key(path));
        if (mg.error != zk::Error::ZOK)
            return mg.error;
        is_container = mg.found;
        return zk::Error::ZOK;
    };
    auto mark_container_path = [&](const std::string & path) -> zk::Error
    {
        auto mw = backend->metaSet(container_meta_key(path), "1");
        return mw.error;
    };
    auto unmark_container_path = [&](const std::string & path) -> zk::Error
    {
        auto mw = backend->metaDelete(container_meta_key(path));
        return mw.error;
    };
    auto current_session_auth = [&](int64_t sid) -> std::unordered_set<std::string>
    {
        std::lock_guard lock(metadata_mutex);
        auto it = session_auth_ids.find(sid);
        if (it == session_auth_ids.end())
            return {};
        return it->second;
    };
    auto current_session_ip = [&](int64_t sid) -> std::string
    {
        std::lock_guard lock(metadata_mutex);
        auto it = session_client_ips.find(sid);
        if (it == session_client_ips.end())
            return "127.0.0.1";
        return it->second;
    };
    auto parse_ipv4_u32 = [](const std::string & ip, uint32_t & out) -> bool
    {
        in_addr addr{};
        if (::inet_pton(AF_INET, ip.c_str(), &addr) != 1)
            return false;
        out = ntohl(addr.s_addr);
        return true;
    };
    auto ip_match = [&](const std::string & acl_expr, const std::string & client_ip) -> bool
    {
        const auto slash = acl_expr.find('/');
        if (slash == std::string::npos)
            return acl_expr == client_ip;

        const std::string base_ip = acl_expr.substr(0, slash);
        const std::string mask_bits = acl_expr.substr(slash + 1);
        int bits = -1;
        try
        {
            bits = std::stoi(mask_bits);
        }
        catch (...)
        {
            return false;
        }
        if (bits < 0 || bits > 32)
            return false;

        uint32_t base = 0;
        uint32_t client = 0;
        if (!parse_ipv4_u32(base_ip, base) || !parse_ipv4_u32(client_ip, client))
            return false;

        if (bits == 0)
            return true;
        const uint32_t mask = 0xFFFFFFFFU << (32 - bits);
        return (base & mask) == (client & mask);
    };
    auto get_acl_version = [&](const std::string & path, int32_t & out_version) -> zk::Error
    {
        out_version = 0;
        auto mg = backend->metaGet(acl_ver_meta_key(path));
        if (mg.error != zk::Error::ZOK)
            return mg.error;
        if (!mg.found || mg.value.empty())
            return zk::Error::ZOK;
        try
        {
            out_version = std::stoi(mg.value);
        }
        catch (...)
        {
            out_version = 0;
        }
        return zk::Error::ZOK;
    };
    auto set_acl_version = [&](const std::string & path, int32_t version) -> zk::Error
    {
        auto mw = backend->metaSet(acl_ver_meta_key(path), std::to_string(version));
        return mw.error;
    };
    auto erase_acl_version = [&](const std::string & path) -> zk::Error
    {
        auto mw = backend->metaDelete(acl_ver_meta_key(path));
        return mw.error;
    };
    auto patch_stat_aversion = [&](const std::string & path, zk::Stat & st) -> zk::Error
    {
        int32_t av = 0;
        auto e = get_acl_version(path, av);
        if (e != zk::Error::ZOK)
            return e;
        st.aversion = av;
        return zk::Error::ZOK;
    };
    auto normalize_acl = [&](int64_t sid, std::vector<AclEntry> & acl) -> zk::Error
    {
        if (acl.empty())
        {
            acl = default_acl();
            return zk::Error::ZOK;
        }

        const auto auth = current_session_auth(sid);
        std::vector<AclEntry> normalized;
        normalized.reserve(acl.size() + auth.size());

        for (const auto & e : acl)
        {
            if (e.perms < 0 || (e.perms & ~31) != 0)
                return zk::Error::ZINVALIDACL;

            if (e.scheme == "world")
            {
                if (e.id != "anyone")
                    return zk::Error::ZINVALIDACL;
                normalized.push_back(e);
                continue;
            }

            if (e.scheme == "digest")
            {
                std::string user;
                std::string digest;
                if (!parseSchemeId(e.id, user, digest))
                    return zk::Error::ZINVALIDACL;
                normalized.push_back(e);
                continue;
            }

            if (e.scheme == "ip")
            {
                uint32_t ignored = 0;
                const auto slash = e.id.find('/');
                if (slash == std::string::npos)
                {
                    if (!parse_ipv4_u32(e.id, ignored))
                        return zk::Error::ZINVALIDACL;
                }
                else
                {
                    const std::string base_ip = e.id.substr(0, slash);
                    const std::string bits = e.id.substr(slash + 1);
                    int mask = -1;
                    try
                    {
                        mask = std::stoi(bits);
                    }
                    catch (...)
                    {
                        return zk::Error::ZINVALIDACL;
                    }
                    if (mask < 0 || mask > 32 || !parse_ipv4_u32(base_ip, ignored))
                        return zk::Error::ZINVALIDACL;
                }
                normalized.push_back(e);
                continue;
            }

            if (e.scheme == "auth")
            {
                if (!e.id.empty())
                    return zk::Error::ZINVALIDACL;
                if (auth.empty())
                    return zk::Error::ZINVALIDACL;

                for (const auto & token : auth)
                {
                    std::string scheme;
                    std::string id;
                    if (!parseSchemeId(token, scheme, id))
                        continue;
                    if (scheme == "super")
                        continue;
                    normalized.push_back({e.perms, scheme, id});
                }
                continue;
            }

            if (e.scheme.empty() || e.id.empty())
                return zk::Error::ZINVALIDACL;
            normalized.push_back(e);
        }

        if (normalized.empty())
            return zk::Error::ZINVALIDACL;
        acl = std::move(normalized);
        return zk::Error::ZOK;
    };
    auto check_acl_permission = [&](int64_t sid, const std::string & path, int32_t perm) -> zk::Error
    {
        auto auth = current_session_auth(sid);
        if (auth.empty())
        {
            const auto persisted_auth = backend->metaGet(sessionAuthMetaKey(sid));
            if (persisted_auth.error == zk::Error::ZOK && persisted_auth.found)
            {
                std::unordered_set<std::string> loaded_auth;
                if (decodeSessionAuthMeta(persisted_auth.value, loaded_auth) && !loaded_auth.empty())
                {
                    {
                        std::lock_guard lock(metadata_mutex);
                        session_auth_ids[sid] = loaded_auth;
                    }
                    auth = std::move(loaded_auth);
                }
            }
        }

        const char * super_digest = std::getenv("FDBKEEPER_SUPER_DIGEST");
        if (super_digest && *super_digest)
        {
            if (auth.contains(std::string("digest:") + super_digest))
                return zk::Error::ZOK;
            if (auth.contains("super:super"))
                return zk::Error::ZOK;
        }

        std::vector<AclEntry> acl;
        auto e = get_acl_or_default(path, acl);
        if (e != zk::Error::ZOK)
            return e;

        const std::string client_ip = current_session_ip(sid);
        for (const auto & entry : acl)
        {
            if ((entry.perms & perm) == 0)
                continue;
            if (entry.scheme == "world" && entry.id == "anyone")
                return zk::Error::ZOK;
            if (entry.scheme == "ip" && ip_match(entry.id, client_ip))
                return zk::Error::ZOK;
            if (auth.contains(entry.scheme + ":" + entry.id))
                return zk::Error::ZOK;
        }
        return zk::Error::ZNOAUTH;
    };
    if (isReadOnlyMode())
    {
        const auto is_read_only_op = [&](int32_t op) -> bool
        {
            return op == kOpExists
                || op == kOpGet
                || op == kOpGetAcl
                || op == kOpSimpleList
                || op == kOpList
                || op == kOpFilteredList
                || op == kOpCheck
                || op == kOpCheckNotExists
                || op == kOpCheckWatches
                || op == kOpSetWatches
                || op == kOpAddWatch
                || op == kOpSync
                || op == kPingOpNum;
        };
        if (!is_read_only_op(opnum))
            error = zk::Error::ZNOTREADONLY;
    }
    // Quorum/availability is decided by the bounded 2PC prepare/decision rounds below.

    if (error != zk::Error::ZOK)
    {
        // Failure injection path.
    }
    else if (xid == kPingXid && opnum == kPingOpNum)
    {
        // Heartbeat response has empty payload
    }
    else if (opnum == kOpAuth)
    {
        if (off + 4 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            off += 4; // auth type, currently ignored.
            std::string scheme;
            std::string auth;
            if (!readString(packet, off, scheme) || !readString(packet, off, auth))
                error = zk::Error::ZMARSHALLINGERROR;
            else
            {
                if (scheme.empty())
                {
                    error = zk::Error::ZAUTHFAILED;
                }
                else if (scheme == "digest")
                {
                    const auto pos = auth.find(':');
                    if (pos == std::string::npos || pos == 0 || pos + 1 >= auth.size())
                        error = zk::Error::ZAUTHFAILED;
                    else
                    {
                        const std::string user = auth.substr(0, pos);
                        const std::string pass = auth.substr(pos + 1);
                        const std::string digest_id = zkDigestId(user, pass);
                        {
                            std::lock_guard lock(metadata_mutex);
                            session_auth_ids[session_id].insert("digest:" + digest_id);
                            const char * super_digest = std::getenv("FDBKEEPER_SUPER_DIGEST");
                            if (super_digest && digest_id == super_digest)
                                session_auth_ids[session_id].insert("super:super");
                        }
                        error = zk::Error::ZOK;
                    }
                }
                else if (auth.empty())
                {
                    error = zk::Error::ZAUTHFAILED;
                }
                else
                {
                    std::lock_guard lock(metadata_mutex);
                    session_auth_ids[session_id].insert(scheme + ":" + auth);
                    if (scheme == "super" && auth == "super")
                        session_auth_ids[session_id].insert("super:super");
                    error = zk::Error::ZOK;
                }
                if (error == zk::Error::ZOK)
                    persistSessionAuthState(session_id);
            }
        }
    }
    else if (opnum == kOpSessionID)
    {
        if (off + 8 + 8 + 4 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const int64_t internal_id = static_cast<int64_t>(readU64BE(packet.data() + off));
            off += 8;
            int64_t requested_timeout = static_cast<int64_t>(readU64BE(packet.data() + off));
            off += 8;
            const int32_t server_id = readI32BE(packet.data() + off);
            if (requested_timeout <= 0)
                requested_timeout = kDefaultSessionTimeoutMs;
            int64_t negotiated_timeout = std::max<int64_t>(requested_timeout, options.min_session_timeout_ms);
            negotiated_timeout = std::min<int64_t>(negotiated_timeout, options.max_session_timeout_ms);
            const int64_t new_session_id = session_manager.openSession(static_cast<int32_t>(negotiated_timeout));

            appendI64(payload, internal_id);
            appendI64(payload, new_session_id);
            appendI32(payload, server_id);
            error = zk::Error::ZOK;
        }
    }
    else if (opnum == kOpSetWatches)
    {
        if (off + 8 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const int64_t relative_zxid = static_cast<int64_t>(readU64BE(packet.data() + off));
            off += 8;
            auto read_string_vector = [&](std::vector<std::string> & out) -> bool
            {
                if (off + 4 > packet.size())
                    return false;
                const int32_t n = readI32BE(packet.data() + off);
                off += 4;
                if (n < 0)
                {
                    out.clear();
                    return true;
                }
                out.clear();
                out.reserve(static_cast<size_t>(n));
                for (int32_t i = 0; i < n; ++i)
                {
                    std::string v;
                    if (!readString(packet, off, v))
                        return false;
                    out.push_back(std::move(v));
                }
                return true;
            };

            std::vector<std::string> data_watches;
            std::vector<std::string> exist_watches;
            std::vector<std::string> child_watches;
            if (!read_string_vector(data_watches) || !read_string_vector(exist_watches) || !read_string_vector(child_watches))
            {
                error = zk::Error::ZMARSHALLINGERROR;
            }
            else
            {
                auto restore_or_replay = [&](const std::string & path, int watch_kind) -> void
                {
                    int64_t replay_zxid = 0;
                    int32_t replay_type = 0;
                    if (findRecentWatchTrigger(relative_zxid, path, watch_kind, replay_zxid, replay_type))
                    {
                        watch_notifications.push_back(buildWatchNotificationFrame(replay_zxid, replay_type, path));
                        total_watch_notifications.fetch_add(1);
                        return;
                    }
                    if (watch_kind == kSetWatchKindChild)
                        registerChildWatch(session_id, path);
                    else
                        registerDataWatch(session_id, path);
                };
                for (const auto & path : data_watches)
                    restore_or_replay(path, kSetWatchKindData);
                for (const auto & path : exist_watches)
                    restore_or_replay(path, kSetWatchKindExist);
                for (const auto & path : child_watches)
                    restore_or_replay(path, kSetWatchKindChild);
                error = zk::Error::ZOK;
            }
        }
    }
    else if (opnum == kOpAddWatch)
    {
        std::string path;
        if (!readString(packet, off, path) || off + 4 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const int32_t watch_mode = readI32BE(packet.data() + off);
            error = check_acl_permission(session_id, path, kPermRead);
            if (error == zk::Error::ZOK)
            {
                if (watch_mode == kAddWatchModePersistent)
                    registerPersistentWatch(session_id, path);
                else if (watch_mode == kAddWatchModePersistentRecursive)
                    registerPersistentRecursiveWatch(session_id, path);
                else
                    error = zk::Error::ZBADARGUMENTS;
            }
        }
    }
    else if (opnum == kOpCreate || opnum == kOpCreateIfNotExists || opnum == kOpCreate2 || opnum == kOpCreateContainer || opnum == kOpCreateTTL)
    {
        std::string path;
        std::string data;
        std::vector<AclEntry> acl;
        if (!readString(packet, off, path) || !readString(packet, off, data) || !read_acl_vector(packet, off, acl) || off + 4 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const auto pos = path.find_last_of('/');
            const std::string parent = (pos == 0) ? "/" : path.substr(0, pos);
            error = check_acl_permission(session_id, parent, kPermCreate);
            if (error != zk::Error::ZOK)
            {
                // no-op
            }
            else
            {
            error = normalize_acl(session_id, acl);
            if (error != zk::Error::ZOK)
                ;
            else
            {
                int32_t flags = readI32BE(packet.data() + off);
                off += 4;
                bool create_allowed = true;
                if (opnum == kOpCreateTTL)
                {
                    if (off + 8 > packet.size())
                    {
                        error = zk::Error::ZMARSHALLINGERROR;
                        create_allowed = false;
                    }
                    else
                    {
                        const int64_t ttl_ms = static_cast<int64_t>(readU64BE(packet.data() + off));
                        off += 8;
                        if (ttl_ms <= 0 || (flags & 1) != 0)
                        {
                            error = zk::Error::ZBADARGUMENTS;
                            create_allowed = false;
                        }
                    }
                }
                if (create_allowed)
                {
                    if (opnum == kOpCreateContainer)
                    {
                        if (flags != 0)
                        {
                            error = zk::Error::ZBADARGUMENTS;
                            create_allowed = false;
                        }
                        flags = 0;
                    }
                }
                if (create_allowed)
                {
                    const bool is_ephemeral = (flags & 1) != 0;
                    const bool is_sequential = (flags & 2) != 0;
                    auto r = backend->create(path, data, is_ephemeral, is_sequential, opnum == kOpCreateIfNotExists, session_id);
                    error = r.error;
                    if (error == zk::Error::ZOK)
                    {
                        appendString(payload, r.path_created);
                        auto acl_err = set_acl_for_path(r.path_created, acl);
                        if (acl_err != zk::Error::ZOK)
                            error = acl_err;
                        if (error == zk::Error::ZOK)
                        {
                            acl_err = set_acl_version(r.path_created, 0);
                            if (acl_err != zk::Error::ZOK)
                                error = acl_err;
                        }
                        if (error == zk::Error::ZOK)
                        {
                            if (opnum == kOpCreateContainer)
                                error = mark_container_path(r.path_created);
                        }
                        if (opnum == kOpCreate2)
                        {
                            auto ex = backend->exists(r.path_created);
                            if (ex.error == zk::Error::ZOK)
                            {
                                auto pe = patch_stat_aversion(r.path_created, ex.stat);
                                if (pe == zk::Error::ZOK)
                                    appendStat(payload, ex.stat);
                                else
                                    error = pe;
                            }
                            else
                                appendStat(payload, {});
                        }
                        pending_watch_events.push_back({kWatchEventNodeCreated, r.path_created});
                        const auto create_pos = r.path_created.find_last_of('/');
                        const std::string parent = (create_pos == 0) ? "/" : r.path_created.substr(0, create_pos);
                        pending_watch_events.push_back({kWatchEventNodeChildrenChanged, parent});
                    }
                }
            }
            }
        }
    }
    else if (opnum == kOpRemove)
    {
        std::string path;
        if (!readString(packet, off, path) || off + 4 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const auto pos = path.find_last_of('/');
            const std::string parent = (pos == 0) ? "/" : path.substr(0, pos);
            error = check_acl_permission(session_id, parent, kPermDelete);
            if (error != zk::Error::ZOK)
            {
                // no-op
            }
            else
            {
            int32_t version = readI32BE(packet.data() + off);
            auto r = backend->remove(path, version);
            error = r.error;
            if (error == zk::Error::ZOK)
            {
                auto acl_err = erase_acl_for_path(path);
                if (acl_err != zk::Error::ZOK)
                    error = acl_err;
                if (error == zk::Error::ZOK)
                {
                    acl_err = erase_acl_version(path);
                    if (acl_err != zk::Error::ZOK)
                        error = acl_err;
                }
                if (error == zk::Error::ZOK)
                {
                    acl_err = unmark_container_path(path);
                    if (acl_err != zk::Error::ZOK)
                        error = acl_err;
                }
                pending_watch_events.push_back({kWatchEventNodeDeleted, path});
                pending_watch_events.push_back({kWatchEventNodeChildrenChanged, parent});
            }
            }
        }
    }
    else if (opnum == kOpDeleteContainer)
    {
        std::string path;
        if (!readString(packet, off, path))
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const auto pos = path.find_last_of('/');
            const std::string parent = (pos == 0) ? "/" : path.substr(0, pos);
            error = check_acl_permission(session_id, parent, kPermDelete);
            if (error != zk::Error::ZOK)
            {
                // no-op
            }
            else
            {
            bool is_container = false;
            error = is_container_path(path, is_container);
            if (error == zk::Error::ZOK && !is_container)
                error = zk::Error::ZNOTEMPTY;
            if (error == zk::Error::ZOK)
            {
                auto r = backend->remove(path, -1);
                error = r.error;
                if (error == zk::Error::ZOK)
                {
                    auto acl_err = erase_acl_for_path(path);
                    if (acl_err != zk::Error::ZOK)
                        error = acl_err;
                    if (error == zk::Error::ZOK)
                    {
                        acl_err = erase_acl_version(path);
                        if (acl_err != zk::Error::ZOK)
                            error = acl_err;
                    }
                    if (error == zk::Error::ZOK)
                    {
                        acl_err = unmark_container_path(path);
                        if (acl_err != zk::Error::ZOK)
                            error = acl_err;
                    }
                    pending_watch_events.push_back({kWatchEventNodeDeleted, path});
                    pending_watch_events.push_back({kWatchEventNodeChildrenChanged, parent});
                }
            }
            }
        }
    }
    else if (opnum == kOpExists)
    {
        std::string path;
        if (!readString(packet, off, path) || off + 1 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const bool watch = packet[off] != 0;
            auto r = backend->exists(path);
            if (r.error == zk::Error::ZOK && r.stat.ephemeralOwner != 0 && !session_manager.hasSession(r.stat.ephemeralOwner))
            {
                backend->onSessionClosed(r.stat.ephemeralOwner);
                r = backend->exists(path);
            }
            error = r.error;
            if (error == zk::Error::ZNONODE)
            {
                // Missing node should stay ZNONODE even if stale ACL metadata exists.
                if (watch)
                    registerDataWatch(session_id, path);
            }
            else if (error == zk::Error::ZOK)
            {
                error = check_acl_permission(session_id, path, kPermRead);
                if (error == zk::Error::ZOK)
                {
                    auto pe = patch_stat_aversion(path, r.stat);
                    if (pe == zk::Error::ZOK)
                        appendStat(payload, r.stat);
                    else
                        error = pe;
                }
                if (watch && error == zk::Error::ZOK)
                    registerDataWatch(session_id, path);
            }
        }
    }
    else if (opnum == kOpGet)
    {
        std::string path;
        if (!readString(packet, off, path) || off + 1 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const bool watch = packet[off] != 0;
            auto r = backend->get(path);
            if (r.error == zk::Error::ZOK && r.stat.ephemeralOwner != 0 && !session_manager.hasSession(r.stat.ephemeralOwner))
            {
                backend->onSessionClosed(r.stat.ephemeralOwner);
                r = backend->get(path);
            }
            error = r.error;
            if (error == zk::Error::ZOK)
            {
                error = check_acl_permission(session_id, path, kPermRead);
                if (error == zk::Error::ZOK)
                {
                    auto pe = patch_stat_aversion(path, r.stat);
                    if (pe != zk::Error::ZOK)
                    {
                        error = pe;
                        goto get_done_single;
                    }
                    appendString(payload, r.data);
                    appendStat(payload, r.stat);
                }
            get_done_single:
                (void)0;
                // ZooKeeper-compatible behavior: get-watch is set only if the read succeeds.
                if (watch && error == zk::Error::ZOK)
                    registerDataWatch(session_id, path);
            }
        }
    }
    else if (opnum == kOpSet)
    {
        std::string path;
        std::string data;
        if (!readString(packet, off, path) || !readString(packet, off, data) || off + 4 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            error = check_acl_permission(session_id, path, kPermWrite);
            if (error != zk::Error::ZOK)
            {
                // no-op
            }
            else
            {
            int32_t version = readI32BE(packet.data() + off);
            auto r = backend->set(path, data, version);
            error = r.error;
            if (error == zk::Error::ZOK)
            {
                auto pe = patch_stat_aversion(path, r.stat);
                if (pe != zk::Error::ZOK)
                {
                    error = pe;
                    goto set_done_single;
                }
                appendStat(payload, r.stat);
                pending_watch_events.push_back({kWatchEventNodeDataChanged, path});
            }
        set_done_single:
            (void)0;
            }
        }
    }
    else if (opnum == kOpGetAcl)
    {
        std::string path;
        if (!readString(packet, off, path))
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            error = check_acl_permission(session_id, path, kPermRead | kPermAdmin);
            if (error != zk::Error::ZOK)
            {
                // no-op
            }
            else
            {
            auto r = backend->exists(path);
            error = r.error;
            if (error == zk::Error::ZOK)
            {
                std::vector<AclEntry> acl;
                error = get_acl_or_default(path, acl);
                if (error == zk::Error::ZOK)
                {
                    appendI32(payload, static_cast<int32_t>(acl.size()));
                    for (const auto & e : acl)
                    {
                        appendI32(payload, e.perms);
                        appendString(payload, e.scheme);
                        appendString(payload, e.id);
                    }
                    auto pe = patch_stat_aversion(path, r.stat);
                    if (pe != zk::Error::ZOK)
                        error = pe;
                    appendStat(payload, r.stat);
                }
            }
            }
        }
    }
    else if (opnum == kOpSetAcl)
    {
        std::string path;
        if (!readString(packet, off, path))
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            error = check_acl_permission(session_id, path, kPermAdmin);
            if (error != zk::Error::ZOK)
            {
                // no-op
            }
            else
            {
            std::vector<AclEntry> acl;
            if (!read_acl_vector(packet, off, acl) || off + 4 > packet.size())
                error = zk::Error::ZMARSHALLINGERROR;
            else
            {
                const int32_t expected_version = readI32BE(packet.data() + off);
                auto r = backend->exists(path);
                error = r.error;
                if (error == zk::Error::ZOK)
                {
                    int32_t cur_aversion = 0;
                    error = get_acl_version(path, cur_aversion);
                    if (error != zk::Error::ZOK)
                        ;
                    else if (expected_version >= 0 && expected_version != cur_aversion)
                        error = zk::Error::ZBADVERSION;
                }
                if (error == zk::Error::ZOK)
                {
                    error = normalize_acl(session_id, acl);
                    if (error == zk::Error::ZOK)
                    {
                        auto acl_err = set_acl_for_path(path, acl);
                        if (acl_err != zk::Error::ZOK)
                            error = acl_err;
                        else
                        {
                            int32_t cur_aversion = 0;
                            auto ve = get_acl_version(path, cur_aversion);
                            if (ve != zk::Error::ZOK)
                                error = ve;
                            else
                            {
                                ve = set_acl_version(path, cur_aversion + 1);
                                if (ve != zk::Error::ZOK)
                                    error = ve;
                                else
                                {
                                    r.stat.aversion = cur_aversion + 1;
                                    appendStat(payload, r.stat);
                                }
                            }
                        }
                    }
                }
            }
            }
        }
    }
    else if (opnum == kOpSimpleList || opnum == kOpList || opnum == kOpFilteredList)
    {
        std::string path;
        if (!readString(packet, off, path))
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            zk::ListRequestType list_type = zk::ListRequestType::ALL;

            if (opnum == kOpList)
            {
                if (off + 2 > packet.size())
                    error = zk::Error::ZMARSHALLINGERROR;
                else
                {
                    const uint8_t type = packet[off + 1];
                    if (type == kListTypeAll)
                        list_type = zk::ListRequestType::ALL;
                    else if (type == kListTypePersistentOnly)
                        list_type = zk::ListRequestType::PERSISTENT_ONLY;
                    else if (type == kListTypeEphemeralOnly)
                        list_type = zk::ListRequestType::EPHEMERAL_ONLY;
                    else
                        error = zk::Error::ZBADARGUMENTS;
                }
            }
            else if (opnum == kOpFilteredList)
            {
                if (off + 2 > packet.size())
                    error = zk::Error::ZMARSHALLINGERROR;
                else
                {
                    const uint8_t type = packet[off + 1];
                    if (type == kListTypeAll)
                        list_type = zk::ListRequestType::ALL;
                    else if (type == kListTypePersistentOnly)
                        list_type = zk::ListRequestType::PERSISTENT_ONLY;
                    else if (type == kListTypeEphemeralOnly)
                        list_type = zk::ListRequestType::EPHEMERAL_ONLY;
                    else
                        error = zk::Error::ZBADARGUMENTS;
                }
            }

            if (error == zk::Error::ZOK)
            {
                error = check_acl_permission(session_id, path, kPermRead);
                if (error != zk::Error::ZOK)
                {
                    // no-op
                }
                else
                {
                const bool watch = off < packet.size() && packet[off] != 0;
                auto r = backend->list(path, list_type);
                error = r.error;
                if (error == zk::Error::ZOK)
                {
                    auto pe = patch_stat_aversion(path, r.stat);
                    if (pe != zk::Error::ZOK)
                    {
                        error = pe;
                        goto list_done_single;
                    }
                    appendI32(payload, static_cast<int32_t>(r.names.size()));
                    for (const auto & n : r.names)
                        appendString(payload, n);
                    if (opnum == kOpList || opnum == kOpFilteredList)
                        appendStat(payload, r.stat);
                }
            list_done_single:
                (void)0;
                if (watch)
                    registerChildWatch(session_id, path);
                }
            }
        }
    }
    else if (opnum == kOpCheck || opnum == kOpCheckNotExists)
    {
        std::string path;
        if (!readString(packet, off, path) || off + 4 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const std::string auth_path = (opnum == kOpCheckNotExists)
                ? ((path == "/") ? "/" : path.substr(0, path.find_last_of('/')))
                : path;
            error = check_acl_permission(session_id, auth_path.empty() ? "/" : auth_path, kPermRead);
            if (error != zk::Error::ZOK)
            {
                // no-op
            }
            else
            {
            int32_t version = readI32BE(packet.data() + off);
            auto r = backend->check(path, version, opnum == kOpCheckNotExists);
            error = r.error;
            }
        }
    }
    else if (opnum == kOpSync)
    {
        std::string path;
        if (!readString(packet, off, path))
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            error = check_acl_permission(session_id, path, kPermRead);
            if (error != zk::Error::ZOK)
            {
                // no-op
            }
            else
            {
            auto r = backend->sync(path);
            error = r.error;
            if (error == zk::Error::ZOK)
                appendString(payload, r.path);
            }
        }
    }
    else if (opnum == kOpReconfig)
    {
        std::string joining;
        std::string leaving;
        std::string new_members;
        int64_t from_config = -1;
        if (!readString(packet, off, joining) || !readString(packet, off, leaving) || !readString(packet, off, new_members))
            error = zk::Error::ZMARSHALLINGERROR;
        else if (off + 8 <= packet.size())
            from_config = static_cast<int64_t>(readU64BE(packet.data() + off));
        (void)from_config;

        if (error == zk::Error::ZOK)
        {
            if (getNodeRole() == NodeRole::Follower)
                error = zk::Error::ZNOTREADONLY;
        }
        if (error == zk::Error::ZOK)
        {
            error = check_acl_permission(session_id, "/", kPermAdmin);
            if (error == zk::Error::ZOK)
            {
                auto trim = [](std::string s) -> std::string
                {
                    size_t l = 0;
                    while (l < s.size() && std::isspace(static_cast<unsigned char>(s[l])))
                        ++l;
                    size_t r = s.size();
                    while (r > l && std::isspace(static_cast<unsigned char>(s[r - 1])))
                        --r;
                    return s.substr(l, r - l);
                };
                auto split_tokens = [&](const std::string & src) -> std::vector<std::string>
                {
                    std::vector<std::string> out;
                    std::string cur;
                    auto flush = [&]()
                    {
                        std::string t = trim(cur);
                        if (!t.empty())
                            out.push_back(std::move(t));
                        cur.clear();
                    };
                    for (const char ch : src)
                    {
                        if (ch == ',' || ch == '\n' || ch == '\r')
                            flush();
                        else
                            cur.push_back(ch);
                    }
                    flush();
                    return out;
                };
                auto parse_server_line = [&](const std::string & line, int64_t & id, std::string & normalized) -> bool
                {
                    const std::string s = trim(line);
                    if (s.rfind("server.", 0) != 0)
                        return false;
                    const auto eq = s.find('=');
                    if (eq == std::string::npos || eq <= 7 || eq + 1 >= s.size())
                        return false;
                    try
                    {
                        id = std::stoll(s.substr(7, eq - 7));
                    }
                    catch (...)
                    {
                        return false;
                    }
                    if (id <= 0)
                        return false;
                    const std::string rhs = trim(s.substr(eq + 1));
                    if (rhs.empty())
                        return false;
                    normalized = "server." + std::to_string(id) + "=" + rhs;
                    return true;
                };
                auto parse_server_map = [&](const std::string & text, std::map<int64_t, std::string> & out) -> bool
                {
                    out.clear();
                    std::istringstream iss(text);
                    std::string line;
                    while (std::getline(iss, line))
                    {
                        line = trim(line);
                        if (line.empty())
                            continue;
                        int64_t sid = 0;
                        std::string normalized;
                        if (!parse_server_line(line, sid, normalized))
                            continue;
                        out[sid] = normalized;
                    }
                    return true;
                };
                auto serialize_server_map = [](const std::map<int64_t, std::string> & m) -> std::string
                {
                    std::string out;
                    for (const auto & [_, line] : m)
                    {
                        if (!out.empty())
                            out.push_back('\n');
                        out += line;
                    }
                    return out;
                };
                auto parse_leaving_id = [&](const std::string & token, int64_t & id) -> bool
                {
                    const std::string t = trim(token);
                    if (t.empty())
                        return false;
                    if (t.rfind("server.", 0) == 0)
                    {
                        const auto eq = t.find('=');
                        const size_t end = (eq == std::string::npos) ? t.size() : eq;
                        if (end <= 7)
                            return false;
                        try
                        {
                            id = std::stoll(t.substr(7, end - 7));
                            return id > 0;
                        }
                        catch (...)
                        {
                            return false;
                        }
                    }
                    try
                    {
                        id = std::stoll(t);
                        return id > 0;
                    }
                    catch (...)
                    {
                        return false;
                    }
                };

                std::string cfg;
                auto get_cfg = backend->metaGet("sys:reconfig:payload");
                if (get_cfg.error != zk::Error::ZOK)
                    error = get_cfg.error;
                else if (get_cfg.found)
                    cfg = get_cfg.value;

                int64_t cfg_ver = 0;
                auto get_ver = backend->metaGet("sys:reconfig:version");
                if (get_ver.error != zk::Error::ZOK)
                    error = get_ver.error;
                else if (get_ver.found)
                {
                    try
                    {
                        cfg_ver = std::stoll(get_ver.value);
                    }
                    catch (...)
                    {
                        cfg_ver = 0;
                    }
                }

                if (error == zk::Error::ZOK)
                {
                    const bool has_new_members = !trim(new_members).empty();
                    const bool has_joining = !trim(joining).empty();
                    const bool has_leaving = !trim(leaving).empty();
                    if ((has_new_members && (has_joining || has_leaving)) || (!has_new_members && !has_joining && !has_leaving))
                    {
                        error = zk::Error::ZBADARGUMENTS;
                        goto reconfig_done_single;
                    }
                    if (from_config >= 0 && from_config != cfg_ver)
                    {
                        error = zk::Error::ZBADVERSION;
                        goto reconfig_done_single;
                    }

                    if (has_new_members)
                    {
                        std::map<int64_t, std::string> members;
                        parse_server_map(new_members, members);
                        if (members.empty())
                        {
                            error = zk::Error::ZBADARGUMENTS;
                            goto reconfig_done_single;
                        }
                        cfg = serialize_server_map(members);
                    }
                    else
                    {
                        std::map<int64_t, std::string> members;
                        parse_server_map(cfg, members);
                        if (members.empty() && !(has_joining && !has_leaving))
                        {
                            error = zk::Error::ZBADARGUMENTS;
                            goto reconfig_done_single;
                        }

                        if (has_joining)
                        {
                            const auto tokens = split_tokens(joining);
                            if (tokens.empty())
                            {
                                error = zk::Error::ZBADARGUMENTS;
                                goto reconfig_done_single;
                            }
                            for (const auto & token : tokens)
                            {
                                int64_t sid = 0;
                                std::string normalized;
                                if (!parse_server_line(token, sid, normalized))
                                {
                                    error = zk::Error::ZBADARGUMENTS;
                                    goto reconfig_done_single;
                                }
                                members[sid] = normalized;
                            }
                        }
                        if (has_leaving)
                        {
                            const auto tokens = split_tokens(leaving);
                            if (tokens.empty())
                            {
                                error = zk::Error::ZBADARGUMENTS;
                                goto reconfig_done_single;
                            }
                            for (const auto & token : tokens)
                            {
                                int64_t sid = 0;
                                if (!parse_leaving_id(token, sid))
                                {
                                    error = zk::Error::ZBADARGUMENTS;
                                    goto reconfig_done_single;
                                }
                                if (!members.contains(sid))
                                {
                                    error = zk::Error::ZBADARGUMENTS;
                                    goto reconfig_done_single;
                                }
                                members.erase(sid);
                            }
                        }
                        if (members.empty())
                        {
                            error = zk::Error::ZBADARGUMENTS;
                            goto reconfig_done_single;
                        }
                        cfg = serialize_server_map(members);
                    }

                    ++cfg_ver;

                    auto set_cfg = backend->metaSet("sys:reconfig:payload", cfg);
                    auto set_ver = backend->metaSet("sys:reconfig:version", std::to_string(cfg_ver));
                    if (set_cfg.error != zk::Error::ZOK)
                        error = set_cfg.error;
                    else if (set_ver.error != zk::Error::ZOK)
                        error = set_ver.error;
                    else
                    {
                        (void)backend->create("/keeper", "", false, false, true, 0);
                        (void)backend->create("/keeper/config", cfg, false, false, true, 0);
                        (void)backend->set("/keeper/config", cfg, -1);
                        const auto parsed_peers = parseReconfigPeers(cfg);
                        if (cfg.find("server.") != std::string::npos || !parsed_peers.empty())
                            setPeerEndpoints(parsed_peers);
                        appendString(payload, cfg);
                        zk::Stat s;
                        s.version = static_cast<int32_t>(cfg_ver);
                        appendStat(payload, s);
                    }
                }
            reconfig_done_single:
                (void)0;
            }
        }
    }
    else if (opnum == kOpCheckWatches || opnum == kOpRemoveWatches)
    {
        std::string path;
        if (!readString(packet, off, path) || off + 4 > packet.size())
            error = zk::Error::ZMARSHALLINGERROR;
        else
        {
            const int32_t watch_type = readI32BE(packet.data() + off);
            const bool remove_data = (watch_type == 1) || (watch_type == 3);
            const bool remove_child = (watch_type == 2) || (watch_type == 3);
            if (!remove_data && !remove_child)
                error = zk::Error::ZBADARGUMENTS;
            else
            {
                const bool found = hasSessionWatchesForPath(session_id, path, remove_data, remove_child);
                if (opnum == kOpCheckWatches)
                    error = found ? zk::Error::ZOK : zk::Error::ZNOWATCHER;
                else
                {
                    const bool removed = removeSessionWatchesForPath(session_id, path, remove_data, remove_child);
                    error = removed ? zk::Error::ZOK : zk::Error::ZNOWATCHER;
                }
            }
        }
    }
    else if (opnum == kOpMulti || opnum == kOpMultiRead)
    {
        struct SubReq
        {
            int32_t type = 0;
            std::vector<uint8_t> body;
        };

        std::vector<SubReq> sub_reqs;
        auto is_read_only_sub_op = [](int32_t type) -> bool
        {
            return type == kOpExists
                || type == kOpGet
                || type == kOpGetAcl
                || type == kOpSimpleList
                || type == kOpList
                || type == kOpFilteredList
                || type == kOpCheck
                || type == kOpCheckNotExists
                || type == kOpCheckWatches
                || type == kOpSync;
        };

        while (true)
        {
            if (off + 9 > packet.size())
            {
                error = zk::Error::ZMARSHALLINGERROR;
                break;
            }

            const int32_t sub_type = readI32BE(packet.data() + off);
            off += 4;
            const bool done = packet[off++] != 0;
            const int32_t sub_err = readI32BE(packet.data() + off);
            off += 4;

            if (done)
            {
                if (sub_type != kOpError || sub_err != -1)
                    error = zk::Error::ZMARSHALLINGERROR;
                break;
            }

            if (opnum == kOpMultiRead && !is_read_only_sub_op(sub_type))
            {
                error = zk::Error::ZBADARGUMENTS;
                break;
            }

            const size_t body_begin = off;
            if (sub_type == kOpCreate || sub_type == kOpCreateIfNotExists || sub_type == kOpCreate2 || sub_type == kOpCreateContainer || sub_type == kOpCreateTTL)
            {
                std::string p;
                std::string d;
                std::vector<AclEntry> acl;
                if (!readString(packet, off, p) || !readString(packet, off, d) || !read_acl_vector(packet, off, acl) || off + 4 > packet.size())
                {
                    error = zk::Error::ZMARSHALLINGERROR;
                    break;
                }
                off += 4;
                if (sub_type == kOpCreateTTL)
                {
                    if (off + 8 > packet.size())
                    {
                        error = zk::Error::ZMARSHALLINGERROR;
                        break;
                    }
                    off += 8;
                }
            }
            else if (sub_type == kOpRemove || sub_type == kOpSet || sub_type == kOpCheck || sub_type == kOpCheckNotExists || sub_type == kOpDeleteContainer || sub_type == kOpCheckWatches || sub_type == kOpRemoveWatches)
            {
                std::string p;
                if (!readString(packet, off, p))
                {
                    error = zk::Error::ZMARSHALLINGERROR;
                    break;
                }
                if (sub_type == kOpDeleteContainer)
                {
                    // deleteContainer sub-request only contains path.
                }
                else if (sub_type == kOpSet)
                {
                    std::string d;
                    size_t tmp = body_begin;
                    if (!readString(packet, tmp, p) || !readString(packet, tmp, d) || tmp + 4 > packet.size())
                    {
                        error = zk::Error::ZMARSHALLINGERROR;
                        break;
                    }
                    off = tmp + 4;
                }
                    else
                    {
                        if (off + 4 > packet.size())
                        {
                        error = zk::Error::ZMARSHALLINGERROR;
                        break;
                    }
                    off += 4;
                }
            }
            else if (sub_type == kOpExists || sub_type == kOpGet || sub_type == kOpSimpleList || sub_type == kOpSync || sub_type == kOpGetAcl)
            {
                std::string p;
                if (!readString(packet, off, p))
                {
                    error = zk::Error::ZMARSHALLINGERROR;
                    break;
                }
                if (sub_type != kOpSync && sub_type != kOpGetAcl)
                {
                    if (off + 1 > packet.size())
                    {
                        error = zk::Error::ZMARSHALLINGERROR;
                        break;
                    }
                    off += 1;
                }
            }
            else if (sub_type == kOpList || sub_type == kOpFilteredList)
            {
                std::string p;
                if (!readString(packet, off, p) || off + 2 > packet.size())
                {
                    error = zk::Error::ZMARSHALLINGERROR;
                    break;
                }
                off += 2;
            }
            else if (sub_type == kOpSetAcl)
            {
                std::string p;
                std::vector<AclEntry> acl;
                if (!readString(packet, off, p) || !read_acl_vector(packet, off, acl) || off + 4 > packet.size())
                {
                    error = zk::Error::ZMARSHALLINGERROR;
                    break;
                }
                off += 4;
            }
            else
            {
                error = zk::Error::ZUNIMPLEMENTED;
                break;
            }

            SubReq req;
            req.type = sub_type;
            req.body.assign(packet.begin() + static_cast<long>(body_begin), packet.begin() + static_cast<long>(off));
            sub_reqs.push_back(std::move(req));
        }

        if (error == zk::Error::ZOK)
        {
            const bool atomic_multi = (opnum == kOpMulti) && backend->beginAtomic();
            atomic_multi_started = atomic_multi;
            std::vector<WatchEvent> multi_watch_events;
            std::vector<std::string> multi_replication_lines;
            bool has_failed = false;
            zk::Error first_error = zk::Error::ZOK;

            for (const auto & sub : sub_reqs)
            {
                zk::Error sub_err = zk::Error::ZOK;
                std::vector<uint8_t> sub_payload;

                if (has_failed)
                {
                    sub_err = zk::Error::ZRUNTIMEINCONSISTENCY;
                }
                else
                {
                    size_t sub_off = 0;
                    if (sub.type == kOpCreate || sub.type == kOpCreateIfNotExists || sub.type == kOpCreate2 || sub.type == kOpCreateContainer || sub.type == kOpCreateTTL)
                    {
                        std::string p;
                        std::string d;
                        std::vector<AclEntry> acl;
                        if (!readString(sub.body, sub_off, p) || !readString(sub.body, sub_off, d) || !read_acl_vector(sub.body, sub_off, acl) || sub_off + 4 > sub.body.size())
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            sub_err = normalize_acl(session_id, acl);
                            int32_t flags = readI32BE(sub.body.data() + sub_off);
                            sub_off += 4;
                            bool create_allowed = true;
                            if (sub.type == kOpCreateTTL)
                            {
                                if (sub_off + 8 > sub.body.size())
                                {
                                    sub_err = zk::Error::ZMARSHALLINGERROR;
                                    create_allowed = false;
                                }
                                else
                                {
                                    const int64_t ttl_ms = static_cast<int64_t>(readU64BE(sub.body.data() + sub_off));
                                    sub_off += 8;
                                    if (ttl_ms <= 0 || (flags & 1) != 0)
                                    {
                                        sub_err = zk::Error::ZBADARGUMENTS;
                                        create_allowed = false;
                                    }
                                }
                            }
                            if (create_allowed)
                            {
                                if (sub.type == kOpCreateContainer)
                                {
                                    if (flags != 0)
                                    {
                                        sub_err = zk::Error::ZBADARGUMENTS;
                                        create_allowed = false;
                                    }
                                    flags = 0;
                                }
                            }
                            if (create_allowed)
                            {
                                const auto ppos = p.find_last_of('/');
                                const std::string parent = (ppos == 0) ? "/" : p.substr(0, ppos);
                                if (sub_err == zk::Error::ZOK)
                                    sub_err = check_acl_permission(session_id, parent, kPermCreate);
                                if (sub_err == zk::Error::ZOK)
                                {
                                    auto r = backend->create(
                                        p,
                                        d,
                                        (flags & 1) != 0,
                                        (flags & 2) != 0,
                                        sub.type == kOpCreateIfNotExists,
                                        session_id);
                                    sub_err = r.error;
                                    if (sub_err == zk::Error::ZOK)
                                    {
                                        appendString(sub_payload, r.path_created);
                                        auto acl_err = set_acl_for_path(r.path_created, acl);
                                        if (acl_err != zk::Error::ZOK)
                                            sub_err = acl_err;
                                        if (sub_err == zk::Error::ZOK)
                                        {
                                            acl_err = set_acl_version(r.path_created, 0);
                                            if (acl_err != zk::Error::ZOK)
                                                sub_err = acl_err;
                                        }
                                        if (sub_err == zk::Error::ZOK && sub.type == kOpCreateContainer)
                                        {
                                            acl_err = mark_container_path(r.path_created);
                                            if (acl_err != zk::Error::ZOK)
                                                sub_err = acl_err;
                                        }
                                        if (sub.type == kOpCreate2)
                                        {
                                            auto ex = backend->exists(r.path_created);
                                            if (ex.error == zk::Error::ZOK)
                                            {
                                                auto pe = patch_stat_aversion(r.path_created, ex.stat);
                                                if (pe == zk::Error::ZOK)
                                                    appendStat(sub_payload, ex.stat);
                                                else
                                                    sub_err = pe;
                                            }
                                            else
                                                appendStat(sub_payload, {});
                                        }
                                        multi_watch_events.push_back({kWatchEventNodeCreated, r.path_created});
                                        const auto pos = r.path_created.find_last_of('/');
                                        const std::string parent = (pos == 0) ? "/" : r.path_created.substr(0, pos);
                                        multi_watch_events.push_back({kWatchEventNodeChildrenChanged, parent});
                                        multi_replication_lines.push_back("c\t" + r.path_created + "\t" + base64Encode(d));
                                        const auto acl_meta = backend->metaGet("acl:" + r.path_created);
                                        if (acl_meta.error == zk::Error::ZOK && acl_meta.found)
                                            multi_replication_lines.push_back("m\tacl:" + r.path_created + "\t" + base64Encode(acl_meta.value));
                                        const auto aclv_meta = backend->metaGet("aclv:" + r.path_created);
                                        if (aclv_meta.error == zk::Error::ZOK && aclv_meta.found)
                                            multi_replication_lines.push_back("m\taclv:" + r.path_created + "\t" + base64Encode(aclv_meta.value));
                                        if (sub.type == kOpCreateContainer)
                                        {
                                            const auto ctr_meta = backend->metaGet(container_meta_key(r.path_created));
                                            if (ctr_meta.error == zk::Error::ZOK && ctr_meta.found)
                                                multi_replication_lines.push_back("m\t" + container_meta_key(r.path_created) + "\t" + base64Encode(ctr_meta.value));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    else if (sub.type == kOpRemove || sub.type == kOpDeleteContainer)
                    {
                        std::string p;
                        if (!readString(sub.body, sub_off, p) || (sub.type == kOpRemove && sub_off + 4 > sub.body.size()))
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            const int32_t version = (sub.type == kOpDeleteContainer) ? -1 : readI32BE(sub.body.data() + sub_off);
                            const auto ppos = p.find_last_of('/');
                            const std::string parent = (ppos == 0) ? "/" : p.substr(0, ppos);
                            sub_err = check_acl_permission(session_id, parent, kPermDelete);
                            if (sub_err == zk::Error::ZOK)
                            {
                                if (sub.type == kOpDeleteContainer)
                                {
                                    bool is_container = false;
                                    sub_err = is_container_path(p, is_container);
                                    if (sub_err == zk::Error::ZOK && !is_container)
                                        sub_err = zk::Error::ZNOTEMPTY;
                                }
                            }
                            if (sub_err == zk::Error::ZOK)
                                sub_err = backend->remove(p, version).error;
                            if (sub_err == zk::Error::ZOK)
                            {
                                auto acl_err = erase_acl_for_path(p);
                                if (acl_err != zk::Error::ZOK)
                                    sub_err = acl_err;
                                if (sub_err == zk::Error::ZOK)
                                {
                                    acl_err = erase_acl_version(p);
                                    if (acl_err != zk::Error::ZOK)
                                        sub_err = acl_err;
                                }
                                if (sub_err == zk::Error::ZOK)
                                {
                                    acl_err = unmark_container_path(p);
                                    if (acl_err != zk::Error::ZOK)
                                        sub_err = acl_err;
                                }
                                multi_watch_events.push_back({kWatchEventNodeDeleted, p});
                                const auto pos = p.find_last_of('/');
                                const std::string parent = (pos == 0) ? "/" : p.substr(0, pos);
                                multi_watch_events.push_back({kWatchEventNodeChildrenChanged, parent});
                                multi_replication_lines.push_back("r\t" + p);
                                multi_replication_lines.push_back("x\tacl:" + p);
                                multi_replication_lines.push_back("x\taclv:" + p);
                                multi_replication_lines.push_back("x\t" + container_meta_key(p));
                            }
                        }
                    }
                    else if (sub.type == kOpExists)
                    {
                        std::string p;
                        if (!readString(sub.body, sub_off, p))
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else if (sub_off + 1 > sub.body.size())
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            const bool watch = sub.body[sub_off] != 0;
                            sub_err = check_acl_permission(session_id, p, kPermRead);
                            const bool acl_ok = (sub_err == zk::Error::ZOK);
                            if (acl_ok)
                            {
                                auto r = backend->exists(p);
                                sub_err = r.error;
                                if (sub_err == zk::Error::ZOK)
                                {
                                    auto pe = patch_stat_aversion(p, r.stat);
                                    if (pe == zk::Error::ZOK)
                                        appendStat(sub_payload, r.stat);
                                    else
                                        sub_err = pe;
                                }
                            }
                            if (watch && acl_ok && (sub_err == zk::Error::ZOK || sub_err == zk::Error::ZNONODE))
                                registerDataWatch(session_id, p);
                        }
                    }
                    else if (sub.type == kOpGet)
                    {
                        std::string p;
                        if (!readString(sub.body, sub_off, p))
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else if (sub_off + 1 > sub.body.size())
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            const bool watch = sub.body[sub_off] != 0;
                            sub_err = check_acl_permission(session_id, p, kPermRead);
                            if (sub_err == zk::Error::ZOK)
                            {
                                auto r = backend->get(p);
                                sub_err = r.error;
                                if (sub_err == zk::Error::ZOK)
                                {
                                    auto pe = patch_stat_aversion(p, r.stat);
                                    if (pe != zk::Error::ZOK)
                                    {
                                        sub_err = pe;
                                        goto multi_get_done;
                                    }
                                    appendString(sub_payload, r.data);
                                    appendStat(sub_payload, r.stat);
                                }
                            multi_get_done:
                                (void)0;
                            }
                            if (watch && sub_err == zk::Error::ZOK)
                                registerDataWatch(session_id, p);
                        }
                    }
                    else if (sub.type == kOpGetAcl)
                    {
                        std::string p;
                        if (!readString(sub.body, sub_off, p))
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            sub_err = check_acl_permission(session_id, p, kPermRead | kPermAdmin);
                            if (sub_err == zk::Error::ZOK)
                            {
                                auto r = backend->exists(p);
                                sub_err = r.error;
                                if (sub_err == zk::Error::ZOK)
                                {
                                    std::vector<AclEntry> acl;
                                    sub_err = get_acl_or_default(p, acl);
                                    if (sub_err == zk::Error::ZOK)
                                    {
                                        appendI32(sub_payload, static_cast<int32_t>(acl.size()));
                                        for (const auto & e : acl)
                                        {
                                            appendI32(sub_payload, e.perms);
                                            appendString(sub_payload, e.scheme);
                                            appendString(sub_payload, e.id);
                                        }
                                        auto pe = patch_stat_aversion(p, r.stat);
                                        if (pe != zk::Error::ZOK)
                                            sub_err = pe;
                                        appendStat(sub_payload, r.stat);
                                    }
                                }
                            }
                        }
                    }
                    else if (sub.type == kOpSet)
                    {
                        std::string p;
                        std::string d;
                        if (!readString(sub.body, sub_off, p) || !readString(sub.body, sub_off, d) || sub_off + 4 > sub.body.size())
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            sub_err = check_acl_permission(session_id, p, kPermWrite);
                            if (sub_err == zk::Error::ZOK)
                            {
                                auto r = backend->set(p, d, readI32BE(sub.body.data() + sub_off));
                                sub_err = r.error;
                                if (sub_err == zk::Error::ZOK)
                                {
                                    auto pe = patch_stat_aversion(p, r.stat);
                                    if (pe != zk::Error::ZOK)
                                    {
                                        sub_err = pe;
                                        goto multi_set_done;
                                    }
                                    appendStat(sub_payload, r.stat);
                                    multi_watch_events.push_back({kWatchEventNodeDataChanged, p});
                                    multi_replication_lines.push_back("s\t" + p + "\t" + base64Encode(d));
                                }
                            multi_set_done:
                                (void)0;
                            }
                        }
                    }
                    else if (sub.type == kOpSetAcl)
                    {
                        std::string p;
                        std::vector<AclEntry> acl;
                        if (!readString(sub.body, sub_off, p) || !read_acl_vector(sub.body, sub_off, acl) || sub_off + 4 > sub.body.size())
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            const int32_t expected_version = readI32BE(sub.body.data() + sub_off);
                            sub_err = check_acl_permission(session_id, p, kPermAdmin);
                            if (sub_err == zk::Error::ZOK)
                            {
                                auto r = backend->exists(p);
                                sub_err = r.error;
                                if (sub_err == zk::Error::ZOK)
                                {
                                    int32_t cur_aversion = 0;
                                    sub_err = get_acl_version(p, cur_aversion);
                                    if (sub_err == zk::Error::ZOK && expected_version >= 0 && expected_version != cur_aversion)
                                        sub_err = zk::Error::ZBADVERSION;
                                }
                                if (sub_err == zk::Error::ZOK)
                                {
                                    sub_err = normalize_acl(session_id, acl);
                                    if (sub_err == zk::Error::ZOK)
                                    {
                                        auto acl_err = set_acl_for_path(p, acl);
                                        if (acl_err != zk::Error::ZOK)
                                            sub_err = acl_err;
                                        else
                                        {
                                            int32_t cur_aversion = 0;
                                            auto ve = get_acl_version(p, cur_aversion);
                                            if (ve != zk::Error::ZOK)
                                                sub_err = ve;
                                            else
                                            {
                                                ve = set_acl_version(p, cur_aversion + 1);
                                                if (ve != zk::Error::ZOK)
                                                    sub_err = ve;
                                                else
                                                {
                                                    r.stat.aversion = cur_aversion + 1;
                                        appendStat(sub_payload, r.stat);
                                        const auto acl_meta = backend->metaGet("acl:" + p);
                                        if (acl_meta.error == zk::Error::ZOK && acl_meta.found)
                                            multi_replication_lines.push_back("m\tacl:" + p + "\t" + base64Encode(acl_meta.value));
                                        const auto aclv_meta = backend->metaGet("aclv:" + p);
                                        if (aclv_meta.error == zk::Error::ZOK && aclv_meta.found)
                                            multi_replication_lines.push_back("m\taclv:" + p + "\t" + base64Encode(aclv_meta.value));
                                    }
                                }
                            }
                                    }
                                }
                            }
                        }
                    }
                    else if (sub.type == kOpSimpleList || sub.type == kOpList || sub.type == kOpFilteredList)
                    {
                        std::string p;
                        if (!readString(sub.body, sub_off, p))
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            bool watch = false;
                            zk::ListRequestType list_type = zk::ListRequestType::ALL;
                            if (sub.type == kOpSimpleList)
                            {
                                if (sub_off + 1 > sub.body.size())
                                    sub_err = zk::Error::ZMARSHALLINGERROR;
                                else
                                    watch = sub.body[sub_off] != 0;
                            }
                            else if (sub.type == kOpList)
                            {
                                if (sub_off + 2 > sub.body.size())
                                    sub_err = zk::Error::ZMARSHALLINGERROR;
                                else
                                {
                                    watch = sub.body[sub_off] != 0;
                                    const uint8_t t = sub.body[sub_off + 1];
                                    if (t == kListTypeAll)
                                        list_type = zk::ListRequestType::ALL;
                                    else if (t == kListTypePersistentOnly)
                                        list_type = zk::ListRequestType::PERSISTENT_ONLY;
                                    else if (t == kListTypeEphemeralOnly)
                                        list_type = zk::ListRequestType::EPHEMERAL_ONLY;
                                    else
                                        sub_err = zk::Error::ZBADARGUMENTS;
                                }
                            }
                            else if (sub.type == kOpFilteredList)
                            {
                                if (sub_off + 2 > sub.body.size())
                                    sub_err = zk::Error::ZMARSHALLINGERROR;
                                else
                                {
                                    watch = sub.body[sub_off] != 0;
                                    const uint8_t t = sub.body[sub_off + 1];
                                    if (t == kListTypeAll)
                                        list_type = zk::ListRequestType::ALL;
                                    else if (t == kListTypePersistentOnly)
                                        list_type = zk::ListRequestType::PERSISTENT_ONLY;
                                    else if (t == kListTypeEphemeralOnly)
                                        list_type = zk::ListRequestType::EPHEMERAL_ONLY;
                                    else
                                        sub_err = zk::Error::ZBADARGUMENTS;
                                }
                            }
                            if (sub_err == zk::Error::ZOK)
                            {
                                sub_err = check_acl_permission(session_id, p, kPermRead);
                            }
                            if (sub_err == zk::Error::ZOK)
                            {
                                auto r = backend->list(p, list_type);
                                sub_err = r.error;
                                if (sub_err == zk::Error::ZOK)
                                {
                                    auto pe = patch_stat_aversion(p, r.stat);
                                    if (pe != zk::Error::ZOK)
                                    {
                                        sub_err = pe;
                                        goto multi_list_done;
                                    }
                                    appendI32(sub_payload, static_cast<int32_t>(r.names.size()));
                                    for (const auto & n : r.names)
                                        appendString(sub_payload, n);
                                    if (sub.type == kOpList || sub.type == kOpFilteredList)
                                        appendStat(sub_payload, r.stat);
                                }
                            multi_list_done:
                                (void)0;
                                if (watch)
                                    registerChildWatch(session_id, p);
                            }
                        }
                    }
                    else if (sub.type == kOpCheck || sub.type == kOpCheckNotExists)
                    {
                        std::string p;
                        if (!readString(sub.body, sub_off, p) || sub_off + 4 > sub.body.size())
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            const std::string auth_path = (sub.type == kOpCheckNotExists)
                                ? ((p == "/") ? "/" : p.substr(0, p.find_last_of('/')))
                                : p;
                            sub_err = check_acl_permission(session_id, auth_path.empty() ? "/" : auth_path, kPermRead);
                            if (sub_err == zk::Error::ZOK)
                                sub_err = backend->check(p, readI32BE(sub.body.data() + sub_off), sub.type == kOpCheckNotExists).error;
                        }
                    }
                    else if (sub.type == kOpSync)
                    {
                        std::string p;
                        if (!readString(sub.body, sub_off, p))
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            sub_err = check_acl_permission(session_id, p, kPermRead);
                            if (sub_err == zk::Error::ZOK)
                            {
                                auto r = backend->sync(p);
                                sub_err = r.error;
                                if (sub_err == zk::Error::ZOK)
                                    appendString(sub_payload, r.path);
                            }
                        }
                    }
                    else if (sub.type == kOpCheckWatches || sub.type == kOpRemoveWatches)
                    {
                        std::string p;
                        if (!readString(sub.body, sub_off, p) || sub_off + 4 > sub.body.size())
                            sub_err = zk::Error::ZMARSHALLINGERROR;
                        else
                        {
                            const int32_t watch_type = readI32BE(sub.body.data() + sub_off);
                            const bool remove_data = (watch_type == 1) || (watch_type == 3);
                            const bool remove_child = (watch_type == 2) || (watch_type == 3);
                            if (!remove_data && !remove_child)
                                sub_err = zk::Error::ZBADARGUMENTS;
                            else
                            {
                                const bool found = hasSessionWatchesForPath(session_id, p, remove_data, remove_child);
                                if (sub.type == kOpCheckWatches)
                                    sub_err = found ? zk::Error::ZOK : zk::Error::ZNOWATCHER;
                                else
                                {
                                    const bool removed = removeSessionWatchesForPath(session_id, p, remove_data, remove_child);
                                    sub_err = removed ? zk::Error::ZOK : zk::Error::ZNOWATCHER;
                                }
                            }
                        }
                    }
                    else
                    {
                        sub_err = zk::Error::ZUNIMPLEMENTED;
                    }
                }

                if (!has_failed && sub_err != zk::Error::ZOK)
                {
                    has_failed = true;
                    first_error = sub_err;
                }

                const bool sub_failed = sub_err != zk::Error::ZOK;
                appendI32(payload, sub_failed ? kOpError : sub.type);
                payload.push_back(0);
                appendI32(payload, static_cast<int32_t>(sub_err));

                if (sub_failed)
                {
                    appendI32(payload, static_cast<int32_t>(sub_err));
                }
                else
                {
                    payload.insert(payload.end(), sub_payload.begin(), sub_payload.end());
                }
            }

            appendI32(payload, kOpError);
            payload.push_back(1);
            appendI32(payload, -1);

            if (atomic_multi)
            {
                if (first_error == zk::Error::ZOK)
                {
                    atomic_multi_defer_commit = true;
                    pending_watch_events.insert(pending_watch_events.end(), multi_watch_events.begin(), multi_watch_events.end());
                    if (getNodeRole() == NodeRole::Leader)
                    {
                        for (const auto & line : multi_replication_lines)
                            appendReplicationEntry(line);
                    }
                }
                else
                {
                    (void)backend->rollbackAtomic();
                    atomic_multi_started = false;
                    if (getNodeRole() == NodeRole::Leader)
                        replication_force_snapshot.store(true);
                }
            }
            else
            {
                pending_watch_events.insert(pending_watch_events.end(), multi_watch_events.begin(), multi_watch_events.end());
                if (first_error == zk::Error::ZOK && getNodeRole() == NodeRole::Leader)
                {
                    for (const auto & line : multi_replication_lines)
                        appendReplicationEntry(line);
                }
                else if (first_error != zk::Error::ZOK && getNodeRole() == NodeRole::Leader)
                {
                    replication_force_snapshot.store(true);
                }
            }

            error = first_error;
        }
    }
    else
    {
        error = zk::Error::ZUNIMPLEMENTED;
    }

    if (error == zk::Error::ZSYSTEMERROR && state_changing_op && getNodeRole() == NodeRole::Leader && options.fail_op_num == 0)
    {
        const auto peers = getPeerEndpointsSnapshot();
        if (!peers.empty())
            error = zk::Error::ZCONNECTIONLOSS;
    }

    if (error == zk::Error::ZOK && getNodeRole() == NodeRole::Leader)
    {
        if (opnum == kOpCreate || opnum == kOpCreateIfNotExists || opnum == kOpCreate2 || opnum == kOpCreateContainer || opnum == kOpCreateTTL)
        {
            size_t p_off = 8;
            std::string req_path;
            std::string req_data;
            std::vector<AclEntry> req_acl;
            if (readString(packet, p_off, req_path) && readString(packet, p_off, req_data) && read_acl_vector(packet, p_off, req_acl))
            {
                std::string created_path;
                size_t resp_off = 0;
                if (readString(payload, resp_off, created_path) && !created_path.empty())
                {
                    appendReplicationEntry("c\t" + created_path + "\t" + base64Encode(req_data));
                    const auto acl = backend->metaGet("acl:" + created_path);
                    if (acl.error == zk::Error::ZOK && acl.found)
                        appendReplicationEntry("m\tacl:" + created_path + "\t" + base64Encode(acl.value));
                    const auto aclv = backend->metaGet("aclv:" + created_path);
                    if (aclv.error == zk::Error::ZOK && aclv.found)
                        appendReplicationEntry("m\taclv:" + created_path + "\t" + base64Encode(aclv.value));
                    if (opnum == kOpCreateContainer)
                    {
                        const auto ctr = backend->metaGet(container_meta_key(created_path));
                        if (ctr.error == zk::Error::ZOK && ctr.found)
                            appendReplicationEntry("m\t" + container_meta_key(created_path) + "\t" + base64Encode(ctr.value));
                    }
                }
                else
                {
                    replication_force_snapshot.store(true);
                }
            }
            else
            {
                replication_force_snapshot.store(true);
            }
        }
        else if (opnum == kOpRemove || opnum == kOpDeleteContainer)
        {
            size_t p_off = 8;
            std::string path;
            if (readString(packet, p_off, path))
            {
                appendReplicationEntry("r\t" + path);
                appendReplicationEntry("x\tacl:" + path);
                appendReplicationEntry("x\taclv:" + path);
                appendReplicationEntry("x\t" + container_meta_key(path));
            }
            else
            {
                replication_force_snapshot.store(true);
            }
        }
        else if (opnum == kOpSet)
        {
            size_t p_off = 8;
            std::string path;
            std::string data;
            if (readString(packet, p_off, path) && readString(packet, p_off, data))
                appendReplicationEntry("s\t" + path + "\t" + base64Encode(data));
            else
                replication_force_snapshot.store(true);
        }
        else if (opnum == kOpSetAcl)
        {
            size_t p_off = 8;
            std::string path;
            if (readString(packet, p_off, path))
            {
                const auto acl = backend->metaGet("acl:" + path);
                if (acl.error == zk::Error::ZOK && acl.found)
                    appendReplicationEntry("m\tacl:" + path + "\t" + base64Encode(acl.value));
                const auto aclv = backend->metaGet("aclv:" + path);
                if (aclv.error == zk::Error::ZOK && aclv.found)
                    appendReplicationEntry("m\taclv:" + path + "\t" + base64Encode(aclv.value));
            }
            else
            {
                replication_force_snapshot.store(true);
            }
        }
        else if (opnum == kOpReconfig)
        {
            const auto cfg = backend->metaGet("sys:reconfig:payload");
            if (cfg.error == zk::Error::ZOK && cfg.found)
                appendReplicationEntry("m\tsys:reconfig:payload\t" + base64Encode(cfg.value));
            const auto ver = backend->metaGet("sys:reconfig:version");
            if (ver.error == zk::Error::ZOK && ver.found)
                appendReplicationEntry("m\tsys:reconfig:version\t" + base64Encode(ver.value));
        }
        else if (opnum == kOpMulti)
        {
            // Multi ops are logged in detail inside the multi execution block.
        }
    }

    if (error == zk::Error::ZOK && getNodeRole() == NodeRole::Leader && state_changing_op)
    {
        std::vector<std::string> tx_ops;
        if (replication_log_marked)
        {
            std::lock_guard lock(replication_mutex);
            for (const auto & e : replication_log)
            {
                if (e.idx >= replication_log_mark_next)
                    tx_ops.push_back(e.line);
            }
        }

        two_phase_txid = std::to_string(current_term.load()) + "-" + std::to_string(tx_next_id.fetch_add(1));
        const std::string coord_key = std::string(k2pcCoordPrefix) + two_phase_txid;
        const auto coord_prepared = backend->metaSet(coord_key, "prepared");
        if (coord_prepared.error != zk::Error::ZOK)
        {
            if (atomic_multi_defer_commit && atomic_multi_started)
            {
                (void)backend->rollbackAtomic();
                atomic_multi_started = false;
                atomic_multi_defer_commit = false;
            }
            if (atomic_single_started)
            {
                (void)backend->rollbackAtomic();
                atomic_single_started = false;
            }
            rollback_replication_log_to_mark();
            pending_watch_events.clear();
            payload.clear();
            error = zk::Error::ZCONNECTIONLOSS;
        }

        bool prepare_ok = false;
        if (error == zk::Error::ZOK)
        {
            if (!legacy_2pc_rpc)
            {
                std::string joined;
                for (const auto & op : tx_ops)
                {
                    joined += op;
                    joined.push_back('\n');
                }
                appendReplicationEntry("m\t" + coord_key + "\t" + base64Encode("prepared"));
                appendReplicationEntry("2p\tprepare\t" + two_phase_txid + "\t" + base64Encode(joined));
                if (!replicateToWriteQuorum(false))
                {
                    if (atomic_multi_defer_commit && atomic_multi_started)
                    {
                        (void)backend->rollbackAtomic();
                        atomic_multi_started = false;
                        atomic_multi_defer_commit = false;
                    }
                    if (atomic_single_started)
                    {
                        (void)backend->rollbackAtomic();
                        atomic_single_started = false;
                    }
                    rollback_replication_log_to_mark();
                    pending_watch_events.clear();
                    payload.clear();
                    error = zk::Error::ZCONNECTIONLOSS;
                }
            }
        }

        if (error == zk::Error::ZOK)
        {
            if (legacy_2pc_rpc)
                prepare_ok = replicatePrepareToWriteQuorum(two_phase_txid, tx_ops);
            else
                prepare_ok = true;
        }

        if (error == zk::Error::ZOK && !prepare_ok)
        {
            if (atomic_multi_defer_commit && atomic_multi_started)
            {
                (void)backend->rollbackAtomic();
                atomic_multi_started = false;
                atomic_multi_defer_commit = false;
            }
            if (atomic_single_started)
            {
                (void)backend->rollbackAtomic();
                atomic_single_started = false;
            }
            rollback_replication_log_to_mark();
            pending_watch_events.clear();
            payload.clear();
            (void)backend->metaSet(coord_key, "aborted");
            if (!legacy_2pc_rpc)
                appendReplicationEntry("m\t" + coord_key + "\t" + base64Encode("aborted"));
            if (legacy_2pc_rpc)
                replicateDecisionBestEffort(two_phase_txid, false);
            else
                appendReplicationEntry("2p\tabort\t" + two_phase_txid);
            (void)backend->metaDelete(coord_key);
            if (!legacy_2pc_rpc)
            {
                appendReplicationEntry("x\t" + coord_key);
                (void)replicateToWriteQuorum();
            }
            if (debug_errors)
                std::cerr << "[err] xid=" << xid << " op=" << opnum << " txid=" << two_phase_txid << " reason=prepare_quorum_failed\n";
            error = zk::Error::ZCONNECTIONLOSS;
        }
        else
        {
            two_phase_prepare_ok = true;
        }
    }

    if (error == zk::Error::ZOK)
    {
        if (!defer_local_commit_until_decision && atomic_multi_defer_commit && atomic_multi_started)
        {
            if (!backend->commitAtomic())
            {
                if (debug_errors)
                    std::cerr << "[err] xid=" << xid << " op=" << opnum << " txid=" << two_phase_txid << " reason=commit_atomic_multi_failed\n";
                error = zk::Error::ZCONNECTIONLOSS;
                rollback_replication_log_to_mark();
                pending_watch_events.clear();
                payload.clear();
                if (getNodeRole() == NodeRole::Leader)
                    replication_force_snapshot.store(true);
            }
            atomic_multi_started = false;
            atomic_multi_defer_commit = false;
        }
        if (error == zk::Error::ZOK && !defer_local_commit_until_decision && atomic_single_started)
        {
            if (!backend->commitAtomic())
            {
                if (debug_errors)
                    std::cerr << "[err] xid=" << xid << " op=" << opnum << " txid=" << two_phase_txid << " reason=commit_atomic_single_failed\n";
                error = zk::Error::ZCONNECTIONLOSS;
                rollback_replication_log_to_mark();
                pending_watch_events.clear();
                payload.clear();
                if (getNodeRole() == NodeRole::Leader)
                    replication_force_snapshot.store(true);
            }
            atomic_single_started = false;
        }

        if (error == zk::Error::ZOK && getNodeRole() == NodeRole::Leader && state_changing_op && two_phase_prepare_ok)
        {
            const std::string coord_key = std::string(k2pcCoordPrefix) + two_phase_txid;
            const auto coord_committed = backend->metaSet(coord_key, "committed");
            if (coord_committed.error != zk::Error::ZOK)
            {
                pending_watch_events.clear();
                payload.clear();
                error = zk::Error::ZCONNECTIONLOSS;
            }
            else
            {
                bool decision_ok = false;
                if (legacy_2pc_rpc)
                {
                    decision_ok = replicateDecisionToWriteQuorum(two_phase_txid, true);
                }
                else
                {
                    appendReplicationEntry("m\t" + coord_key + "\t" + base64Encode("committed"));
                    appendReplicationEntry("2p\tcommit\t" + two_phase_txid);
                    decision_ok = replicateToWriteQuorum(false);
                }
                if (!decision_ok)
                {
                    pending_watch_events.clear();
                    payload.clear();
                    if (debug_errors)
                        std::cerr << "[err] xid=" << xid << " op=" << opnum << " txid=" << two_phase_txid << " reason=decision_quorum_failed\n";
                    error = zk::Error::ZCONNECTIONLOSS;
                }
                else
                {
                    (void)backend->metaDelete(coord_key);
                    if (!legacy_2pc_rpc)
                    {
                        appendReplicationEntry("x\t" + coord_key);
                        write_quorum_confirmed = true;
                    }
                    else
                    {
                        // Legacy 2PC already reached quorum via tx_prepare/tx_commit.
                        // Avoid an additional synchronous replication round on the
                        // request path, which can push client response latency
                        // beyond socket timeouts during failover churn.
                        write_quorum_confirmed = true;
                    }
                }
            }
        }

        if (error == zk::Error::ZOK && defer_local_commit_until_decision && atomic_multi_defer_commit && atomic_multi_started)
        {
            if (!backend->commitAtomic())
            {
                if (debug_errors)
                    std::cerr << "[err] xid=" << xid << " op=" << opnum << " txid=" << two_phase_txid << " reason=commit_atomic_multi_failed_after_decision\n";
                error = zk::Error::ZCONNECTIONLOSS;
                rollback_replication_log_to_mark();
                pending_watch_events.clear();
                payload.clear();
                if (getNodeRole() == NodeRole::Leader)
                    replication_force_snapshot.store(true);
            }
            atomic_multi_started = false;
            atomic_multi_defer_commit = false;
        }
        if (error == zk::Error::ZOK && defer_local_commit_until_decision && atomic_single_started)
        {
            if (!backend->commitAtomic())
            {
                if (debug_errors)
                    std::cerr << "[err] xid=" << xid << " op=" << opnum << " txid=" << two_phase_txid << " reason=commit_atomic_single_failed_after_decision\n";
                error = zk::Error::ZCONNECTIONLOSS;
                rollback_replication_log_to_mark();
                pending_watch_events.clear();
                payload.clear();
                if (getNodeRole() == NodeRole::Leader)
                    replication_force_snapshot.store(true);
            }
            atomic_single_started = false;
        }
    }

    if (error != zk::Error::ZOK)
    {
        if (atomic_multi_started)
        {
            (void)backend->rollbackAtomic();
            atomic_multi_started = false;
            atomic_multi_defer_commit = false;
        }
        if (atomic_single_started)
        {
            (void)backend->rollbackAtomic();
            atomic_single_started = false;
        }
        rollback_replication_log_to_mark();
    }

    if (error == zk::Error::ZOK && getNodeRole() == NodeRole::Leader && state_changing_op && replication_log_marked && !write_quorum_confirmed)
    {
        if (!replicateToWriteQuorum())
        {
            pending_watch_events.clear();
            payload.clear();
            replication_force_snapshot.store(true);
            error = zk::Error::ZCONNECTIONLOSS;
        }
    }

    const int64_t zx = (error == zk::Error::ZOK) ? nextResponseZxid() : 0;

    std::vector<uint8_t> frame;
    frame.reserve(4 + 16 + payload.size());

    const int32_t body_len = static_cast<int32_t>(16 + payload.size());
    appendI32(frame, body_len);
    appendI32(frame, xid);
    appendI64(frame, zx);
    appendI32(frame, static_cast<int32_t>(error));
    frame.insert(frame.end(), payload.begin(), payload.end());

    response.swap(frame);

    if (error != zk::Error::ZOK)
        total_errors.fetch_add(1);

    if (zx > 0)
    {
        for (const auto & ev : pending_watch_events)
            recordRecentWatchEvent(zx, ev.type, ev.path);
    }

    for (const auto & ev : pending_watch_events)
    {
        const int64_t event_zxid = (zx > 0) ? zx : nextResponseZxid();
        std::unordered_set<int64_t> session_set;
        const std::vector<int64_t> one_time_sessions = (ev.type == kWatchEventNodeChildrenChanged)
            ? consumeChildWatches(ev.path)
            : consumeDataWatches(ev.path);
        for (const auto sid : one_time_sessions)
            session_set.insert(sid);
        const auto persistent_sessions = collectPersistentWatchSessions(ev.path);
        for (const auto sid : persistent_sessions)
            session_set.insert(sid);

        for (int64_t sid : session_set)
        {
            if (!session_manager.hasSession(sid))
                continue;
            if (sid == session_id)
            {
                watch_notifications.push_back(buildWatchNotificationFrame(event_zxid, ev.type, ev.path));
                total_watch_notifications.fetch_add(1);
            }
            else
            {
                const auto frame = buildWatchNotificationFrame(event_zxid, ev.type, ev.path);
                if (!sendFrameToSession(sid, frame))
                {
                    if (std::find(one_time_sessions.begin(), one_time_sessions.end(), sid) != one_time_sessions.end())
                    {
                        // If one-time watch delivery fails, keep watch registered for a later successful trigger.
                        if (ev.type == kWatchEventNodeChildrenChanged)
                            registerChildWatch(sid, ev.path);
                        else
                            registerDataWatch(sid, ev.path);
                    }
                }
                else
                {
                    total_watch_notifications.fetch_add(1);
                }
            }
        }
    }

    if (error == zk::Error::ZOK && isStateChangingOp(opnum) && getNodeRole() != NodeRole::Follower)
    {
        if (getNodeRole() == NodeRole::Leader && replication_log_marked)
        {
            int64_t log_idx = 0;
            {
                std::lock_guard lock(replication_mutex);
                log_idx = replication_next_idx.load() - 1;
            }
            if (log_idx > 0)
            {
                const int64_t cur = commit_index.load();
                if (log_idx > cur)
                    commit_index.store(log_idx);
                last_applied.store(commit_index.load());
            }
        }
        else
        {
            const auto idx = commit_index.fetch_add(1) + 1;
            last_applied.store(idx);
        }
        persistConsensusState();
    }

    if (getNodeRole() == NodeRole::Leader)
        renewLeaderLease();

    return 0;
}

int64_t ZkProtocolServer::nextResponseZxid()
{
    return response_zxid.fetch_add(1);
}

void ZkProtocolServer::recordRecentWatchEvent(int64_t zxid, int32_t type, const std::string & path)
{
    std::lock_guard lock(recent_watch_mutex);
    recent_watch_events.push_back(RecentWatchEvent{zxid, type, path});
    constexpr size_t kMaxRecentWatchEvents = 4096;
    while (recent_watch_events.size() > kMaxRecentWatchEvents)
        recent_watch_events.pop_front();
}

bool ZkProtocolServer::findRecentWatchTrigger(
    int64_t relative_zxid,
    const std::string & path,
    int watch_kind,
    int64_t & event_zxid,
    int32_t & event_type) const
{
    event_zxid = 0;
    event_type = 0;
    std::lock_guard lock(recent_watch_mutex);
    for (const auto & ev : recent_watch_events)
    {
        if (ev.zxid <= relative_zxid || ev.path != path)
            continue;
        if (watch_kind == kSetWatchKindChild)
        {
            if (ev.type != kWatchEventNodeChildrenChanged)
                continue;
        }
        else if (watch_kind == kSetWatchKindData)
        {
            if (ev.type != kWatchEventNodeDataChanged && ev.type != kWatchEventNodeDeleted)
                continue;
        }
        else
        {
            if (ev.type != kWatchEventNodeCreated && ev.type != kWatchEventNodeDataChanged && ev.type != kWatchEventNodeDeleted)
                continue;
        }
        event_zxid = ev.zxid;
        event_type = ev.type;
        return true;
    }
    return false;
}

void ZkProtocolServer::clearSessionState(int64_t session_id)
{
    std::lock_guard sm_lock(state_machine_mutex);
    {
        std::lock_guard lock(watch_mutex);
        auto dit = data_watch_paths_by_session.find(session_id);
        if (dit != data_watch_paths_by_session.end())
        {
            for (const auto & path : dit->second)
            {
                auto pit = data_watches_by_path.find(path);
                if (pit == data_watches_by_path.end())
                    continue;
                pit->second.erase(session_id);
                if (pit->second.empty())
                    data_watches_by_path.erase(pit);
            }
            data_watch_paths_by_session.erase(dit);
        }

        auto cit = child_watch_paths_by_session.find(session_id);
        if (cit != child_watch_paths_by_session.end())
        {
            for (const auto & path : cit->second)
            {
                auto pit = child_watches_by_path.find(path);
                if (pit == child_watches_by_path.end())
                    continue;
                pit->second.erase(session_id);
                if (pit->second.empty())
                    child_watches_by_path.erase(pit);
            }
            child_watch_paths_by_session.erase(cit);
        }

        auto pit = persistent_watch_paths_by_session.find(session_id);
        if (pit != persistent_watch_paths_by_session.end())
        {
            for (const auto & path : pit->second)
            {
                auto wit = persistent_watches_by_path.find(path);
                if (wit == persistent_watches_by_path.end())
                    continue;
                wit->second.erase(session_id);
                if (wit->second.empty())
                    persistent_watches_by_path.erase(wit);
            }
            persistent_watch_paths_by_session.erase(pit);
        }

        auto prit = persistent_recursive_watch_paths_by_session.find(session_id);
        if (prit != persistent_recursive_watch_paths_by_session.end())
        {
            for (const auto & path : prit->second)
            {
                auto wit = persistent_recursive_watches_by_path.find(path);
                if (wit == persistent_recursive_watches_by_path.end())
                    continue;
                wit->second.erase(session_id);
                if (wit->second.empty())
                    persistent_recursive_watches_by_path.erase(wit);
            }
            persistent_recursive_watch_paths_by_session.erase(prit);
        }
    }
    {
        std::lock_guard lock(metadata_mutex);
        session_auth_ids.erase(session_id);
        session_client_ips.erase(session_id);
        session_passwords.erase(session_id);
        session_timeout_ms_by_id.erase(session_id);
        session_last_persist_ms.erase(session_id);
    }
    erasePersistedSession(session_id);
    erasePersistedSessionAuth(session_id);
    unregisterSessionConnection(session_id);
    backend->onSessionClosed(session_id);
    session_manager.closeSession(session_id);
}

void ZkProtocolServer::registerDataWatch(int64_t session_id, const std::string & path)
{
    std::lock_guard lock(watch_mutex);
    data_watches_by_path[path].insert(session_id);
    data_watch_paths_by_session[session_id].insert(path);
}

void ZkProtocolServer::registerChildWatch(int64_t session_id, const std::string & path)
{
    std::lock_guard lock(watch_mutex);
    child_watches_by_path[path].insert(session_id);
    child_watch_paths_by_session[session_id].insert(path);
}

void ZkProtocolServer::registerPersistentWatch(int64_t session_id, const std::string & path)
{
    std::lock_guard lock(watch_mutex);
    persistent_watches_by_path[path].insert(session_id);
    persistent_watch_paths_by_session[session_id].insert(path);
}

void ZkProtocolServer::registerPersistentRecursiveWatch(int64_t session_id, const std::string & path)
{
    std::lock_guard lock(watch_mutex);
    persistent_recursive_watches_by_path[path].insert(session_id);
    persistent_recursive_watch_paths_by_session[session_id].insert(path);
}

void ZkProtocolServer::registerSessionConnection(int64_t session_id, int client_fd)
{
    auto conn = std::make_shared<SessionConnection>();
    conn->fd = client_fd;

    std::lock_guard lock(connections_mutex);
    session_connections[session_id] = std::move(conn);
}

void ZkProtocolServer::unregisterSessionConnection(int64_t session_id)
{
    std::lock_guard lock(connections_mutex);
    session_connections.erase(session_id);
}

bool ZkProtocolServer::sendFrameToSession(int64_t session_id, const std::vector<uint8_t> & frame)
{
    std::shared_ptr<SessionConnection> conn;
    {
        std::lock_guard lock(connections_mutex);
        auto it = session_connections.find(session_id);
        if (it == session_connections.end())
            return false;
        conn = it->second;
    }

    std::lock_guard write_lock(conn->write_mutex);
    if (!conn->compressed)
        return writeExact(conn->fd, frame.data(), frame.size());

    std::vector<uint8_t> wire;
    if (!compressFrame(frame, wire))
        return false;
    return writeExact(conn->fd, wire.data(), wire.size());
}

bool ZkProtocolServer::hasSessionWatchesForPath(int64_t session_id, const std::string & path, bool data_watch, bool child_watch) const
{
    std::lock_guard lock(watch_mutex);
    auto has_session = [&](const auto & by_path) -> bool
    {
        auto it = by_path.find(path);
        return it != by_path.end() && it->second.contains(session_id);
    };

    if (data_watch)
    {
        if (has_session(data_watches_by_path) || has_session(persistent_watches_by_path) || has_session(persistent_recursive_watches_by_path))
            return true;
    }
    if (child_watch)
    {
        if (has_session(child_watches_by_path) || has_session(persistent_watches_by_path) || has_session(persistent_recursive_watches_by_path))
            return true;
    }
    return false;
}

bool ZkProtocolServer::removeSessionWatchesForPath(int64_t session_id, const std::string & path, bool data_watch, bool child_watch)
{
    std::lock_guard lock(watch_mutex);
    bool removed = false;
    if (data_watch)
    {
        auto pit = data_watches_by_path.find(path);
        if (pit != data_watches_by_path.end())
        {
            if (pit->second.erase(session_id) > 0)
                removed = true;
            if (pit->second.empty())
                data_watches_by_path.erase(pit);
        }
        auto sit = data_watch_paths_by_session.find(session_id);
        if (sit != data_watch_paths_by_session.end())
        {
            sit->second.erase(path);
            if (sit->second.empty())
                data_watch_paths_by_session.erase(sit);
        }

        auto ppit = persistent_watches_by_path.find(path);
        if (ppit != persistent_watches_by_path.end())
        {
            if (ppit->second.erase(session_id) > 0)
                removed = true;
            if (ppit->second.empty())
                persistent_watches_by_path.erase(ppit);
        }
        auto psit = persistent_watch_paths_by_session.find(session_id);
        if (psit != persistent_watch_paths_by_session.end())
        {
            psit->second.erase(path);
            if (psit->second.empty())
                persistent_watch_paths_by_session.erase(psit);
        }

        auto prpit = persistent_recursive_watches_by_path.find(path);
        if (prpit != persistent_recursive_watches_by_path.end())
        {
            if (prpit->second.erase(session_id) > 0)
                removed = true;
            if (prpit->second.empty())
                persistent_recursive_watches_by_path.erase(prpit);
        }
        auto prsit = persistent_recursive_watch_paths_by_session.find(session_id);
        if (prsit != persistent_recursive_watch_paths_by_session.end())
        {
            prsit->second.erase(path);
            if (prsit->second.empty())
                persistent_recursive_watch_paths_by_session.erase(prsit);
        }
    }

    if (child_watch)
    {
        auto pit = child_watches_by_path.find(path);
        if (pit != child_watches_by_path.end())
        {
            if (pit->second.erase(session_id) > 0)
                removed = true;
            if (pit->second.empty())
                child_watches_by_path.erase(pit);
        }
        auto sit = child_watch_paths_by_session.find(session_id);
        if (sit != child_watch_paths_by_session.end())
        {
            sit->second.erase(path);
            if (sit->second.empty())
                child_watch_paths_by_session.erase(sit);
        }
    }
    return removed;
}

void ZkProtocolServer::reapExpiredSessions()
{
    std::lock_guard sm_lock(state_machine_mutex);
    const auto expired = session_manager.collectExpiredSessions();
    for (int64_t sid : expired)
    {
        {
            std::lock_guard lock(watch_mutex);
            auto dit = data_watch_paths_by_session.find(sid);
            if (dit != data_watch_paths_by_session.end())
            {
                for (const auto & path : dit->second)
                {
                    auto pit = data_watches_by_path.find(path);
                    if (pit != data_watches_by_path.end())
                    {
                        pit->second.erase(sid);
                        if (pit->second.empty())
                            data_watches_by_path.erase(pit);
                    }
                }
                data_watch_paths_by_session.erase(dit);
            }

            auto cit = child_watch_paths_by_session.find(sid);
            if (cit != child_watch_paths_by_session.end())
            {
                for (const auto & path : cit->second)
                {
                    auto pit = child_watches_by_path.find(path);
                    if (pit != child_watches_by_path.end())
                    {
                        pit->second.erase(sid);
                        if (pit->second.empty())
                            child_watches_by_path.erase(pit);
                    }
                }
                child_watch_paths_by_session.erase(cit);
            }

            auto pit = persistent_watch_paths_by_session.find(sid);
            if (pit != persistent_watch_paths_by_session.end())
            {
                for (const auto & path : pit->second)
                {
                    auto wit = persistent_watches_by_path.find(path);
                    if (wit != persistent_watches_by_path.end())
                    {
                        wit->second.erase(sid);
                        if (wit->second.empty())
                            persistent_watches_by_path.erase(wit);
                    }
                }
                persistent_watch_paths_by_session.erase(pit);
            }

            auto prit = persistent_recursive_watch_paths_by_session.find(sid);
            if (prit != persistent_recursive_watch_paths_by_session.end())
            {
                for (const auto & path : prit->second)
                {
                    auto wit = persistent_recursive_watches_by_path.find(path);
                    if (wit != persistent_recursive_watches_by_path.end())
                    {
                        wit->second.erase(sid);
                        if (wit->second.empty())
                            persistent_recursive_watches_by_path.erase(wit);
                    }
                }
                persistent_recursive_watch_paths_by_session.erase(prit);
            }
        }
        {
            std::lock_guard lock(metadata_mutex);
            session_auth_ids.erase(sid);
            session_client_ips.erase(sid);
            session_passwords.erase(sid);
            session_timeout_ms_by_id.erase(sid);
            session_last_persist_ms.erase(sid);
        }
        erasePersistedSession(sid);
        erasePersistedSessionAuth(sid);
        unregisterSessionConnection(sid);
        backend->onSessionClosed(sid);
    }
}

std::vector<int64_t> ZkProtocolServer::consumeDataWatches(const std::string & path)
{
    std::lock_guard lock(watch_mutex);
    std::vector<int64_t> out;
    auto it = data_watches_by_path.find(path);
    if (it == data_watches_by_path.end())
        return out;

    out.assign(it->second.begin(), it->second.end());
    for (int64_t session_id : out)
    {
        auto sit = data_watch_paths_by_session.find(session_id);
        if (sit == data_watch_paths_by_session.end())
            continue;
        sit->second.erase(path);
        if (sit->second.empty())
            data_watch_paths_by_session.erase(sit);
    }
    data_watches_by_path.erase(it);
    return out;
}

std::vector<int64_t> ZkProtocolServer::consumeChildWatches(const std::string & path)
{
    std::lock_guard lock(watch_mutex);
    std::vector<int64_t> out;
    auto it = child_watches_by_path.find(path);
    if (it == child_watches_by_path.end())
        return out;

    out.assign(it->second.begin(), it->second.end());
    for (int64_t session_id : out)
    {
        auto sit = child_watch_paths_by_session.find(session_id);
        if (sit == child_watch_paths_by_session.end())
            continue;
        sit->second.erase(path);
        if (sit->second.empty())
            child_watch_paths_by_session.erase(sit);
    }
    child_watches_by_path.erase(it);
    return out;
}

std::vector<int64_t> ZkProtocolServer::collectPersistentWatchSessions(const std::string & event_path) const
{
    std::lock_guard lock(watch_mutex);
    std::unordered_set<int64_t> out_set;

    auto it = persistent_watches_by_path.find(event_path);
    if (it != persistent_watches_by_path.end())
    {
        for (const auto sid : it->second)
            out_set.insert(sid);
    }

    for (const auto & [watch_path, sessions] : persistent_recursive_watches_by_path)
    {
        const bool exact = (event_path == watch_path);
        bool child = false;
        if (watch_path == "/")
            child = event_path != "/";
        else
            child = event_path.size() > watch_path.size()
                && event_path.rfind(watch_path, 0) == 0
                && event_path[watch_path.size()] == '/';
        if (!exact && !child)
            continue;
        for (const auto sid : sessions)
            out_set.insert(sid);
    }

    return {out_set.begin(), out_set.end()};
}

std::vector<uint8_t> ZkProtocolServer::buildWatchNotificationFrame(int64_t zxid, int32_t event_type, const std::string & path)
{
    std::vector<uint8_t> payload;
    appendI32(payload, event_type);
    appendI32(payload, kWatchStateSyncConnected);
    appendString(payload, path);

    std::vector<uint8_t> frame;
    appendI32(frame, static_cast<int32_t>(16 + payload.size()));
    appendI32(frame, kWatchXid);
    appendI64(frame, zxid);
    appendI32(frame, 0);
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

bool ZkProtocolServer::readExact(int fd, void * data, size_t size)
{
    auto * p = static_cast<uint8_t *>(data);
    size_t done = 0;
    while (done < size)
    {
        const ssize_t n = ::read(fd, p + done, size - done);
        if (n == 0)
            return false;
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

bool ZkProtocolServer::writeExact(int fd, const void * data, size_t size)
{
    const auto * p = static_cast<const uint8_t *>(data);
    size_t done = 0;
    while (done < size)
    {
        const ssize_t n = ::write(fd, p + done, size - done);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

uint32_t ZkProtocolServer::readU32BE(const uint8_t * p)
{
    return (static_cast<uint32_t>(p[0]) << 24)
        | (static_cast<uint32_t>(p[1]) << 16)
        | (static_cast<uint32_t>(p[2]) << 8)
        | static_cast<uint32_t>(p[3]);
}

uint64_t ZkProtocolServer::readU64BE(const uint8_t * p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}

int32_t ZkProtocolServer::readI32BE(const uint8_t * p)
{
    return static_cast<int32_t>(readU32BE(p));
}

void ZkProtocolServer::writeU32BE(uint8_t * p, uint32_t v)
{
    p[0] = static_cast<uint8_t>((v >> 24) & 0xffU);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xffU);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xffU);
    p[3] = static_cast<uint8_t>(v & 0xffU);
}

void ZkProtocolServer::writeU64BE(uint8_t * p, uint64_t v)
{
    for (int i = 7; i >= 0; --i)
    {
        p[i] = static_cast<uint8_t>(v & 0xffU);
        v >>= 8;
    }
}

void ZkProtocolServer::writeI32BE(uint8_t * p, int32_t v)
{
    writeU32BE(p, static_cast<uint32_t>(v));
}

void ZkProtocolServer::appendI32(std::vector<uint8_t> & out, int32_t v)
{
    const size_t old = out.size();
    out.resize(old + 4);
    writeI32BE(out.data() + old, v);
}

void ZkProtocolServer::appendI64(std::vector<uint8_t> & out, int64_t v)
{
    const size_t old = out.size();
    out.resize(old + 8);
    writeU64BE(out.data() + old, static_cast<uint64_t>(v));
}

void ZkProtocolServer::appendString(std::vector<uint8_t> & out, const std::string & s)
{
    appendI32(out, static_cast<int32_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

void ZkProtocolServer::appendStat(std::vector<uint8_t> & out, const zk::Stat & stat)
{
    appendI64(out, stat.czxid);
    appendI64(out, stat.mzxid);
    appendI64(out, stat.ctime);
    appendI64(out, stat.mtime);
    appendI32(out, stat.version);
    appendI32(out, stat.cversion);
    appendI32(out, stat.aversion);
    appendI64(out, stat.ephemeralOwner);
    appendI32(out, stat.dataLength);
    appendI32(out, stat.numChildren);
    appendI64(out, stat.pzxid);
}

bool ZkProtocolServer::readString(const std::vector<uint8_t> & in, size_t & offset, std::string & out)
{
    if (offset + 4 > in.size())
        return false;
    const int32_t len = readI32BE(in.data() + offset);
    offset += 4;
    if (len < 0)
    {
        out.clear();
        return true;
    }
    if (offset + static_cast<size_t>(len) > in.size())
        return false;
    out.assign(reinterpret_cast<const char *>(in.data() + offset), static_cast<size_t>(len));
    offset += static_cast<size_t>(len);
    return true;
}

bool ZkProtocolServer::skipAclVector(const std::vector<uint8_t> & in, size_t & offset)
{
    if (offset + 4 > in.size())
        return false;
    const int32_t cnt = readI32BE(in.data() + offset);
    offset += 4;
    if (cnt < 0)
        return false;

    for (int32_t i = 0; i < cnt; ++i)
    {
        if (offset + 4 > in.size())
            return false;
        offset += 4; // permissions

        std::string scheme;
        std::string id;
        if (!readString(in, offset, scheme) || !readString(in, offset, id))
            return false;
    }
    return true;
}

bool ZkProtocolServer::compressPayload(const std::vector<uint8_t> & in, std::vector<uint8_t> & out)
{
    uLongf bound = compressBound(static_cast<uLong>(in.size()));
    out.resize(static_cast<size_t>(bound));
    const int rc = ::compress2(
        reinterpret_cast<Bytef *>(out.data()),
        &bound,
        reinterpret_cast<const Bytef *>(in.data()),
        static_cast<uLong>(in.size()),
        Z_BEST_SPEED);
    if (rc != Z_OK)
        return false;
    out.resize(static_cast<size_t>(bound));
    return true;
}

bool ZkProtocolServer::decompressPayload(const std::vector<uint8_t> & in, std::vector<uint8_t> & out)
{
    constexpr size_t kMax = static_cast<size_t>(1 << 28);
    size_t cap = 4096;
    if (cap < in.size() * 2)
        cap = in.size() * 2;
    if (cap > kMax)
        cap = kMax;

    while (cap <= kMax)
    {
        out.resize(cap);
        uLongf out_len = static_cast<uLongf>(out.size());
        const int rc = ::uncompress(
            reinterpret_cast<Bytef *>(out.data()),
            &out_len,
            reinterpret_cast<const Bytef *>(in.data()),
            static_cast<uLong>(in.size()));
        if (rc == Z_OK)
        {
            out.resize(static_cast<size_t>(out_len));
            return true;
        }
        if (rc != Z_BUF_ERROR)
            return false;
        if (cap == kMax)
            return false;
        cap = std::min(kMax, cap * 2);
    }
    return false;
}

bool ZkProtocolServer::compressFrame(const std::vector<uint8_t> & plain_frame, std::vector<uint8_t> & compressed_frame)
{
    if (plain_frame.size() < 4)
        return false;
    const int32_t body_len = readI32BE(plain_frame.data());
    if (body_len < 0 || static_cast<size_t>(body_len) + 4 != plain_frame.size())
        return false;

    std::vector<uint8_t> body(plain_frame.begin() + 4, plain_frame.end());
    std::vector<uint8_t> compressed_body;
    if (!compressPayload(body, compressed_body))
        return false;

    compressed_frame.clear();
    appendI32(compressed_frame, static_cast<int32_t>(compressed_body.size()));
    compressed_frame.insert(compressed_frame.end(), compressed_body.begin(), compressed_body.end());
    return true;
}

ZkProtocolServer::NodeRole ZkProtocolServer::getNodeRole() const
{
    const int raw = node_role_code.load();
    if (raw == static_cast<int>(NodeRole::Leader))
        return NodeRole::Leader;
    if (raw == static_cast<int>(NodeRole::Follower))
        return NodeRole::Follower;
    return NodeRole::Standalone;
}

std::string ZkProtocolServer::getNodeRoleString() const
{
    const auto role = getNodeRole();
    if (role == NodeRole::Leader)
        return "leader";
    if (role == NodeRole::Follower)
        return "follower";
    return "standalone";
}

bool ZkProtocolServer::isReadOnlyMode() const
{
    return options.read_only || getNodeRole() == NodeRole::Follower;
}

bool ZkProtocolServer::applyReplicationDeltaLine(zk::IKeeperBackend & backend_, const std::string & decoded, bool & session_meta_updated)
{
    std::vector<std::string> parts;
    size_t st = 0;
    while (true)
    {
        const auto tab = decoded.find('\t', st);
        if (tab == std::string::npos)
        {
            parts.push_back(decoded.substr(st));
            break;
        }
        parts.push_back(decoded.substr(st, tab - st));
        st = tab + 1;
    }
    if (parts.empty())
        return true;

    if (parts[0] == "c" && parts.size() == 3)
    {
        std::string data;
        if (!base64Decode(parts[2], data))
            return false;
        const auto r = backend_.create(parts[1], data, false, false, true, 0);
        return r.error == zk::Error::ZOK || r.error == zk::Error::ZNODEEXISTS;
    }
    if (parts[0] == "s" && parts.size() == 3)
    {
        std::string data;
        if (!base64Decode(parts[2], data))
            return false;
        const auto r = backend_.set(parts[1], data, -1);
        return r.error == zk::Error::ZOK;
    }
    if (parts[0] == "r" && parts.size() == 2)
    {
        const auto r = backend_.remove(parts[1], -1);
        return r.error == zk::Error::ZOK || r.error == zk::Error::ZNONODE;
    }
    if (parts[0] == "m" && parts.size() == 3)
    {
        std::string value;
        if (!base64Decode(parts[2], value))
            return false;
        const auto r = backend_.metaSet(parts[1], value);
        if (r.error != zk::Error::ZOK)
            return false;
        if (parts[1].rfind("sys:session:", 0) == 0 || parts[1].rfind("sys:session_auth:", 0) == 0)
            session_meta_updated = true;
        return true;
    }
    if (parts[0] == "x" && parts.size() == 2)
    {
        const auto r = backend_.metaDelete(parts[1]);
        if (r.error != zk::Error::ZOK && r.error != zk::Error::ZNONODE)
            return false;
        if (parts[1].rfind("sys:session:", 0) == 0 || parts[1].rfind("sys:session_auth:", 0) == 0)
            session_meta_updated = true;
        return true;
    }
    if (parts[0] == "2p" && parts.size() >= 3)
    {
        const std::string & mode = parts[1];
        const std::string & txid = parts[2];
        if (txid.empty())
            return false;
        const std::string pending_key = std::string(k2pcPendingPrefix) + txid;
        const std::string state_key = std::string(k2pcFollowerStatePrefix) + txid;

        if (mode == "prepare" && parts.size() == 4)
        {
            const auto st = backend_.metaGet(state_key);
            if (st.error != zk::Error::ZOK)
                return false;
            if (st.found && st.value == "committed")
                return true;
            if (st.found && st.value == "aborted")
                return false;
            std::string joined;
            if (!base64Decode(parts[3], joined))
                return false;
            const auto w = backend_.metaSet(pending_key, joined);
            if (w.error != zk::Error::ZOK)
                return false;
            const auto sw = backend_.metaSet(state_key, "prepared");
            return sw.error == zk::Error::ZOK;
        }

        if (mode == "commit" && parts.size() == 3)
        {
            const auto st = backend_.metaGet(state_key);
            if (st.error != zk::Error::ZOK)
                return false;
            if (st.found && st.value == "committed")
                return true;
            if (st.found && st.value == "aborted")
                return false;

            const auto got = backend_.metaGet(pending_key);
            if (got.error != zk::Error::ZOK || !got.found)
                return false;
            std::vector<std::string> lines;
            std::istringstream iss(got.value);
            std::string line;
            while (std::getline(iss, line))
            {
                if (!line.empty())
                    lines.push_back(line);
            }
            bool apply_ok = backend_.beginAtomic();
            bool local_session_meta_updated = false;
            if (apply_ok)
                apply_ok = applyReplicationDeltaLines(backend_, lines, local_session_meta_updated);
            if (apply_ok)
                apply_ok = backend_.commitAtomic();
            else
                (void)backend_.rollbackAtomic();
            if (!apply_ok)
                return false;
            const auto sw = backend_.metaSet(state_key, "committed");
            if (sw.error != zk::Error::ZOK)
                return false;
            (void)backend_.metaDelete(pending_key);
            if (local_session_meta_updated)
                session_meta_updated = true;
            return true;
        }

        if (mode == "abort" && parts.size() == 3)
        {
            const auto st = backend_.metaGet(state_key);
            if (st.error != zk::Error::ZOK)
                return false;
            if (st.found && st.value == "committed")
                return false;
            (void)backend_.metaDelete(pending_key);
            const auto sw = backend_.metaSet(state_key, "aborted");
            return sw.error == zk::Error::ZOK;
        }
        return false;
    }
    return false;
}

bool ZkProtocolServer::applyReplicationDeltaLines(zk::IKeeperBackend & backend_, const std::vector<std::string> & decoded_lines, bool & session_meta_updated)
{
    session_meta_updated = false;
    for (const auto & line : decoded_lines)
    {
        if (!applyReplicationDeltaLine(backend_, line, session_meta_updated))
            return false;
    }
    return true;
}

bool ZkProtocolServer::hasWriteQuorum()
{
    if (getNodeRole() != NodeRole::Leader)
        return true;
    const auto peers = getPeerEndpointsSnapshot();
    if (peers.empty())
        return true;

    const int64_t total_nodes = 1 + static_cast<int64_t>(peers.size());
    const int64_t required = (total_nodes / 2) + 1;
    {
        const int64_t cached_votes = 1 + alive_peers.load();
        if (cached_votes >= required)
            return true;
    }
    for (int attempt = 0; attempt < 3; ++attempt)
    {
        int64_t alive = 0;
        for (const auto & ep : peers)
        {
            if (probePeer(ep))
                ++alive;
        }
        alive_peers.store(alive);
        const int64_t votes = 1 + alive; // self vote + alive peers
        if (votes >= required)
            return true;
        if (attempt < 2)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return false;
}

bool ZkProtocolServer::replicateToWriteQuorum(bool allow_snapshot_fallback)
{
    if (getNodeRole() != NodeRole::Leader)
        return true;
    const auto peers = getPeerEndpointsSnapshot();
    if (peers.empty())
        return true;

    const int64_t total_nodes = 1 + static_cast<int64_t>(peers.size());
    const int64_t required = (total_nodes / 2) + 1;
    // Frontend state-changing requests are sensitive to transient packet loss and
    // short peer stalls. Use bounded retries there; keep background paths single-shot.
    const bool frontend_write_path = state_changing_inflight.load() > 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(frontend_write_path ? 1500 : 0);
    std::unordered_set<std::string> acked;

    while (true)
    {
        for (const auto & ep : peers)
        {
            if (acked.contains(ep))
                continue;
            bool sent = false;
            const bool force_snapshot = replication_force_snapshot.load();
            // When snapshot fallback is disabled (for example, during deferred local
            // commit in log-2PC), always try delta so we never ack quorum with a
            // pre-commit snapshot that may miss in-flight writes.
            if (!force_snapshot || !allow_snapshot_fallback)
                sent = sendReplicationDeltaToPeer(ep);
            if (!sent && allow_snapshot_fallback)
                sent = sendReplicationSnapshotToPeer(ep);
            if (sent)
                acked.insert(ep);
        }

        const int64_t replicated_nodes = 1 + static_cast<int64_t>(acked.size()); // self + acked peers
        alive_peers.store(std::max<int64_t>(0, replicated_nodes - 1));
        if (replicated_nodes >= required)
        {
            replication_force_snapshot.store(false);
            return true;
        }
        if (!frontend_write_path)
            break;
        if (std::chrono::steady_clock::now() >= deadline)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    replication_force_snapshot.store(true);
    return false;
}

bool ZkProtocolServer::replicatePrepareToWriteQuorum(const std::string & txid, const std::vector<std::string> & ops)
{
    if (getNodeRole() != NodeRole::Leader)
        return true;
    const auto peers = getPeerEndpointsSnapshot();
    if (peers.empty())
        return true;

    const int64_t total_nodes = 1 + static_cast<int64_t>(peers.size());
    const int64_t required = (total_nodes / 2) + 1;
    std::unordered_set<std::string> acked;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
    while (true)
    {
        for (const auto & ep : peers)
        {
            if (acked.contains(ep))
                continue;
            if (sendReplication2pcToPeer(ep, "tx_prepare", txid, &ops))
                acked.insert(ep);
        }
        const int64_t ok_nodes = 1 + static_cast<int64_t>(acked.size()); // self + acked peers
        if (ok_nodes >= required)
            return true;
        if (std::chrono::steady_clock::now() >= deadline)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

bool ZkProtocolServer::replicateDecisionToWriteQuorum(const std::string & txid, bool commit)
{
    if (getNodeRole() != NodeRole::Leader)
        return true;
    const auto peers = getPeerEndpointsSnapshot();
    if (peers.empty())
        return true;

    const int64_t total_nodes = 1 + static_cast<int64_t>(peers.size());
    const int64_t required = (total_nodes / 2) + 1;
    const std::string mode = commit ? "tx_commit" : "tx_abort";
    std::unordered_set<std::string> acked;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
    while (true)
    {
        for (const auto & ep : peers)
        {
            if (acked.contains(ep))
                continue;
            if (sendReplication2pcToPeer(ep, mode, txid, nullptr))
                acked.insert(ep);
        }
        const int64_t ok_nodes = 1 + static_cast<int64_t>(acked.size()); // self + acked peers
        if (ok_nodes >= required)
            return true;
        if (std::chrono::steady_clock::now() >= deadline)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

void ZkProtocolServer::replicateDecisionBestEffort(const std::string & txid, bool commit)
{
    if (getNodeRole() != NodeRole::Leader)
        return;
    const auto peers = getPeerEndpointsSnapshot();
    if (peers.empty())
        return;
    const std::string mode = commit ? "tx_commit" : "tx_abort";
    for (const auto & ep : peers)
        (void)sendReplication2pcToPeer(ep, mode, txid, nullptr);
}

bool ZkProtocolServer::isStateChangingOp(int32_t opnum)
{
    return opnum == kOpCreate
        || opnum == kOpCreateIfNotExists
        || opnum == kOpCreate2
        || opnum == kOpCreateContainer
        || opnum == kOpCreateTTL
        || opnum == kOpRemove
        || opnum == kOpDeleteContainer
        || opnum == kOpSet
        || opnum == kOpSetAcl
        || opnum == kOpAuth
        || opnum == kOpReconfig
        || opnum == kOpMulti;
}

int64_t ZkProtocolServer::nowMs()
{
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

void ZkProtocolServer::renewLeaderLease()
{
    leader_lease_deadline_ms.store(nowMs() + options.leader_lease_ms);
}

void ZkProtocolServer::loadConsensusState()
{
    auto load_i64 = [&](const char * key, std::atomic<int64_t> & dst)
    {
        const auto r = backend->metaGet(key);
        if (r.error != zk::Error::ZOK || !r.found || r.value.empty())
            return;
        try
        {
            dst.store(std::stoll(r.value));
        }
        catch (...)
        {
            // ignore malformed persisted value
        }
    };

    load_i64("sys:raft:term", current_term);
    load_i64("sys:raft:voted_for_term", voted_for_term);
    load_i64("sys:raft:commit_index", commit_index);
    load_i64("sys:raft:last_applied", last_applied);

    const auto voted = backend->metaGet("sys:raft:voted_for_candidate");
    if (voted.error == zk::Error::ZOK && voted.found)
        voted_for_candidate = voted.value;
}

void ZkProtocolServer::persistConsensusState()
{
    (void)backend->metaSet("sys:raft:term", std::to_string(current_term.load()));
    (void)backend->metaSet("sys:raft:voted_for_term", std::to_string(voted_for_term.load()));
    (void)backend->metaSet("sys:raft:voted_for_candidate", voted_for_candidate);
    (void)backend->metaSet("sys:raft:commit_index", std::to_string(commit_index.load()));
    (void)backend->metaSet("sys:raft:last_applied", std::to_string(last_applied.load()));
}

void ZkProtocolServer::loadPersistedSessions()
{
    const auto listed = backend->metaListPrefix("sys:session:");
    if (listed.error != zk::Error::ZOK)
        return;

    for (const auto & [k, v] : listed.entries)
    {
        int64_t sid = 0;
        if (!parseSessionMetaKey(k, sid))
            continue;

        int32_t timeout_ms = 0;
        int64_t last_touch_ms = 0;
        std::array<uint8_t, 16> passwd{};
        if (!decodeSessionMeta(v, timeout_ms, last_touch_ms, passwd))
            continue;

        if (!session_manager.importSession(sid, last_touch_ms, timeout_ms))
            continue;

        std::lock_guard lock(metadata_mutex);
        session_passwords[sid] = passwd;
        session_timeout_ms_by_id[sid] = timeout_ms;
        session_last_persist_ms[sid] = last_touch_ms;
    }
    loadPersistedSessionAuth();
}

void ZkProtocolServer::loadPersistedSessionAuth()
{
    const auto listed = backend->metaListPrefix("sys:session_auth:");
    if (listed.error != zk::Error::ZOK)
        return;

    for (const auto & [k, v] : listed.entries)
    {
        int64_t sid = 0;
        if (!parseSessionAuthMetaKey(k, sid))
            continue;
        if (!session_manager.hasSession(sid))
            continue;

        std::unordered_set<std::string> auth_ids;
        if (!decodeSessionAuthMeta(v, auth_ids) || auth_ids.empty())
            continue;

        std::lock_guard lock(metadata_mutex);
        session_auth_ids[sid] = std::move(auth_ids);
    }
}

void ZkProtocolServer::reloadPersistedSessionsAndAuth()
{
    session_manager.clearAll();
    {
        std::lock_guard lock(metadata_mutex);
        session_auth_ids.clear();
        session_client_ips.clear();
        session_passwords.clear();
        session_timeout_ms_by_id.clear();
        session_last_persist_ms.clear();
    }
    loadPersistedSessions();
}

void ZkProtocolServer::recoverPendingFollower2pcTransactions()
{
    const auto listed = backend->metaListPrefix(k2pcPendingPrefix);
    if (listed.error != zk::Error::ZOK)
        return;
    for (const auto & [k, pending_value] : listed.entries)
    {
        const std::string txid = txidFromPrefixedKey(k, k2pcPendingPrefix);
        if (txid.empty())
            continue;

        const auto state = backend->metaGet(std::string(k2pcFollowerStatePrefix) + txid);
        if (state.error != zk::Error::ZOK)
            continue;

        if (state.found && state.value == "committed")
        {
            std::vector<std::string> lines;
            std::istringstream pss(pending_value);
            std::string line;
            while (std::getline(pss, line))
            {
                if (!line.empty())
                    lines.push_back(line);
            }
            bool apply_ok = backend->beginAtomic();
            bool session_meta_updated = false;
            if (apply_ok)
                apply_ok = applyReplicationDeltaLines(*backend, lines, session_meta_updated);
            if (apply_ok)
                apply_ok = backend->commitAtomic();
            else
                (void)backend->rollbackAtomic();
            if (apply_ok)
            {
                (void)backend->metaDelete(std::string(k2pcPendingPrefix) + txid);
                if (session_meta_updated)
                    reloadPersistedSessionsAndAuth();
            }
            continue;
        }

        // For startup leftovers in unknown/prepared/aborted states, prefer safe abort cleanup.
        (void)backend->metaDelete(std::string(k2pcPendingPrefix) + txid);
        (void)backend->metaSet(std::string(k2pcFollowerStatePrefix) + txid, "aborted");
    }
    gcFollower2pcState();
}

void ZkProtocolServer::gcFollower2pcState()
{
    const auto listed = backend->metaListPrefix(k2pcFollowerStatePrefix);
    if (listed.error != zk::Error::ZOK)
        return;
    const int64_t keep_term = std::max<int64_t>(0, current_term.load() - 2);
    for (const auto & [k, _] : listed.entries)
    {
        const std::string txid = txidFromPrefixedKey(k, k2pcFollowerStatePrefix);
        if (txid.empty())
            continue;
        int64_t tx_term = 0;
        if (!parseTxidTerm(txid, tx_term))
            continue;
        if (tx_term > keep_term)
            continue;
        const auto pending = backend->metaGet(std::string(k2pcPendingPrefix) + txid);
        if (pending.error == zk::Error::ZOK && !pending.found)
            (void)backend->metaDelete(std::string(k2pcFollowerStatePrefix) + txid);
    }
}

void ZkProtocolServer::recoverCoordinator2pcTransactions()
{
    if (getNodeRole() != NodeRole::Leader)
        return;
    // Keep request latency predictable: if a foreground state-changing request
    // is in-flight, defer heavy coordinator recovery to the next heartbeat.
    if (state_changing_inflight.load() > 0)
        return;
    const bool legacy_2pc_rpc = std::getenv("FDBKEEPER_2PC_LOG_COMMIT") == nullptr;

    const auto listed = backend->metaListPrefix(k2pcCoordPrefix);
    if (listed.error != zk::Error::ZOK)
        return;

    for (const auto & [k, v] : listed.entries)
    {
        const std::string txid = txidFromPrefixedKey(k, k2pcCoordPrefix);
        if (txid.empty())
            continue;
        if (v == "committed")
        {
            bool ok = false;
            if (legacy_2pc_rpc)
            {
                ok = replicateDecisionToWriteQuorum(txid, true);
            }
            else
            {
                appendReplicationEntry("2p\tcommit\t" + txid);
                ok = replicateToWriteQuorum();
            }
            if (ok)
            {
                (void)backend->metaDelete(std::string(k2pcCoordPrefix) + txid);
                appendReplicationEntry("x\t" + std::string(k2pcCoordPrefix) + txid);
                (void)replicateToWriteQuorum();
            }
        }
        else
        {
            // "prepared" and unknown values are converged to abort to avoid limbo.
            (void)backend->metaSet(std::string(k2pcCoordPrefix) + txid, "aborted");
            appendReplicationEntry("m\t" + std::string(k2pcCoordPrefix) + txid + "\t" + base64Encode("aborted"));
            (void)replicateToWriteQuorum();
            if (legacy_2pc_rpc)
                replicateDecisionBestEffort(txid, false);
            else
            {
                appendReplicationEntry("2p\tabort\t" + txid);
                (void)replicateToWriteQuorum();
            }
            (void)backend->metaDelete(std::string(k2pcCoordPrefix) + txid);
            appendReplicationEntry("x\t" + std::string(k2pcCoordPrefix) + txid);
            (void)replicateToWriteQuorum();
        }
    }
}

void ZkProtocolServer::persistSessionState(
    int64_t session_id,
    int32_t timeout_ms,
    const std::array<uint8_t, 16> & passwd,
    int64_t last_touch_ms,
    bool replicate)
{
    const int64_t touch = (last_touch_ms > 0) ? last_touch_ms : nowMs();
    const std::string key = sessionMetaKey(session_id);
    const std::string value = encodeSessionMeta(timeout_ms, touch, passwd);
    (void)backend->metaSet(key, value);
    {
        std::lock_guard lock(metadata_mutex);
        session_last_persist_ms[session_id] = touch;
    }
    if (replicate && getNodeRole() == NodeRole::Leader)
        appendReplicationEntry("m\t" + key + "\t" + base64Encode(value));
}

void ZkProtocolServer::persistSessionAuthState(int64_t session_id)
{
    std::unordered_set<std::string> auth_ids;
    {
        std::lock_guard lock(metadata_mutex);
        auto it = session_auth_ids.find(session_id);
        if (it == session_auth_ids.end())
            return;
        auth_ids = it->second;
    }
    const std::string key = sessionAuthMetaKey(session_id);
    const std::string value = encodeSessionAuthMeta(auth_ids);
    (void)backend->metaSet(key, value);
    if (getNodeRole() == NodeRole::Leader)
        appendReplicationEntry("m\t" + key + "\t" + base64Encode(value));
}

void ZkProtocolServer::touchPersistedSession(int64_t session_id)
{
    int32_t timeout_ms = 0;
    std::array<uint8_t, 16> passwd{};
    int64_t last_persist_ms = 0;
    {
        std::lock_guard lock(metadata_mutex);
        auto tit = session_timeout_ms_by_id.find(session_id);
        auto pit = session_passwords.find(session_id);
        if (tit == session_timeout_ms_by_id.end() || pit == session_passwords.end())
            return;
        timeout_ms = tit->second;
        passwd = pit->second;
        auto lit = session_last_persist_ms.find(session_id);
        if (lit != session_last_persist_ms.end())
            last_persist_ms = lit->second;
    }
    const int64_t now = nowMs();
    // Touch meta frequently for local expiry/restart semantics, but replicate at a lower rate.
    const bool replicate = (now - last_persist_ms) >= 1000;
    persistSessionState(session_id, timeout_ms, passwd, now, replicate);
}

void ZkProtocolServer::erasePersistedSession(int64_t session_id)
{
    const std::string key = sessionMetaKey(session_id);
    (void)backend->metaDelete(key);
    {
        std::lock_guard lock(metadata_mutex);
        session_last_persist_ms.erase(session_id);
    }
    if (getNodeRole() == NodeRole::Leader)
        appendReplicationEntry("x\t" + key);
}

void ZkProtocolServer::erasePersistedSessionAuth(int64_t session_id)
{
    const std::string key = sessionAuthMetaKey(session_id);
    (void)backend->metaDelete(key);
    if (getNodeRole() == NodeRole::Leader)
        appendReplicationEntry("x\t" + key);
}

void ZkProtocolServer::loadPersistedReplicationLog()
{
    const auto listed = backend->metaListPrefix("sys:raft:log:");
    if (listed.error != zk::Error::ZOK)
        return;

    std::vector<ReplicationEntry> loaded;
    loaded.reserve(listed.entries.size());
    int64_t max_idx = 0;
    for (const auto & [k, v] : listed.entries)
    {
        int64_t idx = 0;
        if (!parseRaftLogMetaKey(k, idx))
            continue;
        int64_t term = 0;
        std::string line = v;
        const auto tab = v.find('\t');
        if (tab != std::string::npos)
        {
            try
            {
                term = std::stoll(v.substr(0, tab));
                line = v.substr(tab + 1);
            }
            catch (...)
            {
                term = 0;
                line = v;
            }
        }
        loaded.push_back(ReplicationEntry{idx, term, std::move(line)});
        if (idx > max_idx)
            max_idx = idx;
    }
    std::sort(loaded.begin(), loaded.end(), [](const ReplicationEntry & a, const ReplicationEntry & b)
    {
        return a.idx < b.idx;
    });

    if (loaded.size() > kMaxReplicationLogEntries)
    {
        const size_t drop = loaded.size() - kMaxReplicationLogEntries;
        loaded.erase(loaded.begin(), loaded.begin() + static_cast<std::ptrdiff_t>(drop));
    }

    int64_t next_idx = max_idx + 1;
    const auto next_meta = backend->metaGet("sys:raft:log_next");
    if (next_meta.error == zk::Error::ZOK && next_meta.found && !next_meta.value.empty())
    {
        try
        {
            next_idx = std::max(next_idx, std::stoll(next_meta.value));
        }
        catch (...)
        {
            // ignore malformed value
        }
    }
    if (next_idx <= 0)
        next_idx = 1;

    std::lock_guard lock(replication_mutex);
    replication_log = std::move(loaded);
    replication_next_idx.store(next_idx);
}

void ZkProtocolServer::persistReplicationEntry(int64_t idx, int64_t term, const std::string & line)
{
    (void)backend->metaSet(raftLogMetaKey(idx), std::to_string(term) + "\t" + line);
    (void)backend->metaSet("sys:raft:log_next", std::to_string(idx + 1));
}

void ZkProtocolServer::truncatePersistedReplicationLogFrom(int64_t start_idx)
{
    const auto listed = backend->metaListPrefix("sys:raft:log:");
    if (listed.error != zk::Error::ZOK)
        return;
    for (const auto & [k, _] : listed.entries)
    {
        int64_t idx = 0;
        if (!parseRaftLogMetaKey(k, idx))
            continue;
        if (idx >= start_idx)
            (void)backend->metaDelete(k);
    }
    (void)backend->metaSet("sys:raft:log_next", std::to_string(start_idx));
}

void ZkProtocolServer::purgePersistedReplicationLogBefore(int64_t keep_from_idx)
{
    const auto listed = backend->metaListPrefix("sys:raft:log:");
    if (listed.error != zk::Error::ZOK)
        return;
    for (const auto & [k, _] : listed.entries)
    {
        int64_t idx = 0;
        if (!parseRaftLogMetaKey(k, idx))
            continue;
        if (idx < keep_from_idx)
            (void)backend->metaDelete(k);
    }
}

void ZkProtocolServer::onBecameLeader()
{
    std::lock_guard lock(replication_mutex);
    peer_replicated_idx.clear();
    // A leader must consider itself as the vote owner for current term.
    voted_for_term.store(current_term.load());
    voted_for_candidate = selfEndpoint();
    // Force snapshot for new leadership epoch to avoid stale peer cursor usage.
    replication_force_snapshot.store(true);
    last_leader_contact_ms.store(nowMs());
    persistConsensusState();
}

void ZkProtocolServer::onBecameFollower()
{
    std::lock_guard lock(replication_mutex);
    peer_replicated_idx.clear();
    // Follower does not push replication, so clear pending leader-side force flag.
    replication_force_snapshot.store(false);
    last_leader_contact_ms.store(nowMs());
    persistConsensusState();
}

void ZkProtocolServer::maybeAutoDemoteLeader()
{
    if (!options.auto_demote_on_lease_expiry)
        return;
    if (getNodeRole() != NodeRole::Leader)
        return;
    const auto deadline = leader_lease_deadline_ms.load();
    if (deadline > 0 && nowMs() > deadline)
    {
        node_role_code.store(static_cast<int>(NodeRole::Follower));
        onBecameFollower();
        leader_lease_deadline_ms.store(0);
    }
}

void ZkProtocolServer::setPeerEndpoints(std::vector<std::string> peers)
{
    std::unordered_set<std::string> seen;
    std::vector<std::string> normalized;
    normalized.reserve(peers.size());
    const auto self = selfEndpoint();
    for (auto & ep : peers)
    {
        if (ep.empty() || ep == self || seen.contains(ep))
            continue;
        seen.insert(ep);
        normalized.push_back(std::move(ep));
    }

    {
        std::lock_guard lock(peers_mutex);
        peer_endpoints = normalized;
    }
    {
        std::lock_guard lock(replication_mutex);
        for (auto it = peer_replicated_idx.begin(); it != peer_replicated_idx.end();)
        {
            if (!seen.contains(it->first))
                it = peer_replicated_idx.erase(it);
            else
                ++it;
        }
        replication_force_snapshot.store(true);
    }
}

std::vector<std::string> ZkProtocolServer::getPeerEndpointsSnapshot() const
{
    std::lock_guard lock(peers_mutex);
    return peer_endpoints;
}

std::vector<std::string> ZkProtocolServer::parseReconfigPeers(const std::string & cfg) const
{
    auto trim = [](const std::string & s) -> std::string
    {
        size_t l = 0;
        while (l < s.size() && std::isspace(static_cast<unsigned char>(s[l])))
            ++l;
        size_t r = s.size();
        while (r > l && std::isspace(static_cast<unsigned char>(s[r - 1])))
            --r;
        return s.substr(l, r - l);
    };
    auto maybe_push_host_port = [](const std::string & candidate, std::vector<std::string> & out)
    {
        const auto c = candidate.find(':');
        if (c == std::string::npos || c == 0 || c + 1 >= candidate.size())
            return;
        const std::string host = candidate.substr(0, c);
        int port = 0;
        try
        {
            port = std::stoi(candidate.substr(c + 1));
        }
        catch (...)
        {
            return;
        }
        if (port <= 0 || port > 65535)
            return;
        in_addr addr{};
        if (::inet_pton(AF_INET, host.c_str(), &addr) != 1)
            return;
        out.push_back(host + ":" + std::to_string(port));
    };

    std::vector<std::string> out;
    std::istringstream iss(cfg);
    std::string line;
    while (std::getline(iss, line))
    {
        line = trim(line);
        if (line.empty())
            continue;
        if (line.rfind("server.", 0) != 0)
            continue;
        const auto eq = line.find('=');
        if (eq == std::string::npos || eq + 1 >= line.size())
            continue;
        std::string rhs = trim(line.substr(eq + 1));
        if (rhs.empty())
            continue;
        const auto semi = rhs.rfind(';');
        if (semi != std::string::npos && semi + 1 < rhs.size())
            rhs = trim(rhs.substr(semi + 1));
        const auto pipe = rhs.find('|');
        if (pipe != std::string::npos)
            rhs = trim(rhs.substr(0, pipe));
        maybe_push_host_port(rhs, out);
    }
    return out;
}

std::vector<std::string> ZkProtocolServer::splitPeers(const std::string & peers)
{
    std::vector<std::string> out;
    std::string cur;
    for (const char ch : peers)
    {
        if (ch == ',')
        {
            if (!cur.empty())
                out.push_back(cur);
            cur.clear();
        }
        else if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r')
        {
            cur.push_back(ch);
        }
    }
    if (!cur.empty())
        out.push_back(cur);
    return out;
}

bool ZkProtocolServer::probePeer(const std::string & endpoint) const
{
    const auto pos = endpoint.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= endpoint.size())
        return false;
    const std::string host = endpoint.substr(0, pos);
    int port = 0;
    try
    {
        port = std::stoi(endpoint.substr(pos + 1));
    }
    catch (...)
    {
        return false;
    }
    if (port <= 0 || port > 65535)
        return false;

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 1500 * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1)
    {
        ::close(fd);
        return false;
    }
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
        ::close(fd);
        return false;
    }
    static constexpr char kRaft[] = "raft";
    if (!writeExact(fd, kRaft, sizeof(kRaft) - 1))
    {
        ::close(fd);
        return false;
    }
    char buf[128]{};
    const ssize_t n = ::read(fd, buf, sizeof(buf));
    ::close(fd);
    if (n <= 0)
        return false;
    const std::string resp(buf, static_cast<size_t>(n));
    return resp.find("term=") != std::string::npos;
}

std::string ZkProtocolServer::selfEndpoint() const
{
    return options.bind_host + ":" + std::to_string(options.port);
}

bool ZkProtocolServer::sendLeaderHeartbeatToPeer(const std::string & endpoint, int64_t & peer_term) const
{
    peer_term = 0;
    const auto pos = endpoint.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= endpoint.size())
        return false;
    const std::string host = endpoint.substr(0, pos);
    int port = 0;
    try
    {
        port = std::stoi(endpoint.substr(pos + 1));
    }
    catch (...)
    {
        return false;
    }
    if (port <= 0 || port > 65535)
        return false;

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 1500 * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1)
    {
        ::close(fd);
        return false;
    }
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
        ::close(fd);
        return false;
    }
    uint8_t cmd[4]{};
    writeU32BE(cmd, kRhbTCmd);
    if (!writeExact(fd, cmd, sizeof(cmd)))
    {
        ::close(fd);
        return false;
    }
    const std::string payload =
        "term=" + std::to_string(current_term.load()) + ";"
        + "leader=" + selfEndpoint() + ";";
    uint8_t len_buf[4]{};
    writeI32BE(len_buf, static_cast<int32_t>(payload.size()));
    if (!writeExact(fd, len_buf, sizeof(len_buf)) || !writeExact(fd, payload.data(), payload.size()))
    {
        ::close(fd);
        return false;
    }
    char resp[64]{};
    const ssize_t n = ::read(fd, resp, sizeof(resp));
    ::close(fd);
    if (n <= 0)
        return false;
    const std::string out(resp, static_cast<size_t>(n));
    const auto term_pos = out.find("term=");
    if (term_pos != std::string::npos)
    {
        size_t end = out.find(';', term_pos);
        if (end == std::string::npos)
            end = out.size();
        try
        {
            peer_term = std::stoll(out.substr(term_pos + 5, end - (term_pos + 5)));
        }
        catch (...)
        {
            peer_term = 0;
        }
    }
    const bool ok = out.find("ok") != std::string::npos;
    return ok;
}

bool ZkProtocolServer::requestVoteFromPeer(const std::string & endpoint, int64_t term, const std::string & candidate_id, int64_t & peer_term) const
{
    peer_term = 0;
    const auto pos = endpoint.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= endpoint.size())
        return false;
    const std::string host = endpoint.substr(0, pos);
    int port = 0;
    try
    {
        port = std::stoi(endpoint.substr(pos + 1));
    }
    catch (...)
    {
        return false;
    }
    if (port <= 0 || port > 65535)
        return false;

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 1500 * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1)
    {
        ::close(fd);
        return false;
    }
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
        ::close(fd);
        return false;
    }
    uint8_t cmd[4]{};
    writeU32BE(cmd, kRVotCmd);
    if (!writeExact(fd, cmd, sizeof(cmd)))
    {
        ::close(fd);
        return false;
    }
    const std::string payload =
        "term=" + std::to_string(term) + ";"
        + "candidate=" + candidate_id + ";";
    uint8_t len_buf[4]{};
    writeI32BE(len_buf, static_cast<int32_t>(payload.size()));
    if (!writeExact(fd, len_buf, sizeof(len_buf)) || !writeExact(fd, payload.data(), payload.size()))
    {
        ::close(fd);
        return false;
    }
    char resp[64]{};
    const ssize_t n = ::read(fd, resp, sizeof(resp));
    ::close(fd);
    if (n <= 0)
        return false;
    const std::string out(resp, static_cast<size_t>(n));
    const auto term_pos = out.find("term=");
    if (term_pos != std::string::npos)
    {
        size_t end = out.find(';', term_pos);
        if (end == std::string::npos)
            end = out.size();
        try
        {
            peer_term = std::stoll(out.substr(term_pos + 5, end - (term_pos + 5)));
        }
        catch (...)
        {
            peer_term = 0;
        }
    }
    return out.find("yes") != std::string::npos;
}

bool ZkProtocolServer::runElectionRound()
{
    const auto peers = getPeerEndpointsSnapshot();
    if (peers.empty())
        return false;
    int64_t term = 0;
    {
        std::lock_guard lock(election_mutex);
        term = current_term.fetch_add(1) + 1;
        voted_for_term.store(term);
        voted_for_candidate = selfEndpoint();
        persistConsensusState();
    }

    int64_t votes = 1;
    const int64_t total_nodes = 1 + static_cast<int64_t>(peers.size());
    const int64_t required = (total_nodes / 2) + 1;
    for (const auto & ep : peers)
    {
        int64_t peer_term = 0;
        if (requestVoteFromPeer(ep, term, selfEndpoint(), peer_term))
            ++votes;
        if (peer_term > term)
        {
            std::lock_guard lock(election_mutex);
            if (peer_term > current_term.load())
            {
                current_term.store(peer_term);
                voted_for_term.store(0);
                voted_for_candidate.clear();
                node_role_code.store(static_cast<int>(NodeRole::Follower));
                onBecameFollower();
                last_leader_contact_ms.store(nowMs());
                persistConsensusState();
            }
            return false;
        }
    }
    if (votes >= required)
    {
        node_role_code.store(static_cast<int>(NodeRole::Leader));
        onBecameLeader();
        renewLeaderLease();
        return true;
    }
    return false;
}

bool ZkProtocolServer::sendReplication2pcToPeer(
    const std::string & endpoint,
    const std::string & mode,
    const std::string & txid,
    const std::vector<std::string> * ops) const
{
    const bool debug_2pc = std::getenv("FDBKEEPER_DEBUG_2PC") != nullptr;
    const auto pos = endpoint.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= endpoint.size())
        return false;
    const std::string host = endpoint.substr(0, pos);
    int port = 0;
    try
    {
        port = std::stoi(endpoint.substr(pos + 1));
    }
    catch (...)
    {
        return false;
    }
    if (port <= 0 || port > 65535)
        return false;

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
    {
        if (debug_2pc)
            std::cerr << "[2pc] socket failed mode=" << mode << " txid=" << txid << " peer=" << endpoint << " errno=" << errno << "\n";
        return false;
    }
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 700 * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1)
    {
        if (debug_2pc)
            std::cerr << "[2pc] inet_pton failed mode=" << mode << " txid=" << txid << " peer=" << endpoint << "\n";
        ::close(fd);
        return false;
    }
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
        if (debug_2pc)
            std::cerr << "[2pc] connect failed mode=" << mode << " txid=" << txid << " peer=" << endpoint << " errno=" << errno << "\n";
        ::close(fd);
        return false;
    }

    uint8_t cmd[4]{};
    writeU32BE(cmd, kRplgCmd);
    if (!writeExact(fd, cmd, sizeof(cmd)))
    {
        if (debug_2pc)
            std::cerr << "[2pc] write cmd failed mode=" << mode << " txid=" << txid << " peer=" << endpoint << "\n";
        ::close(fd);
        return false;
    }

    std::string payload =
        "term=" + std::to_string(current_term.load()) + ";"
        + "commit=" + std::to_string(commit_index.load()) + ";"
        + "applied=" + std::to_string(last_applied.load()) + ";"
        + "mode=" + mode + ";"
        + "txid=" + txid + ";\n";
    if (ops)
    {
        for (const auto & op : *ops)
            payload += "d:" + base64Encode(op) + "\n";
    }

    uint8_t len_buf[4]{};
    writeI32BE(len_buf, static_cast<int32_t>(payload.size()));
    if (!writeExact(fd, len_buf, sizeof(len_buf)) || !writeExact(fd, payload.data(), payload.size()))
    {
        if (debug_2pc)
            std::cerr << "[2pc] write payload failed mode=" << mode << " txid=" << txid << " peer=" << endpoint << "\n";
        ::close(fd);
        return false;
    }
    char ack[2]{};
    const bool ok = readExact(fd, ack, sizeof(ack)) && ack[0] == 'o' && ack[1] == 'k';
    if (!ok && debug_2pc)
        std::cerr << "[2pc] bad ack mode=" << mode << " txid=" << txid << " peer=" << endpoint << " ack0=" << static_cast<int>(ack[0]) << " ack1=" << static_cast<int>(ack[1]) << "\n";
    ::close(fd);
    return ok;
}

bool ZkProtocolServer::sendReplicationSnapshotToPeer(const std::string & endpoint) const
{
    const auto pos = endpoint.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= endpoint.size())
        return false;
    const std::string host = endpoint.substr(0, pos);
    int port = 0;
    try
    {
        port = std::stoi(endpoint.substr(pos + 1));
    }
    catch (...)
    {
        return false;
    }
    if (port <= 0 || port > 65535)
        return false;

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 700 * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1)
    {
        ::close(fd);
        return false;
    }
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
        ::close(fd);
        return false;
    }
    uint8_t cmd[4]{};
    writeU32BE(cmd, kRplgCmd);
    if (!writeExact(fd, cmd, sizeof(cmd)))
    {
        ::close(fd);
        return false;
    }
    std::string payload =
        "term=" + std::to_string(current_term.load()) + ";"
        + "commit=" + std::to_string(commit_index.load()) + ";"
        + "applied=" + std::to_string(last_applied.load()) + ";\n";

    // Build a lightweight snapshot of persistent tree state to allow follower catch-up.
    // Format per line: n:<path>\t<base64_data>\n
    std::vector<std::string> paths;
    std::function<void(const std::string &)> collect_paths = [&](const std::string & path)
    {
        const auto listed = backend->list(path, zk::ListRequestType::ALL);
        if (listed.error != zk::Error::ZOK)
            return;
        for (const auto & child : listed.names)
        {
            const std::string child_path = (path == "/") ? "/" + child : path + "/" + child;
            paths.push_back(child_path);
            collect_paths(child_path);
        }
    };
    collect_paths("/");
    std::sort(paths.begin(), paths.end(), [](const std::string & a, const std::string & b)
    {
        return a.size() < b.size();
    });

    for (const auto & path : paths)
    {
        const auto got = backend->get(path);
        if (got.error != zk::Error::ZOK)
            continue;
        payload += "n:" + path + "\t" + base64Encode(got.data) + "\n";
        const auto acl = backend->metaGet("acl:" + path);
        if (acl.error == zk::Error::ZOK && acl.found)
            payload += "m:acl:" + path + "\t" + base64Encode(acl.value) + "\n";
        const auto aclv = backend->metaGet("aclv:" + path);
        if (aclv.error == zk::Error::ZOK && aclv.found)
            payload += "m:aclv:" + path + "\t" + base64Encode(aclv.value) + "\n";
        const auto ctr = backend->metaGet("ctr:" + path);
        if (ctr.error == zk::Error::ZOK && ctr.found)
            payload += "m:ctr:" + path + "\t" + base64Encode(ctr.value) + "\n";
    }
    const auto rcfg_payload = backend->metaGet("sys:reconfig:payload");
    if (rcfg_payload.error == zk::Error::ZOK && rcfg_payload.found)
        payload += "m:sys:reconfig:payload\t" + base64Encode(rcfg_payload.value) + "\n";
    const auto rcfg_ver = backend->metaGet("sys:reconfig:version");
    if (rcfg_ver.error == zk::Error::ZOK && rcfg_ver.found)
        payload += "m:sys:reconfig:version\t" + base64Encode(rcfg_ver.value) + "\n";
    const auto session_meta = backend->metaListPrefix("sys:session:");
    if (session_meta.error == zk::Error::ZOK)
    {
        for (const auto & [k, v] : session_meta.entries)
            payload += "m:" + k + "\t" + base64Encode(v) + "\n";
    }
    const auto session_auth_meta = backend->metaListPrefix("sys:session_auth:");
    if (session_auth_meta.error == zk::Error::ZOK)
    {
        for (const auto & [k, v] : session_auth_meta.entries)
            payload += "m:" + k + "\t" + base64Encode(v) + "\n";
    }
    const auto coord_meta = backend->metaListPrefix(k2pcCoordPrefix);
    if (coord_meta.error == zk::Error::ZOK)
    {
        for (const auto & [k, v] : coord_meta.entries)
            payload += "m:" + k + "\t" + base64Encode(v) + "\n";
    }
    const auto pending_meta = backend->metaListPrefix(k2pcPendingPrefix);
    if (pending_meta.error == zk::Error::ZOK)
    {
        for (const auto & [k, v] : pending_meta.entries)
            payload += "m:" + k + "\t" + base64Encode(v) + "\n";
    }
    const auto fstate_meta = backend->metaListPrefix(k2pcFollowerStatePrefix);
    if (fstate_meta.error == zk::Error::ZOK)
    {
        for (const auto & [k, v] : fstate_meta.entries)
            payload += "m:" + k + "\t" + base64Encode(v) + "\n";
    }

    uint8_t len_buf[4]{};
    writeI32BE(len_buf, static_cast<int32_t>(payload.size()));
    if (!writeExact(fd, len_buf, sizeof(len_buf)) || !writeExact(fd, payload.data(), payload.size()))
    {
        ::close(fd);
        return false;
    }
    char ack[2]{};
    const bool ok = readExact(fd, ack, sizeof(ack)) && ack[0] == 'o' && ack[1] == 'k';
    ::close(fd);
    return ok;
}

void ZkProtocolServer::appendReplicationEntry(std::string line)
{
    int64_t idx = 0;
    int64_t term = 0;
    int64_t keep_from_idx = 0;
    std::string persisted_line;
    {
        std::lock_guard lock(replication_mutex);
        idx = replication_next_idx.fetch_add(1);
        term = current_term.load();
        replication_log.push_back(ReplicationEntry{idx, term, std::move(line)});
        persisted_line = replication_log.back().line;
        if (replication_log.size() > kMaxReplicationLogEntries)
        {
            const size_t drop = replication_log.size() - kMaxReplicationLogEntries;
            keep_from_idx = replication_log[drop].idx;
            replication_log.erase(replication_log.begin(), replication_log.begin() + static_cast<std::ptrdiff_t>(drop));
        }
    }
    persistReplicationEntry(idx, term, persisted_line);
    if (keep_from_idx > 0)
        purgePersistedReplicationLogBefore(keep_from_idx);
}

bool ZkProtocolServer::sendReplicationDeltaToPeer(const std::string & endpoint)
{
    const auto pos = endpoint.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= endpoint.size())
        return false;
    const std::string host = endpoint.substr(0, pos);
    int port = 0;
    try
    {
        port = std::stoi(endpoint.substr(pos + 1));
    }
    catch (...)
    {
        return false;
    }
    if (port <= 0 || port > 65535)
        return false;

    int64_t peer_idx = 0;
    std::vector<ReplicationEntry> pending;
    {
        std::lock_guard lock(replication_mutex);
        auto it = peer_replicated_idx.find(endpoint);
        if (it != peer_replicated_idx.end())
            peer_idx = it->second;
        for (const auto & e : replication_log)
        {
            if (e.idx > peer_idx)
                pending.push_back(e);
        }
    }
    if (pending.empty())
        return true;

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 700 * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1)
    {
        ::close(fd);
        return false;
    }
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
        ::close(fd);
        return false;
    }
    uint8_t cmd[4]{};
    writeU32BE(cmd, kRplgCmd);
    if (!writeExact(fd, cmd, sizeof(cmd)))
    {
        ::close(fd);
        return false;
    }

    std::string payload =
        "term=" + std::to_string(current_term.load()) + ";"
        + "commit=" + std::to_string(commit_index.load()) + ";"
        + "applied=" + std::to_string(last_applied.load()) + ";"
        + "mode=delta;\n";
    int64_t max_idx = peer_idx;
    for (const auto & e : pending)
    {
        payload += "d:" + base64Encode(e.line) + "\n";
        if (e.idx > max_idx)
            max_idx = e.idx;
    }

    uint8_t len_buf[4]{};
    writeI32BE(len_buf, static_cast<int32_t>(payload.size()));
    if (!writeExact(fd, len_buf, sizeof(len_buf)) || !writeExact(fd, payload.data(), payload.size()))
    {
        ::close(fd);
        return false;
    }
    char ack[2]{};
    const bool ok = readExact(fd, ack, sizeof(ack)) && ack[0] == 'o' && ack[1] == 'k';
    ::close(fd);
    if (!ok)
        return false;

    std::lock_guard lock(replication_mutex);
    peer_replicated_idx[endpoint] = max_idx;
    return true;
}

void ZkProtocolServer::startPeerHeartbeatThread()
{
    stop_background.store(false);
    peer_thread = std::make_unique<std::thread>([this]
    {
        while (!stop_background.load())
        {
            const auto peers = getPeerEndpointsSnapshot();
            if (peers.empty())
            {
                alive_peers.store(0);
                std::this_thread::sleep_for(std::chrono::milliseconds(options.peer_heartbeat_ms));
                continue;
            }
            int64_t alive = 0;
            for (const auto & ep : peers)
            {
                if (probePeer(ep))
                {
                    ++alive;
                    if (getNodeRole() == NodeRole::Leader)
                    {
                        bool used_snapshot = false;
                        bool sent = false;
                        if (!replication_force_snapshot.load())
                            sent = sendReplicationDeltaToPeer(ep);
                        if (!sent)
                        {
                            sent = sendReplicationSnapshotToPeer(ep);
                            used_snapshot = sent;
                        }
                        if (used_snapshot)
                        {
                            std::lock_guard lock(replication_mutex);
                            peer_replicated_idx[ep] = replication_next_idx.load() - 1;
                        }
                        if (sent)
                            replication_force_snapshot.store(false);
                    }
                }
            }
            if (getNodeRole() == NodeRole::Leader)
                recoverCoordinator2pcTransactions();
            else if (getNodeRole() == NodeRole::Follower)
                gcFollower2pcState();
            alive_peers.store(alive);
            std::this_thread::sleep_for(std::chrono::milliseconds(options.peer_heartbeat_ms));
        }
    });
}

void ZkProtocolServer::stopPeerHeartbeatThread()
{
    stop_background.store(true);
    if (peer_thread && peer_thread->joinable())
        peer_thread->join();
    peer_thread.reset();
}

void ZkProtocolServer::startElectionThread()
{
    election_thread = std::make_unique<std::thread>([this]
    {
        while (!stop_background.load())
        {
            const auto peers = getPeerEndpointsSnapshot();
            if (peers.empty())
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }
            if (getNodeRole() == NodeRole::Leader)
            {
                int64_t alive = 0;
                bool saw_higher_term = false;
                for (const auto & ep : peers)
                {
                    int64_t peer_term = 0;
                    if (sendLeaderHeartbeatToPeer(ep, peer_term))
                        ++alive;
                    if (peer_term > current_term.load())
                    {
                        std::lock_guard lock(election_mutex);
                        if (peer_term > current_term.load())
                        {
                            current_term.store(peer_term);
                            voted_for_term.store(0);
                            voted_for_candidate.clear();
                            node_role_code.store(static_cast<int>(NodeRole::Follower));
                            onBecameFollower();
                            last_leader_contact_ms.store(nowMs());
                            saw_higher_term = true;
                            persistConsensusState();
                        }
                    }
                }
                alive_peers.store(alive);
                if (saw_higher_term)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    continue;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(heartbeat_interval_ms.load()));
                continue;
            }

            const int64_t now = nowMs();
            if (options.node_role != "standalone")
            {
                // Explicit role mode keeps leadership transitions under manual
                // control (rqld/ydld) instead of autonomous elections.
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }
            if (now - last_leader_contact_ms.load() > election_timeout_ms.load())
            {
                (void)runElectionRound();
                last_leader_contact_ms.store(nowMs());
                const int64_t jitter = (nowMs() + static_cast<int64_t>(options.port * 13)) % 500;
                election_timeout_ms.store(900 + jitter);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });
}

void ZkProtocolServer::stopElectionThread()
{
    if (election_thread && election_thread->joinable())
        election_thread->join();
    election_thread.reset();
}
