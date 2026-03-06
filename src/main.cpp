#include <iostream>
#include <string>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <optional>
#include <sstream>
#include <unordered_map>
#include <vector>

#include "protocol/ZkProtocolServer.h"

namespace
{
constexpr const char * kVersion = "1.0.0";

std::string trim(std::string s)
{
    auto not_space = [](unsigned char ch)
    {
        return !std::isspace(ch);
    };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}

std::optional<std::string> parseConfigValue(const std::string & text, const std::string & key)
{
    const std::string open = "<" + key + ">";
    const std::string close = "</" + key + ">";
    const auto start = text.find(open);
    if (start != std::string::npos)
    {
        const auto value_start = start + open.size();
        const auto end = text.find(close, value_start);
        if (end != std::string::npos)
            return trim(text.substr(value_start, end - value_start));
    }

    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line))
    {
        const auto pos = line.find('=');
        if (pos == std::string::npos)
            continue;
        const std::string k = trim(line.substr(0, pos));
        if (k != key)
            continue;
        return trim(line.substr(pos + 1));
    }
    return std::nullopt;
}

bool parseBoolValue(const std::string & in, bool & out)
{
    std::string v = in;
    std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (v == "true" || v == "1" || v == "yes" || v == "on")
    {
        out = true;
        return true;
    }
    if (v == "false" || v == "0" || v == "no" || v == "off")
    {
        out = false;
        return true;
    }
    return false;
}

bool parseIntValue(const std::string & in, int & out)
{
    try
    {
        size_t consumed = 0;
        const int v = std::stoi(in, &consumed);
        if (consumed != in.size())
            return false;
        out = v;
        return true;
    }
    catch (...)
    {
        return false;
    }
}

bool loadConfigFile(
    const std::string & path,
    int & port,
    std::string & bind_host,
    int & session_timeout_ms,
    int & min_session_timeout_ms,
    int & max_session_timeout_ms,
    bool & read_only,
    std::string & node_role,
    bool & reject_handshake,
    int & leader_lease_ms,
    bool & auto_demote_on_lease_expiry,
    std::string & peers,
    int & peer_heartbeat_ms,
    std::string & backend,
    int & fail_op_num,
    int & http_control_port,
    int & prometheus_port,
    std::string & err)
{
    std::ifstream ifs(path);
    if (!ifs.is_open())
    {
        err = "Cannot open config file: " + path;
        return false;
    }
    std::stringstream buf;
    buf << ifs.rdbuf();
    const std::string text = buf.str();

    auto parse_int = [&](const char * key, int & target) -> bool
    {
        const auto v = parseConfigValue(text, key);
        if (!v.has_value())
            return true;
        int parsed = 0;
        if (!parseIntValue(*v, parsed))
        {
            err = std::string("Invalid integer for config key ") + key + ": " + *v;
            return false;
        }
        target = parsed;
        return true;
    };
    auto parse_bool = [&](const char * key, bool & target) -> bool
    {
        const auto v = parseConfigValue(text, key);
        if (!v.has_value())
            return true;
        bool parsed = false;
        if (!parseBoolValue(*v, parsed))
        {
            err = std::string("Invalid boolean for config key ") + key + ": " + *v;
            return false;
        }
        target = parsed;
        return true;
    };
    auto parse_str = [&](const char * key, std::string & target)
    {
        const auto v = parseConfigValue(text, key);
        if (v.has_value())
            target = *v;
    };

    if (!parse_int("port", port)
        || !parse_int("session_timeout_ms", session_timeout_ms)
        || !parse_int("min_session_timeout_ms", min_session_timeout_ms)
        || !parse_int("max_session_timeout_ms", max_session_timeout_ms)
        || !parse_int("leader_lease_ms", leader_lease_ms)
        || !parse_int("peer_heartbeat_ms", peer_heartbeat_ms)
        || !parse_int("fail_op", fail_op_num)
        || !parse_int("http_control_port", http_control_port)
        || !parse_int("prometheus_port", prometheus_port)
        || !parse_bool("read_only", read_only)
        || !parse_bool("reject_handshake", reject_handshake)
        || !parse_bool("auto_demote_on_lease_expiry", auto_demote_on_lease_expiry))
    {
        return false;
    }

    parse_str("bind_host", bind_host);
    parse_str("node_role", node_role);
    parse_str("peers", peers);
    parse_str("backend", backend);

    return true;
}

void printHelp(const char * argv0)
{
    std::cout
        << "fdbkeeper-service\\n"
        << "Usage: " << argv0
        << " [--help] [--version] [--config <path>] [--port <n>] [--bind-host <ipv4>] [--session-timeout-ms <n>] [--min-session-timeout-ms <n>] [--max-session-timeout-ms <n>] [--read-only] [--node-role <standalone|leader|follower>] [--reject-handshake] [--leader-lease-ms <n>] [--auto-demote-on-lease-expiry <true|false>] [--peers <host:port,...>] [--peer-heartbeat-ms <n>] [--once] [--ready-file <path>] [--backend <memory|fdb>] [--fail-op <opnum>] [--http-control-port <n>] [--prometheus-port <n>]\\n"
        << "\\n"
        << "Standalone ZooKeeper-compatible keeper service with memory/FDB backends.\\n";
}
}

int main(int argc, char ** argv)
{
    std::string config_path = "config/fdbkeeper-service.xml";
    int port = 9181;
    std::string bind_host = "127.0.0.1";
    int session_timeout_ms = 30000;
    int min_session_timeout_ms = 10000;
    int max_session_timeout_ms = 100000;
    bool read_only = false;
    std::string node_role = "standalone";
    bool reject_handshake = false;
    int leader_lease_ms = 30000;
    bool auto_demote_on_lease_expiry = true;
    std::string peers;
    int peer_heartbeat_ms = 1000;
    bool once = false;
    std::string ready_file;
    std::string backend = "memory";
    int fail_op_num = 0;
    int http_control_port = 0;
    int prometheus_port = 0;

    for (int i = 1; i < argc; ++i)
    {
        const std::string arg = argv[i];
        if (arg == "--config")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --config\n";
                return 2;
            }
            config_path = argv[++i];
        }
    }

    {
        std::ifstream probe(config_path);
        if (probe.is_open())
        {
            std::string err;
            if (!loadConfigFile(
                    config_path,
                    port,
                    bind_host,
                    session_timeout_ms,
                    min_session_timeout_ms,
                    max_session_timeout_ms,
                    read_only,
                    node_role,
                    reject_handshake,
                    leader_lease_ms,
                    auto_demote_on_lease_expiry,
                    peers,
                    peer_heartbeat_ms,
                    backend,
                    fail_op_num,
                    http_control_port,
                    prometheus_port,
                    err))
            {
                std::cerr << err << "\n";
                return 2;
            }
        }
    }

    for (int i = 1; i < argc; ++i)
    {
        const std::string arg = argv[i];

        if (arg == "--help" || arg == "-h")
        {
            printHelp(argv[0]);
            return 0;
        }
        if (arg == "--version" || arg == "-V")
        {
            std::cout << "fdbkeeper-service " << kVersion << "\n";
            return 0;
        }
        if (arg == "--config")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --config\n";
                return 2;
            }
            config_path = argv[++i];
            continue;
        }
        if (arg == "--port")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --port\n";
                return 2;
            }
            port = std::stoi(argv[++i]);
            continue;
        }
        if (arg == "--bind-host")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --bind-host\n";
                return 2;
            }
            bind_host = argv[++i];
            continue;
        }
        if (arg == "--session-timeout-ms")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --session-timeout-ms\n";
                return 2;
            }
            session_timeout_ms = std::stoi(argv[++i]);
            if (session_timeout_ms <= 0)
            {
                std::cerr << "--session-timeout-ms must be > 0\n";
                return 2;
            }
            continue;
        }
        if (arg == "--once")
        {
            once = true;
            continue;
        }
        if (arg == "--min-session-timeout-ms")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --min-session-timeout-ms\n";
                return 2;
            }
            min_session_timeout_ms = std::stoi(argv[++i]);
            if (min_session_timeout_ms <= 0)
            {
                std::cerr << "--min-session-timeout-ms must be > 0\n";
                return 2;
            }
            continue;
        }
        if (arg == "--max-session-timeout-ms")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --max-session-timeout-ms\n";
                return 2;
            }
            max_session_timeout_ms = std::stoi(argv[++i]);
            if (max_session_timeout_ms <= 0)
            {
                std::cerr << "--max-session-timeout-ms must be > 0\n";
                return 2;
            }
            continue;
        }
        if (arg == "--ready-file")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --ready-file\n";
                return 2;
            }
            ready_file = argv[++i];
            continue;
        }
        if (arg == "--read-only")
        {
            read_only = true;
            continue;
        }
        if (arg == "--node-role")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --node-role\n";
                return 2;
            }
            node_role = argv[++i];
            if (node_role != "standalone" && node_role != "leader" && node_role != "follower")
            {
                std::cerr << "--node-role must be standalone|leader|follower\n";
                return 2;
            }
            continue;
        }
        if (arg == "--reject-handshake")
        {
            reject_handshake = true;
            continue;
        }
        if (arg == "--leader-lease-ms")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --leader-lease-ms\n";
                return 2;
            }
            leader_lease_ms = std::stoi(argv[++i]);
            if (leader_lease_ms <= 0)
            {
                std::cerr << "--leader-lease-ms must be > 0\n";
                return 2;
            }
            continue;
        }
        if (arg == "--auto-demote-on-lease-expiry")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --auto-demote-on-lease-expiry\n";
                return 2;
            }
            const std::string v = argv[++i];
            if (v == "true" || v == "1")
                auto_demote_on_lease_expiry = true;
            else if (v == "false" || v == "0")
                auto_demote_on_lease_expiry = false;
            else
            {
                std::cerr << "--auto-demote-on-lease-expiry must be true|false\n";
                return 2;
            }
            continue;
        }
        if (arg == "--peers")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --peers\n";
                return 2;
            }
            peers = argv[++i];
            continue;
        }
        if (arg == "--peer-heartbeat-ms")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --peer-heartbeat-ms\n";
                return 2;
            }
            peer_heartbeat_ms = std::stoi(argv[++i]);
            if (peer_heartbeat_ms <= 0)
            {
                std::cerr << "--peer-heartbeat-ms must be > 0\n";
                return 2;
            }
            continue;
        }
        if (arg == "--backend")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --backend\n";
                return 2;
            }
            backend = argv[++i];
            continue;
        }
        if (arg == "--http-control-port")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --http-control-port\n";
                return 2;
            }
            http_control_port = std::stoi(argv[++i]);
            if (http_control_port < 0 || http_control_port > 65535)
            {
                std::cerr << "--http-control-port must be between 0 and 65535\n";
                return 2;
            }
            continue;
        }
        if (arg == "--prometheus-port")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --prometheus-port\n";
                return 2;
            }
            prometheus_port = std::stoi(argv[++i]);
            if (prometheus_port < 0 || prometheus_port > 65535)
            {
                std::cerr << "--prometheus-port must be between 0 and 65535\n";
                return 2;
            }
            continue;
        }
        if (arg == "--fail-op")
        {
            if (i + 1 >= argc)
            {
                std::cerr << "Missing value for --fail-op\n";
                return 2;
            }
            fail_op_num = std::stoi(argv[++i]);
            continue;
        }

        std::cerr << "Unknown argument: " << arg << "\n";
        return 2;
    }

    if (min_session_timeout_ms > max_session_timeout_ms)
    {
        std::cerr << "--min-session-timeout-ms must be <= --max-session-timeout-ms\n";
        return 2;
    }

    std::cout
        << "fdbkeeper-service started\n"
        << "config: " << config_path << "\n"
        << "port: " << port << "\n"
        << "bind-host: " << bind_host << "\n"
        << "session-timeout-ms: " << session_timeout_ms << "\n"
        << "min-session-timeout-ms: " << min_session_timeout_ms << "\n"
        << "max-session-timeout-ms: " << max_session_timeout_ms << "\n"
        << "read-only: " << (read_only ? "true" : "false") << "\n"
        << "node-role: " << node_role << "\n"
        << "reject-handshake: " << (reject_handshake ? "true" : "false") << "\n"
        << "leader-lease-ms: " << leader_lease_ms << "\n"
        << "auto-demote-on-lease-expiry: " << (auto_demote_on_lease_expiry ? "true" : "false") << "\n"
        << "peers: " << peers << "\n"
        << "peer-heartbeat-ms: " << peer_heartbeat_ms << "\n"
        << "backend: " << backend << "\n"
        << "http-control-port: " << http_control_port << "\n"
        << "prometheus-port: " << prometheus_port << "\n"
        << "fail-op: " << fail_op_num << "\n";

    ZkProtocolServer::Options options;
    options.port = port;
    options.bind_host = bind_host;
    options.session_timeout_ms = session_timeout_ms;
    options.min_session_timeout_ms = min_session_timeout_ms;
    options.max_session_timeout_ms = max_session_timeout_ms;
    options.read_only = read_only;
    options.node_role = node_role;
    options.reject_handshake = reject_handshake;
    options.leader_lease_ms = leader_lease_ms;
    options.auto_demote_on_lease_expiry = auto_demote_on_lease_expiry;
    options.peers = peers;
    options.peer_heartbeat_ms = peer_heartbeat_ms;
    options.once = once;
    options.ready_file = ready_file;
    options.backend_type = backend;
    options.fail_op_num = fail_op_num;
    options.http_control_port = http_control_port;
    options.prometheus_port = prometheus_port;

    ZkProtocolServer server(options);
    return server.run();
}
