#pragma once

#include <cstddef>
#include <cstdint>
#include <atomic>
#include <mutex>
#include <memory>
#include <string>
#include <thread>
#include <deque>
#include <array>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "backend/IKeeperBackend.h"
#include "session/SessionManager.h"

class ZkProtocolServer
{
public:
    struct Options
    {
        int port = 9181;
        std::string bind_host = "127.0.0.1";
        int session_timeout_ms = 30000;
        int min_session_timeout_ms = 10000;
        int max_session_timeout_ms = 100000;
        bool read_only = false;
        std::string node_role = "standalone"; // standalone|leader|follower
        bool reject_handshake = false; // reply protocol=42 during handshake
        int leader_lease_ms = 30000;
        bool auto_demote_on_lease_expiry = true;
        std::string peers; // comma-separated host:port list
        int peer_heartbeat_ms = 1000;
        bool once = false;
        std::string ready_file;
        std::string backend_type = "memory";
        int fail_op_num = 0;
        int http_control_port = 0;
        int prometheus_port = 0;
    };

    explicit ZkProtocolServer(Options options);
    int run();

private:
    enum class NodeRole
    {
        Standalone = 0,
        Leader = 1,
        Follower = 2,
    };
    struct WatchEvent
    {
        int32_t type = 0;
        std::string path;
    };
    struct SessionConnection
    {
        int fd = -1;
        bool compressed = false;
        std::mutex write_mutex;
    };
    struct AclEntry
    {
        int32_t perms = 31;
        std::string scheme = "world";
        std::string id = "anyone";
    };

    Options options;
    int listen_fd = -1;
    std::unique_ptr<zk::IKeeperBackend> backend;
    std::string startup_error;
    SessionManager session_manager;
    std::atomic<int64_t> response_zxid{1};
    std::atomic<int> node_role_code{0};
    std::atomic<int64_t> leader_lease_deadline_ms{0};
    std::atomic<int64_t> current_term{0};
    std::atomic<int64_t> commit_index{0};
    std::atomic<int64_t> last_applied{0};
    std::atomic<int64_t> last_leader_contact_ms{0};
    std::atomic<int64_t> election_timeout_ms{1200};
    std::atomic<int64_t> heartbeat_interval_ms{300};
    std::atomic<int64_t> voted_for_term{0};
    std::string voted_for_candidate;
    mutable std::mutex election_mutex;
    std::atomic<bool> stop_background{false};
    std::atomic<int64_t> alive_peers{0};
    std::vector<std::string> peer_endpoints;
    std::unique_ptr<std::thread> peer_thread;
    std::unique_ptr<std::thread> election_thread;
    std::atomic<int64_t> total_requests{0};
    std::atomic<int64_t> total_errors{0};
    std::atomic<int64_t> total_watch_notifications{0};
    std::atomic<int64_t> state_changing_inflight{0};
    mutable std::mutex state_machine_mutex;
    mutable std::mutex peers_mutex;
    mutable std::mutex replication_mutex;
    struct ReplicationEntry
    {
        int64_t idx = 0;
        int64_t term = 0;
        std::string line;
    };
    std::vector<ReplicationEntry> replication_log;
    std::unordered_map<std::string, int64_t> peer_replicated_idx;
    std::atomic<int64_t> replication_next_idx{1};
    std::atomic<bool> replication_force_snapshot{false};
    std::atomic<int64_t> tx_next_id{1};
    mutable std::mutex watch_mutex;
    mutable std::mutex connections_mutex;
    mutable std::mutex metadata_mutex;
    std::unordered_map<std::string, std::unordered_set<int64_t>> data_watches_by_path;
    std::unordered_map<std::string, std::unordered_set<int64_t>> child_watches_by_path;
    std::unordered_map<std::string, std::unordered_set<int64_t>> persistent_watches_by_path;
    std::unordered_map<std::string, std::unordered_set<int64_t>> persistent_recursive_watches_by_path;
    std::unordered_map<int64_t, std::unordered_set<std::string>> data_watch_paths_by_session;
    std::unordered_map<int64_t, std::unordered_set<std::string>> child_watch_paths_by_session;
    std::unordered_map<int64_t, std::unordered_set<std::string>> persistent_watch_paths_by_session;
    std::unordered_map<int64_t, std::unordered_set<std::string>> persistent_recursive_watch_paths_by_session;
    struct RecentWatchEvent
    {
        int64_t zxid = 0;
        int32_t type = 0;
        std::string path;
    };
    mutable std::mutex recent_watch_mutex;
    std::deque<RecentWatchEvent> recent_watch_events;
    std::unordered_map<int64_t, std::shared_ptr<SessionConnection>> session_connections;
    std::unordered_map<int64_t, std::unordered_set<std::string>> session_auth_ids;
    std::unordered_map<int64_t, std::string> session_client_ips;
    std::unordered_map<int64_t, std::array<uint8_t, 16>> session_passwords;
    std::unordered_map<int64_t, int32_t> session_timeout_ms_by_id;
    std::unordered_map<int64_t, int64_t> session_last_persist_ms;

    int setupListener();
    int setupAuxListener(int & fd, int port);
    int acceptAndServe();
    int serveConnection(int client_fd, std::string client_ip);
    void auxHttpAcceptLoop(int listen_fd, bool metrics_mode);
    void serveAuxHttpConnection(int client_fd, bool metrics_mode);
    std::string buildPrometheusMetrics() const;
    std::string buildReadinessJson() const;

    int handleRequestPacket(
        int64_t session_id,
        const std::vector<uint8_t> & packet,
        std::vector<uint8_t> & response,
        std::vector<std::vector<uint8_t>> & watch_notifications,
        bool & should_close);

    void clearSessionState(int64_t session_id);
    void registerDataWatch(int64_t session_id, const std::string & path);
    void registerChildWatch(int64_t session_id, const std::string & path);
    void registerPersistentWatch(int64_t session_id, const std::string & path);
    void registerPersistentRecursiveWatch(int64_t session_id, const std::string & path);
    void registerSessionConnection(int64_t session_id, int client_fd);
    void unregisterSessionConnection(int64_t session_id);
    bool sendFrameToSession(int64_t session_id, const std::vector<uint8_t> & frame);
    std::vector<int64_t> consumeDataWatches(const std::string & path);
    std::vector<int64_t> consumeChildWatches(const std::string & path);
    std::vector<int64_t> collectPersistentWatchSessions(const std::string & event_path) const;
    bool hasSessionWatchesForPath(int64_t session_id, const std::string & path, bool data_watch, bool child_watch) const;
    bool removeSessionWatchesForPath(int64_t session_id, const std::string & path, bool data_watch, bool child_watch);
    void reapExpiredSessions();
    static std::vector<uint8_t> buildWatchNotificationFrame(int64_t zxid, int32_t event_type, const std::string & path);
    int64_t nextResponseZxid();
    void recordRecentWatchEvent(int64_t zxid, int32_t type, const std::string & path);
    bool findRecentWatchTrigger(
        int64_t relative_zxid,
        const std::string & path,
        int watch_kind,
        int64_t & event_zxid,
        int32_t & event_type) const;

    static bool readExact(int fd, void * data, size_t size);
    static bool writeExact(int fd, const void * data, size_t size);

    static uint32_t readU32BE(const uint8_t * p);
    static uint64_t readU64BE(const uint8_t * p);
    static int32_t readI32BE(const uint8_t * p);

    static void writeU32BE(uint8_t * p, uint32_t v);
    static void writeU64BE(uint8_t * p, uint64_t v);
    static void writeI32BE(uint8_t * p, int32_t v);

    static void appendI32(std::vector<uint8_t> & out, int32_t v);
    static void appendI64(std::vector<uint8_t> & out, int64_t v);
    static void appendString(std::vector<uint8_t> & out, const std::string & s);
    static void appendStat(std::vector<uint8_t> & out, const zk::Stat & stat);

    static bool readString(const std::vector<uint8_t> & in, size_t & offset, std::string & out);
    static bool skipAclVector(const std::vector<uint8_t> & in, size_t & offset);
    static bool compressPayload(const std::vector<uint8_t> & in, std::vector<uint8_t> & out);
    static bool decompressPayload(const std::vector<uint8_t> & in, std::vector<uint8_t> & out);
    static bool compressFrame(const std::vector<uint8_t> & plain_frame, std::vector<uint8_t> & compressed_frame);
    static int64_t nowMs();
    NodeRole getNodeRole() const;
    std::string getNodeRoleString() const;
    bool isReadOnlyMode() const;
    bool hasWriteQuorum();
    void renewLeaderLease();
    void maybeAutoDemoteLeader();
    static bool isStateChangingOp(int32_t opnum);
    void onBecameLeader();
    void onBecameFollower();
    void startPeerHeartbeatThread();
    void stopPeerHeartbeatThread();
    bool probePeer(const std::string & endpoint) const;
    bool sendLeaderHeartbeatToPeer(const std::string & endpoint, int64_t & peer_term) const;
    bool requestVoteFromPeer(const std::string & endpoint, int64_t term, const std::string & candidate_id, int64_t & peer_term) const;
    bool runElectionRound();
    bool replicateToWriteQuorum(bool allow_snapshot_fallback = true);
    bool replicatePrepareToWriteQuorum(const std::string & txid, const std::vector<std::string> & ops);
    bool replicateDecisionToWriteQuorum(const std::string & txid, bool commit);
    void replicateDecisionBestEffort(const std::string & txid, bool commit);
    std::string selfEndpoint() const;
    bool sendReplication2pcToPeer(
        const std::string & endpoint,
        const std::string & mode,
        const std::string & txid,
        const std::vector<std::string> * ops) const;
    static bool applyReplicationDeltaLine(zk::IKeeperBackend & backend, const std::string & decoded, bool & session_meta_updated);
    static bool applyReplicationDeltaLines(zk::IKeeperBackend & backend, const std::vector<std::string> & decoded_lines, bool & session_meta_updated);
    bool sendReplicationDeltaToPeer(const std::string & endpoint);
    bool sendReplicationSnapshotToPeer(const std::string & endpoint) const;
    void loadPersistedReplicationLog();
    void persistReplicationEntry(int64_t idx, int64_t term, const std::string & line);
    void truncatePersistedReplicationLogFrom(int64_t start_idx);
    void purgePersistedReplicationLogBefore(int64_t keep_from_idx);
    void setPeerEndpoints(std::vector<std::string> peers);
    std::vector<std::string> getPeerEndpointsSnapshot() const;
    std::vector<std::string> parseReconfigPeers(const std::string & cfg) const;
    void loadConsensusState();
    void persistConsensusState();
    void loadPersistedSessions();
    void loadPersistedSessionAuth();
    void reloadPersistedSessionsAndAuth();
    void recoverPendingFollower2pcTransactions();
    void gcFollower2pcState();
    void recoverCoordinator2pcTransactions();
    void ensureKeeperSystemNodes();
    void persistSessionState(int64_t session_id, int32_t timeout_ms, const std::array<uint8_t, 16> & passwd, int64_t last_touch_ms = 0, bool replicate = true);
    void persistSessionAuthState(int64_t session_id);
    void touchPersistedSession(int64_t session_id);
    void erasePersistedSession(int64_t session_id);
    void erasePersistedSessionAuth(int64_t session_id);
    void purgeEphemeralsOnStartup();
    static std::vector<std::string> splitPeers(const std::string & peers);
    void appendReplicationEntry(std::string line);
    void startElectionThread();
    void stopElectionThread();
};
