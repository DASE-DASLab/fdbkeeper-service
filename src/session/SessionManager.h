#pragma once

#include <cstdint>
#include <chrono>
#include <unordered_map>
#include <mutex>
#include <unordered_set>
#include <vector>

class SessionManager
{
public:
    void setSessionTimeoutMs(int32_t timeout_ms);
    int64_t openSession(int32_t timeout_ms = 30000);
    bool importSession(int64_t session_id, int64_t last_touch_ms, int32_t timeout_ms = 30000);
    bool reopenSession(int64_t session_id, int32_t timeout_ms = 30000);
    bool touchSession(int64_t session_id);
    void closeSession(int64_t session_id);
    void clearAll();
    bool hasSession(int64_t session_id) const;
    std::vector<int64_t> collectExpiredSessions();
    size_t count() const;

private:
    static int64_t nowMs();

    mutable std::mutex mutex;
    int64_t next_session_id = 1;
    std::unordered_set<int64_t> sessions;
    std::unordered_map<int64_t, int64_t> session_last_touch_ms;
    std::unordered_map<int64_t, int32_t> session_timeout_ms_by_id;
    int32_t session_timeout_ms = 30000;
};
