#include "session/SessionManager.h"

int64_t SessionManager::nowMs()
{
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

void SessionManager::setSessionTimeoutMs(int32_t timeout_ms)
{
    std::lock_guard lock(mutex);
    if (timeout_ms > 0)
        session_timeout_ms = timeout_ms;
}

int64_t SessionManager::openSession(int32_t timeout_ms)
{
    std::lock_guard lock(mutex);
    const int64_t id = next_session_id++;
    sessions.emplace(id);
    session_last_touch_ms[id] = nowMs();
    const int32_t effective_timeout = timeout_ms > 0 ? timeout_ms : session_timeout_ms;
    session_timeout_ms_by_id[id] = effective_timeout;
    return id;
}

bool SessionManager::importSession(int64_t session_id, int64_t last_touch_ms, int32_t timeout_ms)
{
    if (session_id <= 0)
        return false;

    std::lock_guard lock(mutex);
    sessions.emplace(session_id);
    session_last_touch_ms[session_id] = last_touch_ms > 0 ? last_touch_ms : nowMs();
    const int32_t effective_timeout = timeout_ms > 0 ? timeout_ms : session_timeout_ms;
    session_timeout_ms_by_id[session_id] = effective_timeout;
    if (session_id >= next_session_id)
        next_session_id = session_id + 1;
    return true;
}

bool SessionManager::reopenSession(int64_t session_id, int32_t timeout_ms)
{
    std::lock_guard lock(mutex);
    if (!sessions.contains(session_id))
        return false;
    session_last_touch_ms[session_id] = nowMs();
    const int32_t effective_timeout = timeout_ms > 0 ? timeout_ms : session_timeout_ms;
    session_timeout_ms_by_id[session_id] = effective_timeout;
    return true;
}

bool SessionManager::touchSession(int64_t session_id)
{
    std::lock_guard lock(mutex);
    if (!sessions.contains(session_id))
        return false;
    session_last_touch_ms[session_id] = nowMs();
    return true;
}

void SessionManager::closeSession(int64_t session_id)
{
    std::lock_guard lock(mutex);
    sessions.erase(session_id);
    session_last_touch_ms.erase(session_id);
    session_timeout_ms_by_id.erase(session_id);
}

void SessionManager::clearAll()
{
    std::lock_guard lock(mutex);
    sessions.clear();
    session_last_touch_ms.clear();
    session_timeout_ms_by_id.clear();
    next_session_id = 1;
}

bool SessionManager::hasSession(int64_t session_id) const
{
    std::lock_guard lock(mutex);
    return sessions.contains(session_id);
}

std::vector<int64_t> SessionManager::collectExpiredSessions()
{
    std::lock_guard lock(mutex);
    std::vector<int64_t> expired;
    const int64_t now = nowMs();

    for (const auto & [sid, last_touch] : session_last_touch_ms)
    {
        int32_t timeout = session_timeout_ms;
        auto tit = session_timeout_ms_by_id.find(sid);
        if (tit != session_timeout_ms_by_id.end())
            timeout = tit->second;
        if (now - last_touch > timeout)
            expired.push_back(sid);
    }

    for (int64_t sid : expired)
    {
        sessions.erase(sid);
        session_last_touch_ms.erase(sid);
        session_timeout_ms_by_id.erase(sid);
    }
    return expired;
}

size_t SessionManager::count() const
{
    std::lock_guard lock(mutex);
    return sessions.size();
}
