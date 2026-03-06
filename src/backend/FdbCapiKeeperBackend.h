#pragma once

#include "backend/IKeeperBackend.h"

#if FDBKEEPER_HAS_FDB_C_API

#include <foundationdb/fdb_c.h>

#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>

namespace zk
{

class FdbCapiKeeperBackend final : public IKeeperBackend
{
public:
    explicit FdbCapiKeeperBackend(std::string cluster_file = {});
    ~FdbCapiKeeperBackend() override;

    CreateResult create(
        const std::string & path,
        const std::string & data,
        bool is_ephemeral,
        bool is_sequential,
        bool ignore_exists,
        int64_t session_id) override;
    RemoveResult remove(const std::string & path, int32_t version) override;
    ExistsResult exists(const std::string & path) override;
    GetResult get(const std::string & path) override;
    SetResult set(const std::string & path, const std::string & data, int32_t version) override;
    ListResult list(const std::string & path, ListRequestType type) override;
    CheckResult check(const std::string & path, int32_t version, bool not_exists) override;
    SyncResult sync(const std::string & path) override;
    MetaGetResult metaGet(const std::string & key) override;
    MetaWriteResult metaSet(const std::string & key, const std::string & value) override;
    MetaWriteResult metaDelete(const std::string & key) override;
    MetaListResult metaListPrefix(const std::string & prefix) override;
    bool beginAtomic() override;
    bool commitAtomic() override;
    bool rollbackAtomic() override;
    void onSessionClosed(int64_t session_id) override;

private:
    std::mutex mutex;
    std::string cluster_file;
    std::string key_prefix = "fdbkeeper-service/";
    int64_t transaction_timeout_ms = 5000;
    int64_t transaction_retry_limit = 10;

    FDBDatabase * db = nullptr;
    bool network_started = false;
    std::unique_ptr<std::thread> network_thread;
    FDBTransaction * atomic_tr = nullptr;

    static std::string keyForPath(const std::string & prefix, const std::string & path);
    static bool validPath(const std::string & path);

    static Error toError(fdb_error_t e);
    static bool waitFutureOk(FDBFuture * f, Error & out_error);

    Error initIfNeeded();
    void applyTransactionOptions(FDBTransaction * tr) const;
    Error readValue(const std::string & key, bool & present, std::string & value);
    Error writeValue(const std::string & key, const std::string & value);
    Error clearValue(const std::string & key);
    Error readAllByPrefix(const std::string & prefix, std::unordered_map<std::string, std::string> & out);
    Error runTransactionWithRetry(const std::function<Error(FDBTransaction *)> & body);
    Error readValueInTransaction(FDBTransaction * tr, const std::string & key, bool & present, std::string & value);
    Error getRangeInTransaction(
        FDBTransaction * tr,
        const std::string & begin,
        const std::string & end,
        int limit,
        std::vector<std::pair<std::string, std::string>> & out);
    Error bumpZxidInTransaction(FDBTransaction * tr, int64_t & next_zxid);
};

} // namespace zk

#endif
