# fdbkeeper-service

## What this project is doing
`fdbkeeper-service` is a standalone keeper service, focused on making protocol and operational behavior independently buildable, testable, and deployable.

Current engineering direction:
- Keep ZooKeeper protocol compatibility and operational observability available in a standalone binary.
- Support both `memory` mode (fast local validation) and `fdb` mode (real FoundationDB-backed execution).
- Keep parity-oriented regression tests running in CI while continuing migration and hardening work.

## Prerequisites
- C++20 compiler (`clang++` or `g++`)
- CMake >= 3.20
- Python3 (for protocol/integration tests)
- Optional but recommended: `ninja`

Example (macOS):
```bash
brew install cmake ninja python
```

Example (Ubuntu/Debian):
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build python3
```

## FoundationDB setup
`fdbkeeper-service` supports two modes:
- `memory` backend: no FoundationDB needed
- `fdb` backend: requires `fdb_c` headers/libs and a reachable cluster

### Option A: Install prebuilt FoundationDB (recommended)
Install FoundationDB from official package (or your internal mirror), then verify:
```bash
which fdbcli
ls /usr/local/include/foundationdb/fdb_c.h
ls /usr/local/lib/libfdb_c.dylib   # macOS
# or
ls /usr/local/lib/libfdb_c.so      # Linux
```

### Option B: Build FoundationDB from source
```bash
git clone https://github.com/apple/foundationdb.git
cd foundationdb
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Install client/server artifacts (example prefix `/usr/local`):
```bash
cmake --install build --prefix /usr/local
```

After install, verify:
```bash
fdbcli --version
test -f /usr/local/include/foundationdb/fdb_c.h && echo "fdb_c.h OK"
```

### Start a local FoundationDB cluster (for integration testing)
If your environment already has a running cluster, skip this section.

Minimal single-node local cluster example:
```bash
mkdir -p /tmp/fdb-local/data /tmp/fdb-local/log
echo 'local:localsecret@127.0.0.1:14500' > /tmp/fdb-local/fdb.cluster

/usr/local/libexec/fdbserver \
  --cluster-file /tmp/fdb-local/fdb.cluster \
  --listen-address 127.0.0.1:14500 \
  --public-address 127.0.0.1:14500 \
  --datadir /tmp/fdb-local/data \
  --logdir /tmp/fdb-local/log
```

In another terminal:
```bash
fdbcli --no-status -C /tmp/fdb-local/fdb.cluster \
  --exec "configure new single memory tenant_mode=optional_experimental; status"
```

Set cluster file for this project:
```bash
export FDB_CLUSTER_FILE=/tmp/fdb-local/fdb.cluster
```

## Build
Quick local build:
```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Enable FoundationDB C API backend:
```bash
cmake -S . -B build-fdb -DFDBKEEPER_ENABLE_FDB_C_API=ON
cmake --build build-fdb -j
ctest --test-dir build-fdb --output-on-failure
```

Run selected tests only:
```bash
ctest --test-dir build -R protocol_smoke --output-on-failure
ctest --test-dir build -R cli_behavior --output-on-failure
ctest --test-dir build-fdb -R fdb_real_integration --output-on-failure
```

Enable live-cluster integration test (requires reachable cluster file):
```bash
cmake -S . -B build-fdb-live \
  -DFDBKEEPER_ENABLE_FDB_C_API=ON \
  -DFDBKEEPER_ENABLE_REAL_FDB_INTEGRATION_TEST=ON \
  -DFDBKEEPER_REAL_CLUSTER_FILE=/usr/local/etc/foundationdb/fdb.cluster
cmake --build build-fdb-live -j
ctest --test-dir build-fdb-live --output-on-failure
```
This mode runs:
- `fdb_real_integration`: focused CRUD + session-ephemeral cleanup path.
- `fdb_real_protocol_suite`: full protocol compatibility suite on `--backend fdb` (watch/multi/multi-read/fail-injection/4lw).

## Run
Common commands:
```bash
./build/fdbkeeper-service --help
./build/fdbkeeper-service --version
./build/fdbkeeper-service --backend memory
./build/fdbkeeper-service --backend fdb
./build/fdbkeeper-service --backend memory --fail-op 4
./build/fdbkeeper-service --bind-host 0.0.0.0 --port 9181 --session-timeout-ms 30000
```

Run with explicit config file:
```bash
./build/fdbkeeper-service --config ./config/fdbkeeper-service.xml
```

`--backend` values:
- `memory`: in-process test backend (default).
- `fdb`: FoundationDB backend path. Requires this binary to be built with `-DFDBKEEPER_ENABLE_FDB_C_API=ON` and available `fdb_c`; otherwise startup fails fast with an explicit error.

Run with explicit cluster file:
```bash
FDB_CLUSTER_FILE=/tmp/fdb-local/fdb.cluster \
./build-fdb/fdbkeeper-service --backend fdb --port 21810
```

Run a minimal leader/follower pair for replication checks:
```bash
./build/fdbkeeper-service --node-role leader --port 9181 --peers 127.0.0.1:9182
./build/fdbkeeper-service --node-role follower --port 9182 --peers 127.0.0.1:9181
```

Optional FDB backend fail-fast tuning:
```bash
export FDBKEEPER_FDB_TIMEOUT_MS=3000
export FDBKEEPER_FDB_RETRY_LIMIT=1
```

Optional FDB keyspace isolation (useful for multi-tenant tests):
```bash
export FDBKEEPER_KEY_PREFIX=fdbkeeper-service/my-isolated-prefix/
```

## Replication Observability
When running with peers (for example `--node-role leader --peers 127.0.0.1:9182`), use 4lw commands to inspect replication health.

`raft` now includes:
- `replication_log_size`: in-memory delta-log entry count.
- `replication_next_idx`: next local delta index.
- `replication_peer_count`: number of peers with tracked replicated index.
- `replication_peer_min_idx` / `replication_peer_max_idx`: replicated-index spread across peers.
- `replication_force_snapshot`: `1` means next replication cycle will force snapshot fallback.

`lgif` now includes:
- `replication_log_size`
- `replication_next_idx`

Replication transport behavior:
- Leader prefers delta replication and falls back to snapshot on failure.
- Follower returns `er` (not `ok`) if delta application fails, so leader can detect failure and retry with snapshot.
- State-changing requests use a 2-phase replication path (`tx_prepare` -> local commit -> `tx_commit`/`tx_abort`) before acknowledging success.
