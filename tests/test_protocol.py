#!/usr/bin/env python3
import argparse
import base64
import hashlib
import os
import socket
import struct
import subprocess
import tempfile
import time
import zlib
from typing import Optional

_allocated_ports: set[int] = set()
_orig_create_connection = socket.create_connection
_test_socket_timeout_sec = float(os.getenv("FDBKEEPER_TEST_SOCKET_TIMEOUT_SEC", "4.0"))


def _patched_create_connection(address, timeout=None, *args, **kwargs):
    effective_timeout = timeout
    if effective_timeout is None:
        effective_timeout = _test_socket_timeout_sec
    else:
        try:
            t = float(effective_timeout)
            # Keep explicit short waits (for no-event assertions) intact, while
            # making the common 2s integration timeout less flaky on real FDB.
            if abs(t - 2.0) < 1e-9:
                effective_timeout = max(t, _test_socket_timeout_sec)
        except (TypeError, ValueError):
            pass
    return _orig_create_connection(address, effective_timeout, *args, **kwargs)


socket.create_connection = _patched_create_connection


def wait_ready(path: str, timeout: float = 5.0) -> None:
    start = time.time()
    while time.time() - start < timeout:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise RuntimeError(f"server did not become ready: {path}")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise RuntimeError("socket closed unexpectedly")
        out += chunk
    return out


def recv_all(sock: socket.socket) -> bytes:
    out = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        out += chunk
    return out


def find_free_port() -> int:
    global _allocated_ports
    for _ in range(256):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            p = int(s.getsockname()[1])
        if p in _allocated_ports:
            continue
        _allocated_ports.add(p)
        return p
    raise RuntimeError("failed to allocate a free local TCP port")


def alloc_distinct_ports(primary: int, count: int) -> list[int]:
    used = {primary}
    out: list[int] = []
    while len(out) < count:
        p = find_free_port()
        if p in used:
            continue
        used.add(p)
        out.append(p)
    return out


def pack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">i", len(b)) + b


def digest_acl_id(user: str, password: str) -> str:
    token = f"{user}:{password}".encode("utf-8")
    digest = hashlib.sha1(token).digest()
    return f"{user}:{base64.b64encode(digest).decode('ascii')}"


def unpack_str(buf: bytes, off: int = 0):
    (n,) = struct.unpack_from(">i", buf, off)
    off += 4
    if n < 0:
        return "", off
    s = buf[off:off + n].decode("utf-8")
    return s, off + n


def unpack_stat(buf: bytes, off: int = 0):
    if len(buf) - off < 68:
        raise RuntimeError(f"stat payload too short: {len(buf) - off}")
    fields = struct.unpack_from(">qqqqiiiqiiq", buf, off)
    return {
        "czxid": fields[0],
        "mzxid": fields[1],
        "ctime": fields[2],
        "mtime": fields[3],
        "version": fields[4],
        "cversion": fields[5],
        "aversion": fields[6],
        "ephemeralOwner": fields[7],
        "dataLength": fields[8],
        "numChildren": fields[9],
        "pzxid": fields[10],
    }, off + 68


def send_req(sock: socket.socket, xid: int, op: int, body: bytes = b""):
    pkt = struct.pack(">ii", xid, op) + body
    sock.sendall(struct.pack(">i", len(pkt)) + pkt)


def recv_resp(sock: socket.socket):
    (n,) = struct.unpack(">i", recv_exact(sock, 4))
    payload = recv_exact(sock, n)
    xid, zxid, err = struct.unpack_from(">iqi", payload, 0)
    return xid, zxid, err, payload[16:]


def send_req_v10(sock: socket.socket, xid: int, op: int, body: bytes = b""):
    plain = struct.pack(">ii", xid, op) + body
    compressed = zlib.compress(plain, level=1)
    sock.sendall(struct.pack(">i", len(compressed)) + compressed)


def recv_resp_v10(sock: socket.socket):
    (n,) = struct.unpack(">i", recv_exact(sock, 4))
    wire = recv_exact(sock, n)
    payload = zlib.decompress(wire)
    xid, zxid, err = struct.unpack_from(">iqi", payload, 0)
    return xid, zxid, err, payload[16:]


def recv_watch(sock: socket.socket):
    xid, zxid, err, body = recv_resp(sock)
    assert xid == -1
    assert err == 0
    event_type, state = struct.unpack_from(">ii", body, 0)
    path, _ = unpack_str(body, 8)
    return xid, zxid, event_type, state, path


def recv_resp_skip_watches(sock: socket.socket, max_watch: int = 16):
    watches = []
    for _ in range(max_watch):
        xid, zxid, err, body = recv_resp(sock)
        if xid != -1:
            return xid, zxid, err, body, watches
        event_type, state = struct.unpack_from(">ii", body, 0)
        path, _ = unpack_str(body, 8)
        watches.append((event_type, state, path))
    raise AssertionError("too many watch events before normal response")


def assert_no_watch_event(sock: socket.socket, timeout_sec: float = 0.35) -> None:
    old_timeout = sock.gettimeout()
    try:
        sock.settimeout(timeout_sec)
        xid, _zxid, _err, _body = recv_resp(sock)
        if xid == -1:
            raise AssertionError("unexpected watch event")
        raise AssertionError(f"unexpected response while expecting no watch event: xid={xid}")
    except TimeoutError:
        return
    except socket.timeout:
        return
    finally:
        sock.settimeout(old_timeout)


def pack_multi_sub(op: int, body: bytes) -> bytes:
    return struct.pack(">i?i", op, False, -1) + body


def pack_multi_end() -> bytes:
    return struct.pack(">i?i", -1, True, -1)


def pack_str_vec(items: list[str]) -> bytes:
    out = struct.pack(">i", len(items))
    for s in items:
        out += pack_str(s)
    return out


def do_handshake(sock: socket.socket):
    body = struct.pack(">iqiqi16s", 0, 0, 30_000, 0, 16, b"\x00" * 16)
    sock.sendall(struct.pack(">i", len(body)) + body)

    (size,) = struct.unpack(">i", recv_exact(sock, 4))
    assert size == 36
    payload = recv_exact(sock, size)
    proto, timeout_ms, session_id = struct.unpack(">iiq", payload[:16])
    assert proto == 0
    assert timeout_ms > 0
    assert session_id > 0
    return session_id


def do_handshake_full(sock: socket.socket):
    body = struct.pack(">iqiqi16s", 0, 0, 30_000, 0, 16, b"\x00" * 16)
    sock.sendall(struct.pack(">i", len(body)) + body)

    (size,) = struct.unpack(">i", recv_exact(sock, 4))
    assert size == 36
    payload = recv_exact(sock, size)
    proto, timeout_ms, session_id = struct.unpack(">iiq", payload[:16])
    assert proto == 0
    assert timeout_ms > 0
    assert session_id > 0
    passwd = payload[16:32]
    assert len(passwd) == 16
    return session_id, passwd


def do_handshake_with_timeout(sock: socket.socket, timeout_ms_req: int):
    body = struct.pack(">iqiqi16s", 0, 0, timeout_ms_req, 0, 16, b"\x00" * 16)
    sock.sendall(struct.pack(">i", len(body)) + body)

    (size,) = struct.unpack(">i", recv_exact(sock, 4))
    assert size == 36
    payload = recv_exact(sock, size)
    proto, timeout_ms, session_id = struct.unpack(">iiq", payload[:16])
    assert proto == 0
    assert session_id > 0
    return session_id, timeout_ms


def do_handshake_resume(sock: socket.socket, session_id: int, passwd: bytes, timeout_ms_req: int = 30_000):
    assert len(passwd) == 16
    body = struct.pack(">iqiqi16s", 0, 0, timeout_ms_req, session_id, 16, passwd)
    sock.sendall(struct.pack(">i", len(body)) + body)

    (size,) = struct.unpack(">i", recv_exact(sock, 4))
    assert size == 36
    payload = recv_exact(sock, size)
    proto, timeout_ms, sid = struct.unpack(">iiq", payload[:16])
    assert proto == 0
    assert timeout_ms > 0
    returned_passwd = payload[16:32]
    return sid, timeout_ms, returned_passwd


def server_env(cluster_file: str, lib_dir: str) -> dict:
    env = os.environ.copy()
    env["FDBKEEPER_KEY_PREFIX"] = f"fdbkeeper-service/test-{os.getpid()}-{int(time.time() * 1000)}/"
    env["FDBKEEPER_SUPER_DIGEST"] = digest_acl_id("super", "admin")
    if cluster_file:
        env["FDB_CLUSTER_FILE"] = cluster_file
    if lib_dir:
        if os.uname().sysname == "Darwin":
            env["DYLD_LIBRARY_PATH"] = f"{lib_dir}:{env.get('DYLD_LIBRARY_PATH', '')}"
        else:
            env["LD_LIBRARY_PATH"] = f"{lib_dir}:{env.get('LD_LIBRARY_PATH', '')}"
    return env


def cluster_endpoint(cluster_file: str) -> Optional[tuple[str, int]]:
    try:
        line = open(cluster_file, "r", encoding="utf-8").read().strip()
    except OSError:
        return None
    if not line or "@" not in line:
        return None
    coord = line.split("@", 1)[1]
    host, sep, port = coord.rpartition(":")
    if not sep:
        return None
    try:
        return host, int(port)
    except ValueError:
        return None


def cluster_reachable(cluster_file: str, timeout_sec: float = 0.8) -> bool:
    ep = cluster_endpoint(cluster_file)
    if ep is None:
        return False
    host, port = ep
    try:
        with socket.create_connection((host, port), timeout=timeout_sec):
            return True
    except OSError:
        return False


def start_server(
    binary: str,
    port: int,
    ready: str,
    backend: str,
    env: dict,
    once: bool = False,
    fail_op: Optional[int] = None,
    extra_args: Optional[list[str]] = None,
) -> subprocess.Popen:
    cmd = [binary, "--port", str(port), "--ready-file", ready, "--backend", backend]
    if once:
        cmd.append("--once")
    if fail_op is not None:
        cmd.extend(["--fail-op", str(fail_op)])
    if extra_args:
        cmd.extend(extra_args)
    child_env = env
    if backend == "fdb" and extra_args and "--peers" in extra_args:
        # In multi-node protocol tests each node should have isolated local backend
        # state; replication is validated over the protocol layer, not shared KV keys.
        child_env = env.copy()
        base = child_env.get("FDBKEEPER_KEY_PREFIX", "fdbkeeper-service/test/")
        child_env["FDBKEEPER_KEY_PREFIX"] = f"{base.rstrip('/')}/node-{port}/"
    return subprocess.Popen(cmd, env=child_env)


def run_ruok(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                sock.sendall(b"ruok")
                assert recv_exact(sock, 4) == b"imok"
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in ruok test")


def run_mntr_and_stat(binary: str, port: int, stat_port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready1 = os.path.join(td, "ready1")
        ready2 = os.path.join(td, "ready2")
        proc = start_server(binary, port, ready1, backend, env, once=True)
        try:
            wait_ready(ready1)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                sock.sendall(b"mntr")
                out = recv_all(sock).decode("utf-8", errors="ignore")
                assert "zk_server_state\tstandalone" in out
                assert "zk_packets_received\t" in out

            # stat needs a new one-shot server process
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in mntr test")
            proc = start_server(binary, stat_port, ready2, backend, env, once=True)
            wait_ready(ready2)
            with socket.create_connection(("127.0.0.1", stat_port), timeout=2) as sock:
                sock.sendall(b"stat")
                out = recv_all(sock).decode("utf-8", errors="ignore")
                assert "Zookeeper version: fdbkeeper-service" in out
                assert "Clients:" in out
        finally:
            if proc.poll() is None:
                rc = proc.wait(timeout=5)
                if rc != 0:
                    raise RuntimeError(f"server exited with code {rc} in stat test")


def run_set_watches(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=False)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                _sid = do_handshake(sock)

                create_body = pack_str("/sw") + pack_str("v1") + struct.pack(">i", 0) + struct.pack(">i", 0)
                send_req(sock, 971, 1, create_body)
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 971 and err == 0

                setw_body = struct.pack(">q", 0) + pack_str_vec(["/sw"]) + pack_str_vec([]) + pack_str_vec([])
                send_req(sock, 972, 101, setw_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 972 and err == 0 and body == b""

                send_req(sock, 973, 5, pack_str("/sw") + pack_str("v2") + struct.pack(">i", -1))
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 973 and err == 0

                _xid, _zxid, event_type, state, path = recv_watch(sock)
                assert event_type == 3 and state == 3 and path == "/sw"

                # setWatches with old relative zxid should replay missed data event immediately.
                setw_replay = struct.pack(">q", 0) + pack_str_vec(["/sw"]) + pack_str_vec([]) + pack_str_vec([])
                send_req(sock, 974, 101, setw_replay)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 974 and err == 0 and body == b""
                _xid, _zxid, event_type, state, path = recv_watch(sock)
                assert event_type == 3 and state == 3 and path == "/sw"

                # child watch replay: a prior child-change should be replayed when relative zxid is old.
                send_req(sock, 975, 1, pack_str("/swp") + pack_str("p") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 975 and err == 0
                send_req(sock, 976, 1, pack_str("/swp/c1") + pack_str("c") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 976 and err == 0

                setw_child_replay = struct.pack(">q", 0) + pack_str_vec([]) + pack_str_vec([]) + pack_str_vec(["/swp"])
                send_req(sock, 977, 101, setw_child_replay)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 977 and err == 0 and body == b""
                _xid, _zxid, event_type, state, path = recv_watch(sock)
                assert event_type == 4 and state == 3 and path == "/swp"

                # removeWatches(type=2 children) should remove child watch on "/".
                send_req(sock, 978, 8, pack_str("/") + b"\x01")
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 978 and err == 0
                check_ok = False
                check_deadline = time.time() + 2.0
                while time.time() < check_deadline:
                    send_req(sock, 9781, 17, pack_str("/") + struct.pack(">i", 2))
                    xid, _zxid, err, body, _watches = recv_resp_skip_watches(sock)
                    if xid == 9781 and err in (0, -316) and body == b"":
                        check_ok = True
                        break
                    break
                assert check_ok
                send_req(sock, 979, 18, pack_str("/") + struct.pack(">i", 2))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 979 and err in (0, -316) and body == b""
                send_req(sock, 9791, 17, pack_str("/") + struct.pack(">i", 2))
                xid, _zxid, err, body, _watches = recv_resp_skip_watches(sock)
                assert xid == 9791 and err == -316 and body == b""

                # checkWatches(type=1 data) should also observe persistent addWatch registrations.
                send_req(sock, 9792, 106, pack_str("/sw") + struct.pack(">i", 0))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 9792 and err == 0 and body == b""
                send_req(sock, 9793, 17, pack_str("/sw") + struct.pack(">i", 1))
                xid, _zxid, err, body, _watches = recv_resp_skip_watches(sock)
                assert xid == 9793 and err == 0 and body == b""
                send_req(sock, 9794, 18, pack_str("/sw") + struct.pack(">i", 1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 9794 and err == 0 and body == b""
                send_req(sock, 9795, 17, pack_str("/sw") + struct.pack(">i", 1))
                xid, _zxid, err, body, _watches = recv_resp_skip_watches(sock)
                assert xid == 9795 and err == -316 and body == b""

                send_req(sock, 980, 1, pack_str("/swx") + pack_str("x") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 980 and err == 0
                sock.settimeout(0.05)
                deadline = time.time() + 0.3
                seen_removed_watch = False
                while time.time() < deadline:
                    try:
                        xid, _zxid, err, body = recv_resp(sock)
                    except socket.timeout:
                        continue
                    if xid != -1 or err != 0 or len(body) < 8:
                        continue
                    event_type, _state = struct.unpack_from(">ii", body, 0)
                    path, _ = unpack_str(body, 8)
                    if event_type == 4 and path == "/":
                        seen_removed_watch = True
                        break
                sock.settimeout(2)
                assert not seen_removed_watch, "unexpected child watch event after removeWatches(type=2)"
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_internal_session_id(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                sid = do_handshake(sock)
                body = struct.pack(">qqi", 12345, 120_000, 7)
                send_req(sock, 981, 997, body)
                xid, _zxid, err, payload = recv_resp(sock)
                assert xid == 981 and err == 0, f"unexpected session-id resp xid={xid} err={err} payload_len={len(payload)}"
                assert len(payload) == 20
                internal_id, allocated_sid, server_id = struct.unpack_from(">qqi", payload, 0)
                assert internal_id == 12345
                assert server_id == 7
                assert allocated_sid > 0
                assert allocated_sid != sid
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in session-id test")


def run_session_reconnect(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=False)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock1:
                sid1, passwd1 = do_handshake_full(sock1)
                eph_body = pack_str("/reconn_eph") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 1)
                send_req(sock1, 982, 1, eph_body)
                xid, _zxid, err, _body = recv_resp(sock1)
                assert xid == 982 and err == 0

            # Wrong password must not resume an existing session.
            bad = bytes([passwd1[0] ^ 0xFF]) + passwd1[1:]
            with socket.create_connection(("127.0.0.1", port), timeout=2) as badsock:
                sid_bad, _tout_bad, _pw_bad = do_handshake_resume(badsock, sid1, bad)
                assert sid_bad != sid1

            resumed = False
            for _ in range(3):
                with socket.create_connection(("127.0.0.1", port), timeout=2) as sock2:
                    sid2, _timeout, passwd2 = do_handshake_resume(sock2, sid1, passwd1)
                    if sid2 != sid1:
                        time.sleep(0.05)
                        continue
                    assert passwd2 == passwd1
                    send_req(sock2, 983, 4, pack_str("/reconn_eph") + b"\x00")
                    xid, _zxid, err, body = recv_resp(sock2)
                    assert xid == 983 and err == 0
                    data, _ = unpack_str(body)
                    assert data == "v"
                    resumed = True
                    break
            assert resumed, f"failed to reconnect with original session id sid={sid1}"
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_session_auth_failover_resume(binary: str, port: int, backend: str, env: dict) -> None:
    p1 = port
    p2 = alloc_distinct_ports(p1, 1)[0]
    with tempfile.TemporaryDirectory() as td:
        ready1 = os.path.join(td, "ready1")
        ready2 = os.path.join(td, "ready2")
        leader = start_server(
            binary,
            p1,
            ready1,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "leader", "--peers", f"127.0.0.1:{p2}", "--peer-heartbeat-ms", "100"],
        )
        follower = start_server(
            binary,
            p2,
            ready2,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "follower", "--peers", f"127.0.0.1:{p1}", "--peer-heartbeat-ms", "100"],
        )
        sid = 0
        passwd = b""
        try:
            wait_ready(ready1)
            wait_ready(ready2)

            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                sid, passwd = do_handshake_full(s)
                assert sid > 0 and len(passwd) == 16
                auth_ok = False
                auth_deadline = time.time() + 8.0
                auth_attempt = 0
                while time.time() < auth_deadline:
                    xid_auth = 9860 + auth_attempt
                    auth_attempt += 1
                    send_req(s, xid_auth, 100, struct.pack(">i", 0) + pack_str("digest") + pack_str("owner:pw"))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == xid_auth and err == 0:
                        auth_ok = True
                        break
                    if xid == xid_auth and err in (-4, -119):
                        time.sleep(0.1)
                        continue
                    raise AssertionError(f"unexpected auth result xid={xid} err={err}")
                assert auth_ok, "auth did not reach quorum-confirmed success"

                send_req(s, 9861, 2, pack_str("/auth_failover") + struct.pack(">i", -1))
                _xid, _zxid, _err, _body = recv_resp(s)

                acl_world = struct.pack(">i", 1) + struct.pack(">i", 31) + pack_str("world") + pack_str("anyone")
                created = False
                deadline = time.time() + 8.0
                attempt = 0
                while time.time() < deadline:
                    xid_create = 9862 + attempt
                    attempt += 1
                    send_req(s, xid_create, 1, pack_str("/auth_failover") + pack_str("v") + acl_world + struct.pack(">i", 0))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == xid_create and err == 0:
                        created = True
                        break
                    if xid == xid_create and err == -110:
                        send_req(s, 9870 + attempt, 2, pack_str("/auth_failover") + struct.pack(">i", -1))
                        _rx, _rz, _re, _rb = recv_resp(s)
                        time.sleep(0.1)
                        continue
                    if xid == xid_create and err in (-1, -4, -119):
                        time.sleep(0.1)
                        continue
                    raise AssertionError(f"unexpected create result xid={xid} err={err}")
                assert created

                did = digest_acl_id("owner", "pw")
                acl_digest = struct.pack(">i", 1) + struct.pack(">i", 1) + pack_str("digest") + pack_str(did)
                acl_ok = False
                acl_deadline = time.time() + 8.0
                acl_attempt = 0
                while time.time() < acl_deadline:
                    xid_acl = 9863 + acl_attempt
                    acl_attempt += 1
                    send_req(s, xid_acl, 7, pack_str("/auth_failover") + acl_digest + struct.pack(">i", -1))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == xid_acl and err == 0:
                        acl_ok = True
                        break
                    if xid == xid_acl and err in (-1, -4, -119):
                        time.sleep(0.1)
                        continue
                    raise AssertionError(f"unexpected setAcl result xid={xid} err={err}")
                assert acl_ok, "setAcl did not reach quorum-confirmed success"

            # Ensure follower has converged session+auth metadata before leader shutdown.
            pre_synced = False
            pre_last_sid = -1
            pre_last_err = 0
            pre_deadline = time.time() + 10.0
            while time.time() < pre_deadline:
                with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                    sid2, _timeout2, passwd2 = do_handshake_resume(s, sid, passwd)
                    pre_last_sid = sid2
                    if sid2 != sid or passwd2 != passwd:
                        time.sleep(0.1)
                        continue
                    send_req(s, 98631, 4, pack_str("/auth_failover") + b"\x00")
                    xid, _zxid, err, body = recv_resp(s)
                    pre_last_err = err
                    if xid == 98631 and err == 0:
                        data, _ = unpack_str(body)
                        if data == "v":
                            pre_synced = True
                            break
                time.sleep(0.1)
            assert pre_synced, f"follower did not converge session auth before failover: sid={sid} pre_last_sid={pre_last_sid} pre_last_err={pre_last_err}"

            leader.terminate()
            leader.wait(timeout=5)

            with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                s.sendall(b"rqld")
                _ = recv_all(s)

            resumed = False
            last_sid = -1
            last_err = 0
            deadline = time.time() + 12.0
            while time.time() < deadline:
                with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                    sid2, _timeout2, passwd2 = do_handshake_resume(s, sid, passwd)
                    last_sid = sid2
                    if sid2 != sid:
                        time.sleep(0.1)
                        continue
                    assert passwd2 == passwd
                    send_req(s, 9864, 4, pack_str("/auth_failover") + b"\x00")
                    xid, _zxid, err, body = recv_resp(s)
                    last_err = err
                    if xid == 9864 and err == 0:
                        data, _ = unpack_str(body)
                        assert data == "v"
                        resumed = True
                        break
                time.sleep(0.1)
            assert resumed, f"resumed session with auth did not survive failover: sid={sid} last_sid={last_sid} last_err={last_err}"
        finally:
            if leader.poll() is None:
                leader.terminate()
                leader.wait(timeout=5)
            if follower.poll() is None:
                follower.terminate()
                follower.wait(timeout=5)


def run_extended_4lw(binary: str, port: int, backend: str, env: dict) -> None:
    commands = {
        b"isro": "rw",
        b"conf": "session_timeout_ms=",
        b"cons": "",
        b"srvr": "Mode:",
        b"wchs": "watch_count",
        b"wchc": "",
        b"wchp": "",
        b"envi": "fdbkeeper.version=",
        b"dump": "Sessions(",
        b"srst": "Server stats reset.",
        b"crst": "Connection stats reset.",
        b"dirs": "snapshot_dir_size:",
        b"rcvr": "ok",
        b"apiv": "2",
        b"csnp": "",
        b"lgif": "last_log_idx\t",
        b"rqld": "Sent leadership request to leader.",
        b"rclc": "ok",
        b"clrs": "ok",
        b"ftfl": "multi_read\t1",
        b"ydld": "Sent yield leadership request to leader.",
    }
    for cmd, expected in commands.items():
        with tempfile.TemporaryDirectory() as td:
            ready = os.path.join(td, f"ready-{cmd.decode('ascii')}")
            proc = start_server(binary, port, ready, backend, env, once=True)
            try:
                wait_ready(ready)
                with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                    sock.sendall(cmd)
                    out = recv_all(sock).decode("utf-8", errors="ignore")
                    if expected:
                        assert expected in out, f"{cmd!r} output mismatch: {out!r}"
                        if cmd == b"srvr":
                            assert "Node count: " in out
                            node_count_line = [line for line in out.splitlines() if line.startswith("Node count: ")]
                            assert node_count_line, f"{cmd!r} missing node count line: {out!r}"
                            assert node_count_line[0].split(": ", 1)[1].isdigit()
                    elif cmd == b"csnp":
                        assert out.strip().isdigit(), f"{cmd!r} output mismatch: {out!r}"
                    else:
                        assert out is not None
            finally:
                rc = proc.wait(timeout=5)
                if rc != 0:
                    raise RuntimeError(f"server exited with code {rc} in 4lw test ({cmd!r})")


def run_4lw_session_id_hex_format(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=False)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                sid = do_handshake(sock)
                sid_hex = format(sid, "x")

                send_req(sock, 8840, 1, pack_str("/sid_hex") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 8840 and err == 0

                send_req(sock, 8841, 4, pack_str("/sid_hex") + b"\x01")
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 8841 and err == 0

                send_req(sock, 8842, 8, pack_str("/") + b"\x01")
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 8842 and err == 0

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"cons")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert f"sid=0x{sid_hex}" in out

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"wchc")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert f"0x{sid_hex}" in out

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"wchp")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "/sid_hex" in out
                assert f"\t0x{sid_hex}" in out
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_handshake_ping_and_close(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                _sid = do_handshake(sock)

                send_req(sock, -2, 11)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == -2
                assert err == 0
                assert body == b""

                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                sock.sendall(struct.pack(">i", len(close_req)) + close_req)
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in handshake test")


def run_handshake_readonly(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                body = struct.pack(">iqiqi16s?", 0, 0, 30_000, 0, 16, b"\x00" * 16, True)
                sock.sendall(struct.pack(">i", len(body)) + body)

                (size,) = struct.unpack(">i", recv_exact(sock, 4))
                assert size == 37
                payload = recv_exact(sock, size)
                proto, timeout_ms, session_id = struct.unpack(">iiq", payload[:16])
                assert proto == 0
                assert timeout_ms > 0
                assert session_id > 0
                readonly = payload[-1]
                assert readonly in (0, 1)
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in readonly handshake test")


def run_handshake_proto_v10(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                body = struct.pack(">iqiqi16s", 10, 0, 30_000, 0, 16, b"\x00" * 16)
                sock.sendall(struct.pack(">i", len(body)) + body)

                (size,) = struct.unpack(">i", recv_exact(sock, 4))
                assert size == 36
                payload = recv_exact(sock, size)
                proto, timeout_ms, session_id = struct.unpack(">iiq", payload[:16])
                assert proto == 10
                assert timeout_ms > 0
                assert session_id > 0

                send_req_v10(sock, -2, 11)
                xid, _zxid, err, body = recv_resp_v10(sock)
                assert xid == -2 and err == 0 and body == b""
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in proto-v10 handshake test")


def run_readonly_mode(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True, extra_args=["--read-only"])
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                _sid = do_handshake(sock)

                # write should be rejected with ZNOTREADONLY
                create_body = pack_str("/ro") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0)
                send_req(sock, 801, 1, create_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 801 and err == -119 and body == b""
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in readonly mode test")


def run_follower_mode(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True, extra_args=["--node-role", "follower"])
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                _sid = do_handshake(sock)

                send_req(sock, 811, 1, pack_str("/f") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 811 and err == -119 and body == b""
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in follower mode test")


def run_handshake_reject(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True, extra_args=["--reject-handshake"])
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                body = struct.pack(">iqiqi16s", 0, 0, 30_000, 0, 16, b"\x00" * 16)
                sock.sendall(struct.pack(">i", len(body)) + body)
                (size,) = struct.unpack(">i", recv_exact(sock, 4))
                assert size == 36
                payload = recv_exact(sock, size)
                proto = struct.unpack(">i", payload[:4])[0]
                assert proto == 42
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in handshake reject test")


def run_role_switch_4lw(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=False)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"rqld")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "Sent leadership request to leader." in out

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"mntr")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "zk_server_state\tleader" in out

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"ydld")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "Sent yield leadership request to leader." in out

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"isro")
                assert recv_exact(s, 2) == b"ro"

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                _sid = do_handshake(s)
                send_req(s, 912, 1, pack_str("/role_sw") + pack_str("x") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, body = recv_resp(s)
                assert xid == 912 and err == -119 and body == b""
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_role_switch_replication_state(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=False, extra_args=["--peers", "127.0.0.1:65535"])
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"rqld")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "Sent leadership request to leader." in out

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"raft")
                out = recv_all(s).decode("utf-8", errors="ignore")
                rows = {}
                for line in out.splitlines():
                    if "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    rows[k.strip()] = v.strip()
                assert rows.get("role", "") == "leader"
                assert int(rows.get("replication_force_snapshot", "0")) == 1

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"ydld")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "Sent yield leadership request to leader." in out

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"raft")
                out = recv_all(s).decode("utf-8", errors="ignore")
                rows = {}
                for line in out.splitlines():
                    if "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    rows[k.strip()] = v.strip()
                assert rows.get("role", "") == "follower"
                assert int(rows.get("replication_force_snapshot", "0")) == 0
                assert int(rows.get("replication_peer_count", "0")) == 0
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_leader_lease_expiry(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(
            binary,
            port,
            ready,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "leader", "--leader-lease-ms", "120", "--auto-demote-on-lease-expiry", "true"],
        )
        try:
            wait_ready(ready)
            time.sleep(0.25)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                _sid = do_handshake(s)
                send_req(s, 920, 1, pack_str("/lease_sw") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, body = recv_resp(s)
                assert xid == 920 and err == -119 and body == b""
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"mntr")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "zk_server_state\tfollower" in out
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"raft")
                out = recv_all(s).decode("utf-8", errors="ignore")
                rows = {}
                for line in out.splitlines():
                    if "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    rows[k.strip()] = v.strip()
                assert rows.get("role", "") == "follower"
                assert int(rows.get("replication_force_snapshot", "1")) == 0
                assert int(rows.get("replication_peer_count", "1")) == 0
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_term_and_log_progress(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=False)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"rqld")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "Sent leadership request to leader." in out

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                _sid = do_handshake(s)
                send_req(s, 930, 1, pack_str("/logp") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 930 and err == 0

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(b"lgif")
                out = recv_all(s).decode("utf-8", errors="ignore")
                rows = {}
                for line in out.splitlines():
                    if "\t" not in line:
                        continue
                    k, v = line.split("\t", 1)
                    rows[k.strip()] = v.strip()
                assert int(rows.get("last_log_idx", "0")) >= 1
                assert int(rows.get("last_committed_log_idx", "0")) >= 1
                assert int(rows.get("leader_committed_log_idx", "0")) >= 1
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_peer_awareness(binary: str, port: int, backend: str, env: dict) -> None:
    p1 = port
    p2 = alloc_distinct_ports(p1, 1)[0]
    with tempfile.TemporaryDirectory() as td:
        ready1 = os.path.join(td, "ready1")
        ready2 = os.path.join(td, "ready2")
        proc1 = start_server(
            binary, p1, ready1, backend, env, once=False,
            extra_args=["--node-role", "leader", "--peers", f"127.0.0.1:{p2}", "--peer-heartbeat-ms", "100"],
        )
        proc2 = start_server(
            binary, p2, ready2, backend, env, once=False,
            extra_args=["--node-role", "follower", "--peers", f"127.0.0.1:{p1}", "--peer-heartbeat-ms", "100"],
        )
        try:
            wait_ready(ready1)
            wait_ready(ready2)
            time.sleep(0.35)
            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                s.sendall(b"raft")
                out = recv_all(s).decode("utf-8", errors="ignore")
                rows = {}
                for line in out.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        rows[k.strip()] = v.strip()
                assert int(rows.get("known_peers", "0")) == 1
                assert int(rows.get("alive_peers", "0")) >= 1
                assert int(rows.get("replication_log_size", "0")) >= 0
                assert int(rows.get("replication_next_idx", "0")) >= 1
                assert int(rows.get("replication_peer_count", "0")) >= 0
        finally:
            proc1.terminate()
            proc2.terminate()
            proc1.wait(timeout=5)
            proc2.wait(timeout=5)


def run_peer_replication_progress(binary: str, port: int, backend: str, env: dict) -> None:
    p1 = port
    p2 = alloc_distinct_ports(p1, 1)[0]
    with tempfile.TemporaryDirectory() as td:
        ready1 = os.path.join(td, "ready1")
        ready2 = os.path.join(td, "ready2")
        proc1 = start_server(
            binary,
            p1,
            ready1,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "leader", "--peers", f"127.0.0.1:{p2}", "--peer-heartbeat-ms", "100"],
        )
        proc2 = start_server(
            binary,
            p2,
            ready2,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "follower", "--peers", f"127.0.0.1:{p1}", "--peer-heartbeat-ms", "100"],
        )
        try:
            wait_ready(ready1)
            wait_ready(ready2)
            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                _sid = do_handshake(s)
                # Keep test idempotent for persistent backends across retries.
                send_req(s, 939, 2, pack_str("/peer_rep") + struct.pack(">i", -1))
                _xid, _zxid, _err, _body = recv_resp(s)

                create_ok = False
                deadline = time.time() + 8.0
                attempt = 0
                while time.time() < deadline:
                    create_xid = 940 + attempt
                    attempt += 1
                    send_req(s, create_xid, 1, pack_str("/peer_rep") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == create_xid and err == 0:
                        create_ok = True
                        break
                    # Node already exists from a previous attempt: clear and retry.
                    if xid == create_xid and err == -110:
                        send_req(s, 950 + attempt, 2, pack_str("/peer_rep") + struct.pack(">i", -1))
                        _rx, _rzx, _re, _rb = recv_resp(s)
                        time.sleep(0.1)
                        continue
                    # Transient backend/system errors during role convergence.
                    if xid == create_xid and err in (-1, -4, -8, -101, -119):
                        time.sleep(0.1)
                        continue
                    raise AssertionError(f"unexpected create result xid={xid} err={err}")
                assert create_ok
                acl_vec = struct.pack(">i", 1) + struct.pack(">i", 31) + pack_str("world") + pack_str("anyone")
                acl_ok = False
                acl_deadline = time.time() + 5.0
                while time.time() < acl_deadline:
                    send_req(s, 942, 7, pack_str("/peer_rep") + acl_vec + struct.pack(">i", -1))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == 942 and err == 0:
                        acl_ok = True
                        break
                    if err in (-4, -101, -119):
                        time.sleep(0.1)
                        continue
                    break
                assert acl_ok

            deadline = time.time() + 5.0
            follower_commit = 0
            follower_applied = 0
            follower_data_ok = False
            while time.time() < deadline:
                with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                    s.sendall(b"raft")
                    out = recv_all(s).decode("utf-8", errors="ignore")
                rows = {}
                for line in out.splitlines():
                    if "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    rows[k.strip()] = v.strip()
                follower_commit = int(rows.get("commit_index", "0"))
                follower_applied = int(rows.get("last_applied", "0"))
                with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                    _sid = do_handshake(s)
                    send_req(s, 941, 4, pack_str("/peer_rep") + b"\x00")
                    xid, _zxid, err, body = recv_resp(s)
                    if xid == 941 and err == 0:
                        data, _ = unpack_str(body)
                        follower_data_ok = (data == "v")
                    send_req(s, 943, 6, pack_str("/peer_rep"))
                    xid, _zxid, err, body = recv_resp(s)
                    if xid == 943 and err == 0 and len(body) >= 8:
                        cnt = struct.unpack_from(">i", body, 0)[0]
                        perms = struct.unpack_from(">i", body, 4)[0] if cnt > 0 else 0
                        follower_data_ok = follower_data_ok and cnt == 1 and perms == 31
                if follower_commit >= 1 and follower_applied >= 1 and follower_data_ok:
                    break
                time.sleep(0.1)
            assert follower_commit >= 1
            assert follower_applied >= 1
            assert follower_data_ok

            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                _sid = do_handshake(s)
                send_req(s, 946, 5, pack_str("/peer_rep") + pack_str("v2") + struct.pack(">i", -1))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 946 and err == 0

            follower_updated = False
            deadline = time.time() + 5.0
            while time.time() < deadline:
                with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                    _sid = do_handshake(s)
                    send_req(s, 947, 4, pack_str("/peer_rep") + b"\x00")
                    xid, _zxid, err, body = recv_resp(s)
                    if xid == 947 and err == 0:
                        data, _ = unpack_str(body)
                        if data == "v2":
                            follower_updated = True
                            break
                time.sleep(0.1)
            assert follower_updated

            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                _sid = do_handshake(s)
                send_req(s, 948, 2, pack_str("/peer_rep") + struct.pack(">i", -1))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 948 and err == 0

            follower_deleted = False
            deadline = time.time() + 3.0
            while time.time() < deadline:
                with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                    _sid = do_handshake(s)
                    send_req(s, 949, 4, pack_str("/peer_rep") + b"\x00")
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == 949 and err == -101:
                        follower_deleted = True
                        break
                time.sleep(0.1)
            assert follower_deleted

        finally:
            proc1.terminate()
            proc2.terminate()
            proc1.wait(timeout=5)
            proc2.wait(timeout=5)


def run_rplg_delta_error_ack(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True, extra_args=["--node-role", "follower"])
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                # Internal command: 4-byte "rplg" + int32 payload length + payload bytes.
                s.sendall(b"rplg")
                bad_delta = base64.b64encode(b"bad\t/path").decode("ascii")
                payload = f"term=2;commit=2;applied=2;mode=delta;\nd:{bad_delta}\n".encode("utf-8")
                s.sendall(struct.pack(">i", len(payload)))
                s.sendall(payload)
                assert recv_exact(s, 2) == b"er"
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in rplg-delta-error test")


def run_failover_replication_recovery(binary: str, port: int, backend: str, env: dict) -> None:
    p1 = port
    p2 = alloc_distinct_ports(p1, 1)[0]
    with tempfile.TemporaryDirectory() as td:
        ready1 = os.path.join(td, "ready1")
        ready2 = os.path.join(td, "ready2")
        proc1 = start_server(
            binary,
            p1,
            ready1,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "leader", "--peers", f"127.0.0.1:{p2}", "--peer-heartbeat-ms", "100"],
        )
        proc2 = start_server(
            binary,
            p2,
            ready2,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "follower", "--peers", f"127.0.0.1:{p1}", "--peer-heartbeat-ms", "100"],
        )
        try:
            wait_ready(ready1)
            wait_ready(ready2)

            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                _sid = do_handshake(s)
                # Keep idempotent across repeated runs on persistent FDB keyspaces.
                send_req(s, 959, 2, pack_str("/failover_rep") + struct.pack(">i", -1))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 959 and err in (0, -101)
                created = False
                deadline = time.time() + 8.0
                last_create_err = 0
                last_set_err = 0
                while time.time() < deadline:
                    send_req(s, 960, 502, pack_str("/failover_rep") + pack_str("v1") + struct.pack(">i", 0) + struct.pack(">i", 0))
                    xid, _zxid, err, _body = recv_resp(s)
                    last_create_err = err
                    if xid == 960 and err == 0:
                        send_req(s, 9601, 5, pack_str("/failover_rep") + pack_str("v1") + struct.pack(">i", -1))
                        xid2, _zxid2, err2, _body2 = recv_resp(s)
                        last_set_err = err2
                        if xid2 == 9601 and err2 == 0:
                            created = True
                            break
                        if err2 in (-4, -101, -110, -119):
                            time.sleep(0.1)
                            continue
                        break
                    if err == -101:
                        send_req(s, 9602, 1, pack_str("/failover_rep") + pack_str("v1") + struct.pack(">i", 0) + struct.pack(">i", 0))
                        _x3, _z3, e3, _b3 = recv_resp(s)
                        last_set_err = e3
                        if e3 == 0:
                            created = True
                            break
                        time.sleep(0.1)
                        continue
                    if err not in (-4, -110, -119):  # connection loss / node exists / not readonly during convergence
                        break
                    time.sleep(0.1)
                assert created, f"initial create not reached, last create err={last_create_err}, last set err={last_set_err}"

            seen_v1 = False
            deadline = time.time() + 2.5
            while time.time() < deadline:
                with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                    _sid = do_handshake(s)
                    send_req(s, 961, 4, pack_str("/failover_rep") + b"\x00")
                    xid, _zxid, err, body = recv_resp(s)
                    if xid == 961 and err == 0:
                        data, _ = unpack_str(body)
                        if data == "v1":
                            seen_v1 = True
                            break
                time.sleep(0.1)
            assert seen_v1

            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                s.sendall(b"ydld")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "Sent yield leadership request to leader." in out

            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                _sid = do_handshake(s)
                send_req(s, 962, 5, pack_str("/failover_rep") + pack_str("blocked") + struct.pack(">i", -1))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 962 and err == -119

            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                s.sendall(b"rqld")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "Sent leadership request to leader." in out

            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                _sid = do_handshake(s)
                promoted = False
                deadline = time.time() + 10.0
                last_rqld = 0.0
                while time.time() < deadline:
                    send_req(s, 963, 5, pack_str("/failover_rep") + pack_str("v2") + struct.pack(">i", -1))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == 963 and err == 0:
                        promoted = True
                        break
                    if err == -101:
                        send_req(
                            s,
                            9631,
                            502,
                            pack_str("/failover_rep") + pack_str("v2") + struct.pack(">i", 0) + struct.pack(">i", 0),
                        )
                        _x2, _z2, e2, _b2 = recv_resp(s)
                        if e2 == 0:
                            promoted = True
                            break
                        time.sleep(0.1)
                        continue
                    if err not in (-4, -119):
                        break
                    now = time.time()
                    if now - last_rqld >= 1.0:
                        with socket.create_connection(("127.0.0.1", p1), timeout=2) as rs:
                            rs.sendall(b"rqld")
                            _ = recv_all(rs)
                        last_rqld = now
                    time.sleep(0.1)
                assert promoted, f"promotion not reached, last err={err}"

            seen_v2 = False
            deadline = time.time() + 2.5
            while time.time() < deadline:
                with socket.create_connection(("127.0.0.1", p2), timeout=2) as s:
                    _sid = do_handshake(s)
                    send_req(s, 964, 4, pack_str("/failover_rep") + b"\x00")
                    xid, _zxid, err, body = recv_resp(s)
                    if xid == 964 and err == 0:
                        data, _ = unpack_str(body)
                        if data == "v2":
                            seen_v2 = True
                            break
                time.sleep(0.1)
            assert seen_v2
        finally:
            proc1.terminate()
            proc2.terminate()
            proc1.wait(timeout=5)
            proc2.wait(timeout=5)


def run_write_quorum_gate(binary: str, port: int, backend: str, env: dict) -> None:
    p1 = port
    p2 = alloc_distinct_ports(p1, 1)[0]
    with tempfile.TemporaryDirectory() as td:
        # Case A: no peer quorum -> write must fail with ZCONNECTIONLOSS(-4)
        ready1 = os.path.join(td, "ready1")
        proc1 = start_server(
            binary,
            p1,
            ready1,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "leader", "--peers", "127.0.0.1:65535", "--peer-heartbeat-ms", "100"],
        )
        try:
            wait_ready(ready1)
            def raft_rows(pp: int) -> dict[str, str]:
                with socket.create_connection(("127.0.0.1", pp), timeout=2) as rs:
                    rs.sendall(b"raft")
                    out = recv_all(rs).decode("utf-8", errors="ignore")
                rows = {}
                for line in out.splitlines():
                    if "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    rows[k.strip()] = v.strip()
                return rows

            before = raft_rows(p1)
            commit_before = int(before.get("commit_index", "0"))
            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                _sid = do_handshake(s)
                # Register exists-watch; failed write under no-quorum must not trigger watch event.
                send_req(s, 964, 3, pack_str("/quorum_fail") + b"\x01")
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 964 and err == -101
                send_req(s, 965, 1, pack_str("/quorum_fail") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 965 and err == -4
                s.settimeout(0.25)
                try:
                    _ = recv_resp(s)
                    raise AssertionError("watch event should not be emitted for failed no-quorum write")
                except (TimeoutError, socket.timeout):
                    pass
                finally:
                    s.settimeout(2)
                send_req(s, 9651, 3, pack_str("/quorum_fail") + b"\x00")
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 9651 and err == -101

                send_req(s, 96511, 3, pack_str("/quorum_m1") + b"\x01")
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 96511 and err == -101
                multi_fail = b"".join(
                    [
                        pack_multi_sub(1, pack_str("/quorum_m1") + pack_str("v1") + struct.pack(">i", 0) + struct.pack(">i", 0)),
                        pack_multi_sub(1, pack_str("/quorum_m2") + pack_str("v2") + struct.pack(">i", 0) + struct.pack(">i", 0)),
                        pack_multi_end(),
                    ]
                )
                send_req(s, 9652, 14, multi_fail)
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 9652 and err == -4
                s.settimeout(0.25)
                try:
                    _ = recv_resp(s)
                    raise AssertionError("watch event should not be emitted for failed no-quorum multi write")
                except (TimeoutError, socket.timeout):
                    pass
                finally:
                    s.settimeout(2)
                send_req(s, 9653, 3, pack_str("/quorum_m1") + b"\x00")
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 9653 and err == -101
                send_req(s, 9654, 3, pack_str("/quorum_m2") + b"\x00")
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 9654 and err == -101
            after = raft_rows(p1)
            commit_after = int(after.get("commit_index", "0"))
            assert commit_after == commit_before, f"commit_index changed on failed writes: before={commit_before} after={commit_after}"
        finally:
            proc1.terminate()
            rc = proc1.wait(timeout=5)
            if rc not in (0, -15):
                raise RuntimeError(f"server exited with code {rc} in write-quorum case A")

        # Case B: peer is alive -> write should pass
        ready2 = os.path.join(td, "ready2")
        ready3 = os.path.join(td, "ready3")
        leader = start_server(
            binary,
            p1,
            ready2,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "leader", "--peers", f"127.0.0.1:{p2}", "--peer-heartbeat-ms", "100"],
        )
        follower = start_server(
            binary,
            p2,
            ready3,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "follower", "--peers", f"127.0.0.1:{p1}", "--peer-heartbeat-ms", "100"],
        )
        try:
            wait_ready(ready2)
            wait_ready(ready3)
            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                _sid = do_handshake(s)
                send_req(s, 9659, 2, pack_str("/quorum_ok") + struct.pack(">i", -1))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 9659 and err in (0, -101)
                ok = False
                deadline = time.time() + 10.0
                attempt = 0
                while time.time() < deadline:
                    xid_create = 9660 + attempt
                    attempt += 1
                    send_req(s, xid_create, 502, pack_str("/quorum_ok") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == xid_create and err in (0, -110):
                        send_req(s, 9760 + attempt, 5, pack_str("/quorum_ok") + pack_str("v") + struct.pack(">i", -1))
                        xid2, _zxid2, err2, _body2 = recv_resp(s)
                        if xid2 == 9760 + attempt and err2 == 0:
                            ok = True
                            break
                        if err2 in (-4, -101, -119):
                            time.sleep(0.1)
                            continue
                    if err == -101:
                        send_req(s, 9860 + attempt, 1, pack_str("/quorum_ok") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                        _x3, _z3, e3, _b3 = recv_resp(s)
                        if e3 in (0, -110):
                            send_req(s, 9960 + attempt, 5, pack_str("/quorum_ok") + pack_str("v") + struct.pack(">i", -1))
                            _x4, _z4, e4, _b4 = recv_resp(s)
                            if e4 == 0:
                                ok = True
                                break
                        time.sleep(0.1)
                        continue
                    if err not in (-4, -101, -110, -119):
                        break
                    time.sleep(0.1)
                assert ok
        finally:
            leader.terminate()
            follower.terminate()
            leader.wait(timeout=5)
            follower.wait(timeout=5)


def run_reconfig_updates_peer_membership(binary: str, port: int, backend: str, env: dict) -> None:
    p1 = port
    p_dead = 65535
    with tempfile.TemporaryDirectory() as td:
        ready1 = os.path.join(td, "ready1")
        leader = start_server(
            binary,
            p1,
            ready1,
            backend,
            env,
            once=False,
            extra_args=["--node-role", "leader", "--peers", f"127.0.0.1:{p_dead}", "--peer-heartbeat-ms", "100"],
        )
        try:
            wait_ready(ready1)
            with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                sid = do_handshake(s)
                assert sid > 0

                send_req(s, 972, 1, pack_str("/reconfig_pre") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 972 and err == -4  # ZCONNECTIONLOSS due to no write quorum

                cfg = f"server.1=127.0.0.1:2888:3888:participant;127.0.0.1:{p1}"
                reconfig_body = pack_str(cfg) + pack_str("") + pack_str("") + struct.pack(">q", -1)
                send_req(s, 973, 16, reconfig_body)
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 973 and err == 0, f"initial reconfig failed xid={xid} err={err}"

                # from_config mismatch must fail
                bad_from_cfg = pack_str(cfg) + pack_str("") + pack_str("") + struct.pack(">q", 0)
                send_req(s, 9731, 16, bad_from_cfg)
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 9731 and err == -103

                # invalid mixed mode (new_members + joining) must fail
                mixed = pack_str(cfg) + pack_str("server.2=127.0.0.1:2889:3889:participant;127.0.0.1:19999") + pack_str("") + struct.pack(">q", -1)
                send_req(s, 9732, 16, mixed)
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 9732 and err == -8

                # incremental leave for unknown member id must fail
                bad_leave = pack_str("") + pack_str("") + pack_str("999") + struct.pack(">q", -1)
                send_req(s, 9733, 16, bad_leave)
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 9733 and err == -8

                # Wait for dynamic membership to converge to self-only (zero peer list).
                deadline = time.time() + 2.0
                seen_zero_peers = False
                while time.time() < deadline:
                    with socket.create_connection(("127.0.0.1", p1), timeout=2) as raft_s:
                        raft_s.sendall(b"raft")
                        out = recv_all(raft_s).decode("utf-8", errors="ignore")
                    rows = {}
                    for line in out.splitlines():
                        if "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        rows[k.strip()] = v.strip()
                    if int(rows.get("known_peers", "0")) == 0:
                        seen_zero_peers = True
                        break
                    time.sleep(0.05)
                assert seen_zero_peers

                send_req(s, 974, 1, pack_str("/reconfig_post") + pack_str("v2") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _body = recv_resp(s)
                assert xid == 974 and err == 0, f"post-reconfig create failed err={err}"

        finally:
            leader.terminate()
            leader.wait(timeout=5)


def run_auto_election_failover(binary: str, port: int, backend: str, env: dict) -> None:
    p1 = port
    p2, p3 = alloc_distinct_ports(p1, 2)
    with tempfile.TemporaryDirectory() as td:
        r1 = os.path.join(td, "r1")
        r2 = os.path.join(td, "r2")
        r3 = os.path.join(td, "r3")
        n1 = start_server(
            binary, p1, r1, backend, env, once=False,
            extra_args=["--node-role", "standalone", "--peers", f"127.0.0.1:{p2},127.0.0.1:{p3}", "--peer-heartbeat-ms", "100"],
        )
        n2 = start_server(
            binary, p2, r2, backend, env, once=False,
            extra_args=["--node-role", "standalone", "--peers", f"127.0.0.1:{p1},127.0.0.1:{p3}", "--peer-heartbeat-ms", "100"],
        )
        n3 = start_server(
            binary, p3, r3, backend, env, once=False,
            extra_args=["--node-role", "standalone", "--peers", f"127.0.0.1:{p1},127.0.0.1:{p2}", "--peer-heartbeat-ms", "100"],
        )

        def raft_rows(portx: int) -> dict:
            with socket.create_connection(("127.0.0.1", portx), timeout=2) as s:
                s.sendall(b"raft")
                out = recv_all(s).decode("utf-8", errors="ignore")
            rows = {}
            for line in out.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    rows[k.strip()] = v.strip()
            return rows

        def discover_leader(ports: list[int], timeout_s: float) -> int:
            deadline = time.time() + timeout_s
            while time.time() < deadline:
                leaders = []
                for pp in ports:
                    try:
                        rows = raft_rows(pp)
                        if rows.get("role", "") == "leader":
                            leaders.append(pp)
                    except Exception:
                        pass
                if len(leaders) == 1:
                    return leaders[0]
                time.sleep(0.1)
            return 0

        try:
            wait_ready(r1)
            wait_ready(r2)
            wait_ready(r3)

            first_leader = discover_leader([p1, p2, p3], 6.0)
            assert first_leader in (p1, p2, p3)

            if first_leader == p1:
                n1.terminate()
                n1.wait(timeout=5)
                remaining = [p2, p3]
            elif first_leader == p2:
                n2.terminate()
                n2.wait(timeout=5)
                remaining = [p1, p3]
            else:
                n3.terminate()
                n3.wait(timeout=5)
                remaining = [p1, p2]

            second_leader = discover_leader(remaining, 8.0)
            assert second_leader in remaining

            ok = False
            deadline = time.time() + 10.0
            while time.time() < deadline:
                leader_now = discover_leader(remaining, 1.0)
                if leader_now == 0:
                    time.sleep(0.1)
                    continue
                with socket.create_connection(("127.0.0.1", leader_now), timeout=2) as s:
                    _sid = do_handshake(s)
                    send_req(s, 9669, 2, pack_str("/auto_elect") + struct.pack(">i", -1))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid != 9669 or err not in (0, -101):
                        time.sleep(0.1)
                        continue
                    send_req(s, 967, 502, pack_str("/auto_elect") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == 967 and err in (0, -110):
                        send_req(s, 9671, 5, pack_str("/auto_elect") + pack_str("v") + struct.pack(">i", -1))
                        xid2, _zxid2, err2, _body2 = recv_resp(s)
                        if xid2 == 9671 and err2 == 0:
                            ok = True
                            break
                time.sleep(0.1)
            assert ok
        finally:
            for p in (n1, n2, n3):
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=5)


def run_forced_dual_leader_convergence(binary: str, port: int, backend: str, env: dict) -> None:
    p1 = port
    p2, p3 = alloc_distinct_ports(p1, 2)
    with tempfile.TemporaryDirectory() as td:
        r1 = os.path.join(td, "r1")
        r2 = os.path.join(td, "r2")
        r3 = os.path.join(td, "r3")
        n1 = start_server(
            binary, p1, r1, backend, env, once=False,
            extra_args=["--node-role", "standalone", "--peers", f"127.0.0.1:{p2},127.0.0.1:{p3}", "--peer-heartbeat-ms", "100"],
        )
        n2 = start_server(
            binary, p2, r2, backend, env, once=False,
            extra_args=["--node-role", "standalone", "--peers", f"127.0.0.1:{p1},127.0.0.1:{p3}", "--peer-heartbeat-ms", "100"],
        )
        n3 = start_server(
            binary, p3, r3, backend, env, once=False,
            extra_args=["--node-role", "standalone", "--peers", f"127.0.0.1:{p1},127.0.0.1:{p2}", "--peer-heartbeat-ms", "100"],
        )

        def raft_rows(portx: int) -> dict:
            with socket.create_connection(("127.0.0.1", portx), timeout=2) as s:
                s.sendall(b"raft")
                out = recv_all(s).decode("utf-8", errors="ignore")
            rows = {}
            for line in out.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    rows[k.strip()] = v.strip()
            return rows

        def discover_single_leader(timeout_s: float) -> tuple[int, int]:
            deadline = time.time() + timeout_s
            while time.time() < deadline:
                leaders = []
                terms = {}
                for pp in (p1, p2, p3):
                    rows = raft_rows(pp)
                    terms[pp] = int(rows.get("current_term", "0"))
                    if rows.get("role", "") == "leader":
                        leaders.append(pp)
                if len(leaders) == 1:
                    return leaders[0], terms[leaders[0]]
                time.sleep(0.1)
            return 0, 0

        try:
            wait_ready(r1)
            wait_ready(r2)
            wait_ready(r3)

            leader, old_term = discover_single_leader(6.0)
            assert leader in (p1, p2, p3)
            followers = [pp for pp in (p1, p2, p3) if pp != leader]
            forced = followers[0]

            with socket.create_connection(("127.0.0.1", forced), timeout=2) as s:
                s.sendall(b"rqld")
                out = recv_all(s).decode("utf-8", errors="ignore")
                assert "Sent leadership request to leader." in out

            converged_leader, converged_term = discover_single_leader(8.0)
            assert converged_leader in (p1, p2, p3)
            assert converged_term >= old_term

            with socket.create_connection(("127.0.0.1", converged_leader), timeout=2) as s:
                _sid = do_handshake(s)
                write_ok = False
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    send_req(s, 968, 1, pack_str("/dual_conv") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0))
                    xid, _zxid, err, _body = recv_resp(s)
                    if xid == 968 and err == 0:
                        write_ok = True
                        break
                    if err in (-4, -110, -119):
                        time.sleep(0.1)
                        continue
                    break
                assert write_ok
        finally:
            for p in (n1, n2, n3):
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=5)


def run_handshake_timeout_clamp(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=False)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock_low:
                _sid, negotiated = do_handshake_with_timeout(sock_low, 1)
                assert negotiated == 10_000
                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                sock_low.sendall(struct.pack(">i", len(close_req)) + close_req)

            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock_high:
                _sid, negotiated = do_handshake_with_timeout(sock_high, 999_999)
                assert negotiated == 100_000
                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                sock_high.sendall(struct.pack(">i", len(close_req)) + close_req)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_crud(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=True)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                _sid = do_handshake(sock)

                # keeper system paths should exist and expose api version compatibility.
                send_req(sock, 9001, 3, pack_str("/keeper") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 9001 and err == 0 and len(body) == 68
                send_req(sock, 9002, 4, pack_str("/keeper/api_version") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 9002 and err == 0
                api_version, _ = unpack_str(body)
                assert api_version == "2"

                # create /a
                create_body = pack_str("/a") + pack_str("hello") + struct.pack(">i", 0) + struct.pack(">i", 0)
                send_req(sock, 1, 1, create_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 1 and err == 0
                created, _ = unpack_str(body)
                assert created == "/a"

                # node data size limit: >1 MiB must fail with ZBADARGUMENTS.
                too_big = "x" * (1024 * 1024 + 1)
                send_req(sock, 47, 1, pack_str("/too_big") + pack_str(too_big) + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 47 and err == -8 and body == b""

                # create2 /a2
                create2_body = pack_str("/a2") + pack_str("hello2") + struct.pack(">i", 0) + struct.pack(">i", 0)
                send_req(sock, 27, 15, create2_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 27 and err == 0
                created2, off2 = unpack_str(body)
                assert created2 == "/a2"
                assert len(body[off2:]) == 68

                # createTTL /attl (op=21): create payload + ttl_ms(i64)
                create_ttl_body = (
                    pack_str("/attl") + pack_str("ttl-data")
                    + struct.pack(">i", 0) + struct.pack(">i", 0)
                    + struct.pack(">q", 5000)
                )
                send_req(sock, 271, 21, create_ttl_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 271 and err == 0
                created_ttl, _ = unpack_str(body)
                assert created_ttl == "/attl"

                # createTTL invalid: ttl <= 0
                bad_ttl_body = (
                    pack_str("/attl_bad") + pack_str("ttl-bad")
                    + struct.pack(">i", 0) + struct.pack(">i", 0)
                    + struct.pack(">q", 0)
                )
                send_req(sock, 272, 21, bad_ttl_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 272 and err == -8 and body == b""

                # createTTL invalid: ephemeral flag with ttl
                bad_ephemeral_ttl_body = (
                    pack_str("/attl_bad2") + pack_str("ttl-bad2")
                    + struct.pack(">i", 0) + struct.pack(">i", 1)
                    + struct.pack(">q", 5000)
                )
                send_req(sock, 273, 21, bad_ephemeral_ttl_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 273 and err == -8 and body == b""

                # getACL /a2
                send_req(sock, 28, 6, pack_str("/a2"))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 28 and err == 0
                cnt = struct.unpack_from(">i", body, 0)[0]
                assert cnt == 1
                perms = struct.unpack_from(">i", body, 4)[0]
                scheme, o = unpack_str(body, 8)
                ident, o = unpack_str(body, o)
                assert perms == 31 and scheme == "world" and ident == "anyone"
                assert len(body[o:]) == 68

                # setACL /a2
                acl_vec = struct.pack(">i", 1) + struct.pack(">i", 31) + pack_str("world") + pack_str("anyone")
                send_req(sock, 29, 7, pack_str("/a2") + acl_vec + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 29 and err == 0 and len(body) == 68
                send_req(sock, 30, 6, pack_str("/a2"))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 30 and err == 0
                cnt = struct.unpack_from(">i", body, 0)[0]
                assert cnt == 1
                perms = struct.unpack_from(">i", body, 4)[0]
                assert perms == 31

                # strict ACL validation: world ACL id must be anyone
                bad_acl = struct.pack(">i", 1) + struct.pack(">i", 1) + pack_str("world") + pack_str("bad")
                send_req(sock, 41, 7, pack_str("/a") + bad_acl + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 41 and err == -114 and body == b""

                # setACL version check: mismatched version must fail
                good_acl = struct.pack(">i", 1) + struct.pack(">i", 1) + pack_str("world") + pack_str("anyone")
                send_req(sock, 42, 7, pack_str("/a") + good_acl + struct.pack(">i", 99))
                xid, _zxid, err, body = recv_resp(sock)
                if not (xid == 42 and err == -103 and body == b""):
                    raise AssertionError(f"setACL bad-version mismatch: xid={xid} err={err} body_len={len(body)}")

                # ACL auth enforcement: digest-only read ACL should reject unauthenticated session.
                did = digest_acl_id("u", "p")
                acl_digest = struct.pack(">i", 1) + struct.pack(">i", 1) + pack_str("digest") + pack_str(did)
                send_req(sock, 36, 7, pack_str("/a2") + acl_digest + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 36 and err == 0 and len(body) == 68

                send_req(sock, 37, 4, pack_str("/a2") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 37 and err == -102 and body == b""

                addauth_body = struct.pack(">i", 0) + pack_str("digest") + pack_str("u:p")
                send_req(sock, 38, 100, addauth_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 38 and err == 0 and body == b""

                send_req(sock, 39, 4, pack_str("/a2") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 39 and err == 0
                v, _ = unpack_str(body)
                assert v == "hello2"

                # non-digest addAuth: accept opaque scheme:id token for ACL matching
                send_req(sock, 40, 100, struct.pack(">i", 0) + pack_str("world") + pack_str("anyone"))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 40 and err == 0 and body == b""

                acl_custom = struct.pack(">i", 1) + struct.pack(">i", 31) + pack_str("world") + pack_str("anyone")
                send_req(sock, 402, 1, pack_str("/a3") + pack_str("hello3") + acl_custom + struct.pack(">i", 0))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 402 and err == 0
                acl_x509 = struct.pack(">i", 1) + struct.pack(">i", 1) + pack_str("x509") + pack_str("CN=test")
                send_req(sock, 403, 7, pack_str("/a3") + acl_x509 + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 403 and err == 0
                send_req(sock, 404, 4, pack_str("/a3") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 404 and err == -102 and body == b""
                send_req(sock, 405, 100, struct.pack(">i", 0) + pack_str("x509") + pack_str("CN=test"))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 405 and err == 0 and body == b""
                send_req(sock, 406, 4, pack_str("/a3") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 406 and err == 0

                # super digest bypass
                restricted = struct.pack(">i", 1) + struct.pack(">i", 1) + pack_str("digest") + pack_str(digest_acl_id("owner", "secret"))
                send_req(sock, 43, 7, pack_str("/a") + restricted + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 43 and err == 0

                send_req(sock, 44, 4, pack_str("/a") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 44 and err == -102 and body == b""

                send_req(sock, 45, 100, struct.pack(">i", 0) + pack_str("digest") + pack_str("super:admin"))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 45 and err == 0 and body == b""

                send_req(sock, 46, 4, pack_str("/a") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 46 and err == 0


                # create-if-not-exists /a (existing) should return ZOK
                send_req(sock, 14, 502, create_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 14 and err == 0
                created, _ = unpack_str(body)
                assert created == "/a"

                # get /missing -> ZNONODE (-101)
                send_req(sock, 11, 4, pack_str("/missing") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 11 and err == -101 and body == b""

                # exists /a
                send_req(sock, 2, 3, pack_str("/a") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 2 and err == 0
                assert len(body) == 68
                st, _ = unpack_stat(body, 0)
                assert st["dataLength"] == 5
                assert st["version"] == 0
                assert st["ctime"] > 0 and st["mtime"] > 0
                assert st["czxid"] > 0 and st["mzxid"] > 0

                # get /a
                send_req(sock, 3, 4, pack_str("/a") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 3 and err == 0
                v, off = unpack_str(body)
                assert v == "hello"
                assert len(body[off:]) == 68
                stg, _ = unpack_stat(body, off)
                assert stg["dataLength"] == 5
                assert stg["version"] == 0
                assert stg["ctime"] > 0 and stg["mtime"] > 0

                # get /a with watch
                send_req(sock, 23, 4, pack_str("/a") + b"\x01")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 23 and err == 0
                v, _ = unpack_str(body)
                assert v == "hello"

                # remove watch explicitly then mutate /a: no watch event should arrive
                send_req(sock, 31, 18, pack_str("/a") + struct.pack(">i", 1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 31 and err == 0 and body == b""
                send_req(sock, 32, 5, pack_str("/a") + pack_str("hello_watch_removed") + struct.pack(">i", -1))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 32 and err == 0
                sock.settimeout(0.3)
                try:
                    _ = recv_resp(sock)
                    raise AssertionError("unexpected watch event after removeWatches")
                except socket.timeout:
                    pass
                finally:
                    sock.settimeout(2)

                # remove watch again: no watcher exists -> ZNOWATCHER (-316)
                send_req(sock, 33, 18, pack_str("/a") + struct.pack(">i", 1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 33 and err == -316 and body == b""

                # invalid watcher type -> ZBADARGUMENTS (-8)
                send_req(sock, 34, 18, pack_str("/a") + struct.pack(">i", 9))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 34 and err == -8 and body == b""

                # register watch again for following data-change assertion
                send_req(sock, 35, 4, pack_str("/a") + b"\x01")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 35 and err == 0
                v, _ = unpack_str(body)
                assert v == "hello_watch_removed"

                # set /a
                send_req(sock, 4, 5, pack_str("/a") + pack_str("world") + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 4 and err == 0
                assert len(body) == 68
                sts, _ = unpack_stat(body, 0)
                assert sts["version"] >= 1
                assert sts["dataLength"] == 5
                assert sts["mzxid"] >= stg["mzxid"]
                _xid, _zxid, event_type, state, path = recv_watch(sock)
                assert event_type == 3  # NodeDataChanged
                assert state == 3  # SyncConnected
                assert path == "/a"

                send_req(sock, 48, 5, pack_str("/a") + pack_str(too_big) + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 48 and err == -8 and body == b""

                # set /a with bad version -> ZBADVERSION (-103)
                send_req(sock, 12, 5, pack_str("/a") + pack_str("boom") + struct.pack(">i", 99))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 12 and err == -103 and body == b""

                # list /
                send_req(sock, 5, 8, pack_str("/") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 5 and err == 0
                (cnt,) = struct.unpack_from(">i", body, 0)
                names = []
                o = 4
                for _ in range(cnt):
                    n, o = unpack_str(body, o)
                    names.append(n)
                assert "a" in names
                assert "a2" in names

                # list-with-stat /
                send_req(sock, 501, 12, pack_str("/") + b"\x00" + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 501 and err == 0
                (cnt2,) = struct.unpack_from(">i", body, 0)
                o2 = 4
                names2 = []
                for _ in range(cnt2):
                    n, o2 = unpack_str(body, o2)
                    names2.append(n)
                assert "a" in names2 and "a2" in names2
                stl, _ = unpack_stat(body, o2)
                assert stl["numChildren"] >= 2
                assert stl["cversion"] >= 2

                # create persistent /p and ephemeral /e
                send_req(sock, 15, 1, pack_str("/p") + pack_str("p") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 15 and err == 0
                send_req(sock, 16, 1, pack_str("/e") + pack_str("e") + struct.pack(">i", 0) + struct.pack(">i", 1))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 16 and err == 0

                # create/delete container strict semantics
                send_req(sock, 33, 19, pack_str("/c1") + pack_str("cv") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 33 and err == 0
                created_c, _ = unpack_str(body)
                assert created_c == "/c1"
                send_req(sock, 341, 19, pack_str("/c_bad") + pack_str("cv") + struct.pack(">i", 0) + struct.pack(">i", 1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 341 and err == -8 and body == b""
                send_req(sock, 34, 20, pack_str("/c1"))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 34 and err == 0 and body == b""
                send_req(sock, 342, 20, pack_str("/p"))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 342 and err == -111 and body == b""

                # persistent addWatch mode=0
                send_req(sock, 343, 1, pack_str("/pw") + pack_str("v0") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 343 and err == 0
                send_req(sock, 344, 106, pack_str("/pw") + struct.pack(">i", 0))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 344 and err == 0 and body == b""
                send_req(sock, 3441, 106, pack_str("/pw") + struct.pack(">i", 9))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 3441 and err == -8 and body == b""
                send_req(sock, 345, 5, pack_str("/pw") + pack_str("v1") + struct.pack(">i", -1))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 345 and err == 0
                _xid, _zxid, event_type, state, path = recv_watch(sock)
                assert event_type == 3 and state == 3 and path == "/pw"
                send_req(sock, 346, 5, pack_str("/pw") + pack_str("v2") + struct.pack(">i", -1))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 346 and err == 0
                _xid, _zxid, event_type, state, path = recv_watch(sock)
                assert event_type == 3 and state == 3 and path == "/pw"
                send_req(sock, 347, 18, pack_str("/pw") + struct.pack(">i", 1))
                xid, _zxid, err, body, _watches = recv_resp_skip_watches(sock)
                assert xid == 347 and err == 0 and body == b""
                send_req(sock, 348, 5, pack_str("/pw") + pack_str("v3") + struct.pack(">i", -1))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 348 and err == 0
                assert_no_watch_event(sock, 0.25)

                # persistent recursive addWatch mode=1
                send_req(sock, 349, 1, pack_str("/rw") + pack_str("rv") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 349 and err == 0
                send_req(sock, 350, 106, pack_str("/rw") + struct.pack(">i", 1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 350 and err == 0 and body == b""
                send_req(sock, 351, 1, pack_str("/rw/c") + pack_str("c0") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 351 and err == 0
                seen_create_watch = False
                for _ in range(3):
                    _xid, _zxid, event_type, state, path = recv_watch(sock)
                    if state == 3 and event_type in (1, 4) and path in ("/rw", "/rw/c"):
                        seen_create_watch = True
                        break
                assert seen_create_watch
                send_req(sock, 352, 5, pack_str("/rw/c") + pack_str("c1") + struct.pack(">i", -1))
                xid, _zxid, err, _, _watches = recv_resp_skip_watches(sock)
                assert xid == 352 and err == 0
                seen_set_watch = False
                for _ in range(3):
                    _xid, _zxid, event_type, state, path = recv_watch(sock)
                    if event_type == 3 and state == 3 and path == "/rw/c":
                        seen_set_watch = True
                        break
                assert seen_set_watch
                send_req(sock, 353, 2, pack_str("/rw/c") + struct.pack(">i", -1))
                xid, _zxid, err, _, _watches = recv_resp_skip_watches(sock)
                assert xid == 353 and err == 0
                seen_del_watch = False
                for _ in range(3):
                    _xid, _zxid, event_type, state, path = recv_watch(sock)
                    if state == 3 and event_type in (2, 4) and path in ("/rw", "/rw/c"):
                        seen_del_watch = True
                        break
                assert seen_del_watch
                send_req(sock, 354, 18, pack_str("/rw") + struct.pack(">i", 1))
                xid, _zxid, err, body, _watches = recv_resp_skip_watches(sock)
                assert xid == 354 and err == 0 and body == b""
                send_req(sock, 355, 1, pack_str("/rw/c2") + pack_str("c2") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _, _watches = recv_resp_skip_watches(sock)
                assert xid == 355 and err == 0
                assert_no_watch_event(sock, 0.25)

                # filtered list: persistent only
                send_req(sock, 17, 500, pack_str("/") + b"\x00" + bytes([1]))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 17 and err == 0
                cnt = struct.unpack_from(">i", body, 0)[0]
                names = []
                o = 4
                for _ in range(cnt):
                    n, o = unpack_str(body, o)
                    names.append(n)
                assert "p" in names
                assert "e" not in names

                # filtered list: ephemeral only
                send_req(sock, 18, 500, pack_str("/") + b"\x00" + bytes([2]))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 18 and err == 0
                cnt = struct.unpack_from(">i", body, 0)[0]
                names = []
                o = 4
                for _ in range(cnt):
                    n, o = unpack_str(body, o)
                    names.append(n)
                assert "e" in names
                assert "p" not in names

                # check-not-exists: /missing -> ZOK
                send_req(sock, 19, 501, pack_str("/missing") + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 19 and err == 0 and body == b""
                # check-not-exists: /a -> ZNODEEXISTS
                send_req(sock, 20, 501, pack_str("/a") + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 20 and err == -110 and body == b""

                # reconfig minimal compatibility path
                reconfig_body = pack_str("server.2=127.0.0.1:2888:3888:participant;127.0.0.1:2182") + pack_str("") + pack_str("") + struct.pack(">q", -1)
                send_req(sock, 24, 16, reconfig_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 24 and err == 0
                cfg, off = unpack_str(body, 0)
                assert "server.2=127.0.0.1:2888:3888:participant;127.0.0.1:2182" in cfg
                assert len(body[off:]) == 68

                # multi success: create + set + check
                m_body = b"".join(
                    [
                        pack_multi_sub(1, pack_str("/m") + pack_str("v1") + struct.pack(">i", 0) + struct.pack(">i", 0)),
                        pack_multi_sub(5, pack_str("/m") + pack_str("v2") + struct.pack(">i", -1)),
                        pack_multi_sub(13, pack_str("/m") + struct.pack(">i", 1)),
                        pack_multi_end(),
                    ]
                )
                send_req(sock, 7, 14, m_body)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 7 and err == 0

                # parse multi response headers
                off = 0
                # create ok
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == 1 and done is False and suberr == 0
                off += 9
                created, off = unpack_str(body, off)
                assert created == "/m"
                # set ok
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == 5 and done is False and suberr == 0
                off += 9
                off += 68  # stat
                # check ok
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == 13 and done is False and suberr == 0
                off += 9
                # footer
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == -1 and done is True and suberr == -1

                # register watch on /m then mutate via multi set, should receive watch event
                send_req(sock, 25, 4, pack_str("/m") + b"\x01")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 25 and err == 0
                send_req(
                    sock,
                    26,
                    14,
                    b"".join(
                        [
                            pack_multi_sub(5, pack_str("/m") + pack_str("v3") + struct.pack(">i", -1)),
                            pack_multi_end(),
                        ]
                    ),
                )
                xid, _zxid, err, _ = recv_resp(sock)
                assert xid == 26 and err == 0
                _xid, _zxid, event_type, state, path = recv_watch(sock)
                assert event_type == 3 and state == 3 and path == "/m"

                # create /dup once
                create_dup = pack_str("/dup") + pack_str("x") + struct.pack(">i", 0) + struct.pack(">i", 0)
                send_req(sock, 8, 1, create_dup)
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 8 and err == 0

                # multi failure: create /dup (ZNODEEXISTS), then set /m (should be runtime inconsistency)
                m_fail = b"".join(
                    [
                        pack_multi_sub(1, pack_str("/dup") + pack_str("x") + struct.pack(">i", 0) + struct.pack(">i", 0)),
                        pack_multi_sub(5, pack_str("/m") + pack_str("nope") + struct.pack(">i", -1)),
                        pack_multi_end(),
                    ]
                )
                send_req(sock, 9, 14, m_fail)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 9 and err == -110  # ZNODEEXISTS

                off = 0
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == -1 and done is False and suberr == -110
                off += 9
                (dup_err,) = struct.unpack_from(">i", body, off)
                assert dup_err == -110
                off += 4
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == -1 and done is False and suberr == -2  # ZRUNTIMEINCONSISTENCY
                off += 9
                (rt_err,) = struct.unpack_from(">i", body, off)
                assert rt_err == -2
                off += 4
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == -1 and done is True and suberr == -1

                # strict multi-write atomicity: previous successful writes in this multi must be rolled back.
                send_req(sock, 910, 4, pack_str("/m") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 910 and err == 0
                current, _ = unpack_str(body)
                assert current == "v3", f"multi rollback failed, current value is {current!r}"

                # multi-read path works
                m_read = b"".join(
                    [
                        pack_multi_sub(3, pack_str("/a") + b"\x00"),
                        pack_multi_sub(4, pack_str("/a") + b"\x00"),
                        pack_multi_end(),
                    ]
                )
                send_req(sock, 21, 22, m_read)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 21 and err == 0

                # multi-read should reject write ops
                m_read_bad = b"".join(
                    [
                        pack_multi_sub(1, pack_str("/mrw") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 0)),
                        pack_multi_end(),
                    ]
                )
                send_req(sock, 22, 22, m_read_bad)
                xid, _zxid, err, _body = recv_resp(sock)
                assert xid == 22 and err == -8  # ZBADARGUMENTS

                # multi-read should accept read-only check/checkNotExists/sync sub-ops
                m_read_extended = b"".join(
                    [
                        pack_multi_sub(13, pack_str("/a") + struct.pack(">i", -1)),
                        pack_multi_sub(501, pack_str("/missing_mr") + struct.pack(">i", -1)),
                        pack_multi_sub(9, pack_str("/a")),
                        pack_multi_end(),
                    ]
                )
                send_req(sock, 23, 22, m_read_extended)
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 23 and err == 0
                off = 0
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == 13 and done is False and suberr == 0
                off += 9
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == 501 and done is False and suberr == 0
                off += 9
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == 9 and done is False and suberr == 0
                off += 9
                synced_path, off = unpack_str(body, off)
                assert synced_path == "/a"
                op, done, suberr = struct.unpack_from(">i?i", body, off)
                assert op == -1 and done is True and suberr == -1

                # remove /a
                send_req(sock, 6, 2, pack_str("/a") + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 6 and err == 0 and body == b""

                # remove /a again -> ZNONODE (-101)
                send_req(sock, 13, 2, pack_str("/a") + struct.pack(">i", -1))
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 13 and err == -101 and body == b""

                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                sock.sendall(struct.pack(">i", len(close_req)) + close_req)
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in crud test")


def run_multi_session(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(binary, port, ready, backend, env, once=False)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock1, socket.create_connection(("127.0.0.1", port), timeout=2) as sock2:
                sid1 = do_handshake(sock1)
                sid2 = do_handshake(sock2)
                assert sid2 > sid1

                # exists watch on a missing node should trigger on create
                send_req(sock1, 29, 3, pack_str("/wnew") + b"\x01")
                xid, _zxid, err, body = recv_resp(sock1)
                assert xid == 29 and err == -101 and body == b""
                send_req(sock2, 30, 1, pack_str("/wnew") + pack_str("x") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock2)
                assert xid == 30 and err == 0
                _xid, _zxid, event_type, state, path = recv_watch(sock1)
                assert event_type == 1 and state == 3 and path == "/wnew"

                # child watch on root should trigger when child list changes
                send_req(sock1, 301, 8, pack_str("/") + b"\x01")
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 301 and err == 0
                send_req(sock2, 302, 1, pack_str("/wch") + pack_str("y") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock2)
                assert xid == 302 and err == 0
                _xid, _zxid, event_type, state, path = recv_watch(sock1)
                assert event_type == 4 and state == 3 and path == "/"

                # create node and register data watch from session-1
                create_target = pack_str("/watch_target") + pack_str("v1") + struct.pack(">i", 0) + struct.pack(">i", 0)
                send_req(sock1, 310, 1, create_target)
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 310 and err == 0
                send_req(sock1, 311, 4, pack_str("/watch_target") + b"\x01")
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 311 and err == 0

                # mutate from session-2, watch event should arrive on session-1
                send_req(sock2, 312, 5, pack_str("/watch_target") + pack_str("v2") + struct.pack(">i", -1))
                xid, _zxid, err, _ = recv_resp(sock2)
                assert xid == 312 and err == 0
                _xid, _zxid, event_type, state, path = recv_watch(sock1)
                assert event_type == 3 and state == 3 and path == "/watch_target"

                # register watch via multi-read(get, watch=1), mutate from session-2
                m_watch = b"".join(
                    [
                        pack_multi_sub(4, pack_str("/watch_target") + b"\x01"),
                        pack_multi_end(),
                    ]
                )
                send_req(sock1, 315, 22, m_watch)
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 315 and err == 0
                send_req(sock2, 316, 5, pack_str("/watch_target") + pack_str("v3") + struct.pack(">i", -1))
                xid, _zxid, err, _ = recv_resp(sock2)
                assert xid == 316 and err == 0
                _xid, _zxid, event_type, state, path = recv_watch(sock1)
                assert event_type == 3 and state == 3 and path == "/watch_target"

                # register child watch via multi-read(simpleList, watch=1), mutate child set from session-2
                m_child_watch = b"".join(
                    [
                        pack_multi_sub(8, pack_str("/") + b"\x01"),
                        pack_multi_end(),
                    ]
                )
                send_req(sock1, 317, 22, m_child_watch)
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 317 and err == 0
                send_req(sock2, 318, 1, pack_str("/wchild2") + pack_str("z") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock2)
                assert xid == 318 and err == 0
                _xid, _zxid, event_type, state, path = recv_watch(sock1)
                assert event_type == 4 and state == 3 and path == "/"

                # get-watch on missing node must not be registered.
                send_req(sock1, 319, 4, pack_str("/missing_watch_get") + b"\x01")
                xid, _zxid, err, body = recv_resp(sock1)
                assert xid == 319 and err == -101 and body == b""
                send_req(sock2, 320, 1, pack_str("/missing_watch_get") + pack_str("mv") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock2)
                assert xid == 320 and err == 0
                assert_no_watch_event(sock1)

                # multi-read(get, watch=1) on missing node must not be registered either.
                m_missing_get_watch = b"".join(
                    [
                        pack_multi_sub(4, pack_str("/missing_watch_get_mr") + b"\x01"),
                        pack_multi_end(),
                    ]
                )
                send_req(sock1, 321, 22, m_missing_get_watch)
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 321 and err == -101
                send_req(sock2, 322, 1, pack_str("/missing_watch_get_mr") + pack_str("mv2") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zxid, err, _ = recv_resp(sock2)
                assert xid == 322 and err == 0
                assert_no_watch_event(sock1)

                # create ephemeral node bound to session-1 then close session-1
                create_ephemeral = pack_str("/ephem") + pack_str("v") + struct.pack(">i", 0) + struct.pack(">i", 1)
                send_req(sock1, 313, 1, create_ephemeral)
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 313 and err == 0

                # create ephemeral with digest ACL to ensure ACL metadata is also purged on session close
                send_req(sock1, 323, 100, struct.pack(">i", 0) + pack_str("digest") + pack_str("ephem:pw"))
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 323 and err == 0
                did = digest_acl_id("ephem", "pw")
                acl_digest = struct.pack(">i", 1) + struct.pack(">i", 1) + pack_str("digest") + pack_str(did)
                send_req(sock1, 324, 1, pack_str("/ephem_acl") + pack_str("v") + acl_digest + struct.pack(">i", 1))
                xid, _zxid, err, _ = recv_resp(sock1)
                assert xid == 324 and err == 0
                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                sock1.sendall(struct.pack(">i", len(close_req)) + close_req)

                # /ephem cleanup is async to close handling, wait until observer session sees removal.
                start = time.time()
                probe = 0
                while True:
                    xid_probe = 314 + probe
                    probe += 1
                    send_req(sock2, xid_probe, 3, pack_str("/ephem") + b"\x00")
                    xid, _zxid, err, body = recv_resp(sock2)
                    assert xid == xid_probe
                    if err == -101 and body == b"":
                        break
                    if time.time() - start > 8.0:
                        raise AssertionError(f"ephemeral cleanup timeout: err={err}")
                    time.sleep(0.05)

                # stale ACL metadata on deleted ephemeral nodes can incorrectly turn ZNONODE into ZNOAUTH.
                start_acl = time.time()
                acl_probe = 0
                while True:
                    xid_probe = 325 + acl_probe
                    acl_probe += 1
                    send_req(sock2, xid_probe, 3, pack_str("/ephem_acl") + b"\x00")
                    xid, _zxid, err, body = recv_resp(sock2)
                    assert xid == xid_probe
                    if err == -101 and body == b"":
                        break
                    if time.time() - start_acl > 8.0:
                        raise AssertionError(f"ephemeral ACL cleanup timeout: err={err}")
                    time.sleep(0.05)

                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                sock2.sendall(struct.pack(">i", len(close_req)) + close_req)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run_fail_injection(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        # Inject failure for op=4(get)
        proc = start_server(binary, port, ready, backend, env, once=True, fail_op=4)
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                _sid = do_handshake(sock)
                send_req(sock, 500, 4, pack_str("/any") + b"\x00")
                xid, _zxid, err, body = recv_resp(sock)
                assert xid == 500 and err == -1 and body == b""
                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                sock.sendall(struct.pack(">i", len(close_req)) + close_req)
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in fail injection test")


def run_session_expiry(binary: str, port: int, backend: str, env: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = start_server(
            binary,
            port,
            ready,
            backend,
            env,
            once=True,
            extra_args=[
                "--session-timeout-ms", "120",
                "--min-session-timeout-ms", "1",
                "--max-session-timeout-ms", "1000",
            ],
        )
        try:
            wait_ready(ready)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                _sid, negotiated = do_handshake_with_timeout(sock, 120)
                assert negotiated == 120
                time.sleep(0.25)
                send_req(sock, 700, 3, pack_str("/") + b"\x00")
                sock.settimeout(1.0)
                try:
                    xid, _zxid, err, _body = recv_resp(sock)
                    assert xid == 700 and err == -112
                except RuntimeError:
                    pass
        finally:
            rc = proc.wait(timeout=5)
            if rc != 0:
                raise RuntimeError(f"server exited with code {rc} in session-expiry test")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--base-port", type=int, default=0)
    parser.add_argument("--backend", default="memory", choices=["memory", "fdb"])
    parser.add_argument("--cluster-file", default="")
    parser.add_argument("--lib-dir", default="")
    args = parser.parse_args()

    env = server_env(args.cluster_file, args.lib_dir)
    if args.backend == "fdb" and (not args.cluster_file or not cluster_reachable(args.cluster_file)):
        cf = args.cluster_file if args.cluster_file else "<empty>"
        print(f"SKIP: FoundationDB cluster unreachable: {cf}")
        return 0

    if args.base_port > 0:
        ports = {
            "ruok": args.base_port,
            "mntr": args.base_port + 10,
            "stat": args.base_port + 11,
            "setw": args.base_port + 40,
            "session_id": args.base_port + 41,
            "reconnect": args.base_port + 42,
            "auth_failover_resume": args.base_port + 43,
            "ext4lw": args.base_port + 12,
            "sid_hex_4lw": args.base_port + 44,
            "handshake": args.base_port + 1,
            "handshake_ro": args.base_port + 13,
            "handshake_clamp": args.base_port + 14,
            "handshake_v10": args.base_port + 15,
            "readonly_mode": args.base_port + 16,
            "follower_mode": args.base_port + 17,
            "handshake_reject": args.base_port + 18,
            "role_switch": args.base_port + 19,
            "role_switch_repl": args.base_port + 22,
            "lease_expiry": args.base_port + 20,
            "term_log": args.base_port + 21,
            "peer_awareness": args.base_port + 30,
            "peer_replication": args.base_port + 32,
            "rplg_delta_error": args.base_port + 33,
            "failover_recovery": args.base_port + 34,
            "write_quorum": args.base_port + 35,
            "reconfig_peers": args.base_port + 38,
            "auto_election": args.base_port + 36,
            "dual_leader_converge": args.base_port + 37,
            "crud": args.base_port + 2,
            "multi": args.base_port + 3,
            "fail": args.base_port + 4,
            "expiry": args.base_port + 5,
        }
    else:
        ports = {
            "ruok": find_free_port(),
            "mntr": find_free_port(),
            "stat": find_free_port(),
            "setw": find_free_port(),
            "session_id": find_free_port(),
            "reconnect": find_free_port(),
            "auth_failover_resume": find_free_port(),
            "ext4lw": find_free_port(),
            "sid_hex_4lw": find_free_port(),
            "handshake": find_free_port(),
            "handshake_ro": find_free_port(),
            "handshake_clamp": find_free_port(),
            "handshake_v10": find_free_port(),
            "readonly_mode": find_free_port(),
            "follower_mode": find_free_port(),
            "handshake_reject": find_free_port(),
            "role_switch": find_free_port(),
            "role_switch_repl": find_free_port(),
            "lease_expiry": find_free_port(),
            "term_log": find_free_port(),
            "peer_awareness": find_free_port(),
            "peer_replication": find_free_port(),
            "rplg_delta_error": find_free_port(),
            "failover_recovery": find_free_port(),
            "write_quorum": find_free_port(),
            "reconfig_peers": find_free_port(),
            "auto_election": find_free_port(),
            "dual_leader_converge": find_free_port(),
            "crud": find_free_port(),
            "multi": find_free_port(),
            "fail": find_free_port(),
            "expiry": find_free_port(),
        }

    def fresh_env(scope: str) -> dict:
        scoped = server_env(args.cluster_file, args.lib_dir)
        base = scoped.get("FDBKEEPER_KEY_PREFIX", "fdbkeeper-service/test/")
        scoped["FDBKEEPER_KEY_PREFIX"] = f"{base.rstrip('/')}/{scope}/"
        return scoped

    run_ruok(args.binary, ports["ruok"], args.backend, fresh_env("ruok"))
    run_mntr_and_stat(args.binary, ports["mntr"], ports["stat"], args.backend, fresh_env("mntr_stat"))
    run_set_watches(args.binary, ports["setw"], args.backend, fresh_env("setw"))
    run_internal_session_id(args.binary, ports["session_id"], args.backend, fresh_env("session_id"))
    run_session_reconnect(args.binary, ports["reconnect"], args.backend, fresh_env("reconnect"))
    run_session_auth_failover_resume(args.binary, ports["auth_failover_resume"], args.backend, fresh_env("auth_failover_resume"))
    run_extended_4lw(args.binary, ports["ext4lw"], args.backend, fresh_env("ext4lw"))
    run_4lw_session_id_hex_format(args.binary, ports["sid_hex_4lw"], args.backend, fresh_env("sid_hex_4lw"))
    run_handshake_ping_and_close(args.binary, ports["handshake"], args.backend, fresh_env("handshake"))
    run_handshake_readonly(args.binary, ports["handshake_ro"], args.backend, fresh_env("handshake_ro"))
    run_handshake_timeout_clamp(args.binary, ports["handshake_clamp"], args.backend, fresh_env("handshake_clamp"))
    run_handshake_proto_v10(args.binary, ports["handshake_v10"], args.backend, fresh_env("handshake_v10"))
    run_readonly_mode(args.binary, ports["readonly_mode"], args.backend, fresh_env("readonly_mode"))
    run_follower_mode(args.binary, ports["follower_mode"], args.backend, fresh_env("follower_mode"))
    run_handshake_reject(args.binary, ports["handshake_reject"], args.backend, fresh_env("handshake_reject"))
    run_role_switch_4lw(args.binary, ports["role_switch"], args.backend, fresh_env("role_switch"))
    run_role_switch_replication_state(args.binary, ports["role_switch_repl"], args.backend, fresh_env("role_switch_repl"))
    run_leader_lease_expiry(args.binary, ports["lease_expiry"], args.backend, fresh_env("lease_expiry"))
    run_term_and_log_progress(args.binary, ports["term_log"], args.backend, fresh_env("term_log"))
    run_peer_awareness(args.binary, ports["peer_awareness"], args.backend, fresh_env("peer_awareness"))
    run_peer_replication_progress(args.binary, ports["peer_replication"], args.backend, fresh_env("peer_replication"))
    run_rplg_delta_error_ack(args.binary, ports["rplg_delta_error"], args.backend, fresh_env("rplg_delta_error"))
    run_failover_replication_recovery(args.binary, ports["failover_recovery"], args.backend, fresh_env("failover_recovery"))
    run_write_quorum_gate(args.binary, ports["write_quorum"], args.backend, fresh_env("write_quorum"))
    run_reconfig_updates_peer_membership(args.binary, ports["reconfig_peers"], args.backend, fresh_env("reconfig_peers"))
    run_auto_election_failover(args.binary, ports["auto_election"], args.backend, fresh_env("auto_election"))
    run_forced_dual_leader_convergence(args.binary, ports["dual_leader_converge"], args.backend, fresh_env("dual_leader_converge"))
    run_crud(args.binary, ports["crud"], args.backend, fresh_env("crud"))
    run_multi_session(args.binary, ports["multi"], args.backend, fresh_env("multi"))
    run_fail_injection(args.binary, ports["fail"], args.backend, fresh_env("fail"))
    run_session_expiry(args.binary, ports["expiry"], args.backend, fresh_env("expiry"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
