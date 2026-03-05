#!/usr/bin/env python3
import argparse
import os
import random
import socket
import struct
import subprocess
import tempfile
import time

_allocated_ports: set[int] = set()


def wait_ready(path: str, timeout: float = 10.0) -> None:
    start = time.time()
    while time.time() - start < timeout:
        if os.path.exists(path):
            return
        time.sleep(0.05)
    raise RuntimeError(f"server did not become ready: {path}")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise RuntimeError("socket closed unexpectedly")
        out += chunk
    return out


def pack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">i", len(b)) + b


def find_free_port() -> int:
    global _allocated_ports
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            p = int(s.getsockname()[1])
            if p not in _allocated_ports:
                _allocated_ports.add(p)
                return p
    except OSError:
        pass
    now = int(time.time() * 1000)
    for i in range(2048):
        candidate = 52000 + ((now + i * 131) % 10000)
        if candidate in _allocated_ports:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", candidate))
                _allocated_ports.add(candidate)
                return candidate
        except OSError:
            continue
    fallback = 55000
    _allocated_ports.add(fallback)
    return fallback


def recv_all(sock: socket.socket) -> bytes:
    out = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        out += chunk
    return out


def raft_rows(port: int) -> dict[str, str]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"raft")
        text = recv_all(s).decode("utf-8", errors="ignore")
    rows: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        rows[k.strip()] = v.strip()
    return rows


def send_req(sock: socket.socket, xid: int, op: int, body: bytes = b"") -> None:
    pkt = struct.pack(">ii", xid, op) + body
    sock.sendall(struct.pack(">i", len(pkt)) + pkt)


def recv_resp(sock: socket.socket):
    (n,) = struct.unpack(">i", recv_exact(sock, 4))
    payload = recv_exact(sock, n)
    xid, zxid, err = struct.unpack_from(">iqi", payload, 0)
    return xid, zxid, err, payload[16:]


def unpack_str(buf: bytes, off: int = 0):
    (n,) = struct.unpack_from(">i", buf, off)
    off += 4
    if n < 0:
        return "", off
    s = buf[off:off + n].decode("utf-8")
    return s, off + n


def do_handshake(sock: socket.socket) -> int:
    body = struct.pack(">iqiqi16s", 0, 0, 30_000, 0, 16, b"\x00" * 16)
    sock.sendall(struct.pack(">i", len(body)) + body)

    (size,) = struct.unpack(">i", recv_exact(sock, 4))
    payload = recv_exact(sock, size)
    _proto, _timeout_ms, session_id = struct.unpack(">iiq", payload[:16])
    return session_id


def run(binary: str, cluster_file: str, port: int, lib_dir: str | None) -> None:
    prefix = f"/it_{random.randint(100000, 999999)}"
    eph = f"{prefix}_e"
    seq_prefix = f"{prefix}_seq"

    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        env = os.environ.copy()
        env["FDB_CLUSTER_FILE"] = cluster_file
        env["FDBKEEPER_KEY_PREFIX"] = f"fdbkeeper-service/it-{os.getpid()}-{int(time.time() * 1000)}/"
        if lib_dir:
            if sys_platform_is_macos():
                env["DYLD_LIBRARY_PATH"] = f"{lib_dir}:{env.get('DYLD_LIBRARY_PATH', '')}"
            else:
                env["LD_LIBRARY_PATH"] = f"{lib_dir}:{env.get('LD_LIBRARY_PATH', '')}"

        proc = subprocess.Popen([binary, "--backend", "fdb", "--node-role", "leader", "--port", str(port), "--ready-file", ready], env=env)
        try:
            wait_ready(ready)

            with socket.create_connection(("127.0.0.1", port), timeout=5) as s1:
                sid1 = do_handshake(s1)
                if sid1 <= 0:
                    raise RuntimeError(f"invalid sid1: {sid1}")

                send_req(s1, 1, 1, pack_str(prefix) + pack_str("v1") + struct.pack(">i", 0) + struct.pack(">i", 0))
                xid, _zx, err, _ = recv_resp(s1)
                if xid != 1 or err != 0:
                    raise RuntimeError(f"create failed: xid={xid} err={err}")

                send_req(s1, 2, 4, pack_str(prefix) + b"\x00")
                xid, _zx, err, body = recv_resp(s1)
                if xid != 2 or err != 0:
                    raise RuntimeError(f"get failed: xid={xid} err={err}")
                (ln,) = struct.unpack_from(">i", body, 0)
                v = body[4:4 + ln].decode("utf-8")
                if v != "v1":
                    raise RuntimeError(f"unexpected get value: {v}")

                send_req(s1, 3, 1, pack_str(eph) + pack_str("e") + struct.pack(">i", 0) + struct.pack(">i", 1))
                xid, _zx, err, _ = recv_resp(s1)
                if xid != 3 or err != 0:
                    raise RuntimeError(f"create ephemeral failed: xid={xid} err={err}")

                send_req(s1, 31, 1, pack_str(seq_prefix) + pack_str("sv") + struct.pack(">i", 0) + struct.pack(">i", 2))
                xid, _zx, err, body = recv_resp(s1)
                if xid != 31 or err != 0:
                    raise RuntimeError(f"create sequential failed: xid={xid} err={err}")
                created_seq, _ = unpack_str(body, 0)
                if not created_seq.startswith(seq_prefix):
                    raise RuntimeError(f"sequential path prefix mismatch: {created_seq}")
                if len(created_seq) != len(seq_prefix) + 10:
                    raise RuntimeError(f"sequential suffix length mismatch: {created_seq}")

                acl_vec = struct.pack(">i", 1) + struct.pack(">i", 1) + pack_str("world") + pack_str("anyone")
                send_req(s1, 6, 7, pack_str(prefix) + acl_vec + struct.pack(">i", -1))
                xid, _zx, err, _ = recv_resp(s1)
                if xid != 6 or err != 0:
                    raise RuntimeError(f"setacl failed: xid={xid} err={err}")

                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                s1.sendall(struct.pack(">i", len(close_req)) + close_req)

            with socket.create_connection(("127.0.0.1", port), timeout=5) as s2:
                sid2 = do_handshake(s2)
                if sid2 <= sid1:
                    raise RuntimeError(f"session id did not increase: sid1={sid1}, sid2={sid2}")

                send_req(s2, 4, 3, pack_str(eph) + b"\x00")
                xid, _zx, err, _ = recv_resp(s2)
                if xid != 4 or err != -101:
                    raise RuntimeError(f"ephemeral cleanup check failed: xid={xid} err={err}")

                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                s2.sendall(struct.pack(">i", len(close_req)) + close_req)

            rows_before = raft_rows(port)
            term_before = int(rows_before.get("term", "0"))
            commit_before = int(rows_before.get("commit_index", "0"))
            if term_before < 1 or commit_before < 1:
                raise RuntimeError(f"unexpected raft state before restart: term={term_before} commit={commit_before}")

            proc.terminate()
            proc.wait(timeout=5)

            restart_port = find_free_port()
            if restart_port == port:
                restart_port = find_free_port()
            ready2 = os.path.join(td, "ready2")
            proc = subprocess.Popen([binary, "--backend", "fdb", "--node-role", "leader", "--port", str(restart_port), "--ready-file", ready2], env=env)
            wait_ready(ready2)
            rows_after = raft_rows(restart_port)
            term_after = int(rows_after.get("term", "0"))
            commit_after = int(rows_after.get("commit_index", "0"))
            if term_after < term_before or commit_after < commit_before:
                raise RuntimeError(
                    f"raft state regressed after restart: "
                    f"before(term={term_before},commit={commit_before}) "
                    f"after(term={term_after},commit={commit_after})"
                )
            with socket.create_connection(("127.0.0.1", restart_port), timeout=5) as s3:
                _sid3 = do_handshake(s3)

                send_req(s3, 7, 6, pack_str(prefix))
                xid, _zx, err, body = recv_resp(s3)
                if xid != 7 or err != 0:
                    raise RuntimeError(f"getacl after restart failed: xid={xid} err={err}")
                (cnt,) = struct.unpack_from(">i", body, 0)
                if cnt != 1:
                    raise RuntimeError(f"unexpected acl count after restart: {cnt}")
                perms = struct.unpack_from(">i", body, 4)[0]
                scheme, o = unpack_str(body, 8)
                ident, _ = unpack_str(body, o)
                if perms != 1 or scheme != "world" or ident != "anyone":
                    raise RuntimeError(f"unexpected acl after restart: perms={perms} scheme={scheme} id={ident}")

                send_req(s3, 8, 2, pack_str(prefix) + struct.pack(">i", -1))
                xid, _zx, err, _ = recv_resp(s3)
                if xid != 8 or err != 0:
                    raise RuntimeError(f"cleanup remove after restart failed: xid={xid} err={err}")

                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                s3.sendall(struct.pack(">i", len(close_req)) + close_req)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def _cluster_endpoint(cluster_file: str) -> tuple[str, int] | None:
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


def _cluster_reachable(cluster_file: str, timeout: float = 0.8) -> bool:
    ep = _cluster_endpoint(cluster_file)
    if not ep:
        return False
    host, port = ep
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def sys_platform_is_macos() -> bool:
    return os.uname().sysname == "Darwin"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--cluster-file", required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--lib-dir", default="")
    args = parser.parse_args()

    if not _cluster_reachable(args.cluster_file):
        print(f"SKIP: FoundationDB cluster unreachable: {args.cluster_file}")
        return 0

    port = args.port if args.port > 0 else find_free_port()
    run(args.binary, args.cluster_file, port, args.lib_dir or None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
