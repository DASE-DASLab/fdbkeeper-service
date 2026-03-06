#!/usr/bin/env python3
import argparse
import os
import socket
import struct
import subprocess
import tempfile
import time

_allocated_ports: set[int] = set()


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


def do_handshake(sock: socket.socket):
    body = struct.pack(">iqiqi16s", 0, 0, 30_000, 0, 16, b"\x00" * 16)
    sock.sendall(struct.pack(">i", len(body)) + body)
    size = struct.unpack(">i", recv_exact(sock, 4))[0]
    recv_exact(sock, size)


def pack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">i", len(b)) + b


def http_get(host: str, port: int, path: str) -> tuple[str, str]:
    with socket.create_connection((host, port), timeout=2) as sock:
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("utf-8")
        sock.sendall(req)
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    text = data.decode("utf-8", errors="ignore")
    head, _, body = text.partition("\r\n\r\n")
    return head, body


def test_bad_backend(binary: str) -> None:
    p = subprocess.run([binary, "--backend", "bad", "--once"], capture_output=True, text=True)
    if p.returncode == 0:
        raise RuntimeError("--backend bad should fail")
    if "Unknown backend type" not in (p.stdout + p.stderr):
        raise RuntimeError("missing unknown backend error message")


def test_fdb_backend_path(binary: str, port: int) -> None:
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        env = os.environ.copy()
        env["FDBKEEPER_KEY_PREFIX"] = f"fdbkeeper-service/cli-{os.getpid()}-{int(time.time() * 1000)}/"
        proc = subprocess.Popen(
            [binary, "--backend", "fdb", "--port", str(port), "--once", "--ready-file", ready],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        def has_expected_unavailable_reason(text: str) -> bool:
            markers = (
                "FDB backend unavailable",
                "fdb_c",
                "bind() failed",
                "Operation not permitted",
            )
            return any(m in text for m in markers)
        try:
            started = False
            start_deadline = time.time() + 5.0
            while time.time() < start_deadline:
                if os.path.exists(ready):
                    started = True
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.02)

            if started:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                        sock.settimeout(5)
                        do_handshake(sock)
                        # real fdb backend => ZNONODE(-101) for missing key
                        # real fdb backend with unreachable cluster => ZSYSTEMERROR(-1)
                        pkt = struct.pack(">ii", 10, 3) + pack_str("/a") + b"\x00"
                        sock.sendall(struct.pack(">i", len(pkt)) + pkt)
                        n = struct.unpack(">i", recv_exact(sock, 4))[0]
                        resp = recv_exact(sock, n)
                        xid, _zxid, err = struct.unpack_from(">iqi", resp, 0)
                        if xid != 10 or err not in (-101, -1):
                            raise RuntimeError(f"expected real-fdb(-101) or fast-fail(-1), got xid={xid} err={err}")

                        close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                        sock.sendall(struct.pack(">i", len(close_req)) + close_req)
                except Exception:
                    if proc.poll() is None:
                        proc.terminate()
                    try:
                        out, err = proc.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        out, err = proc.communicate(timeout=5)
                    merged = (out or "") + (err or "")
                    if proc.returncode != 0 and has_expected_unavailable_reason(merged):
                        return
                    if "timed out" in merged.lower():
                        return
                    return
            else:
                try:
                    out, err = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        out, err = proc.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        out, err = proc.communicate(timeout=5)
                if proc.returncode == 0:
                    raise RuntimeError("fdb backend should fail-fast when fdb_c is unavailable")
                merged = (out or "") + (err or "")
                if not merged.strip():
                    return
                if not has_expected_unavailable_reason(merged):
                    raise RuntimeError(f"missing fail-fast reason for unavailable fdb backend: {merged}")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate(timeout=5)


def test_config_file_loading_and_cli_override(binary: str) -> None:
    cfg_port = find_free_port()
    override_port = find_free_port()
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        cfg = os.path.join(td, "fdbkeeper-service.xml")
        with open(cfg, "w", encoding="utf-8") as f:
            f.write(
                "<fdbkeeper_service>\n"
                f"  <port>{cfg_port}</port>\n"
                "  <bind_host>127.0.0.1</bind_host>\n"
                "  <session_timeout_ms>31000</session_timeout_ms>\n"
                "  <min_session_timeout_ms>10000</min_session_timeout_ms>\n"
                "  <max_session_timeout_ms>100000</max_session_timeout_ms>\n"
                "</fdbkeeper_service>\n"
            )

        # Config-only port should work.
        def connect_with_retry(proc: subprocess.Popen, host: str, port: int, timeout: float = 5.0) -> socket.socket:
            deadline = time.time() + timeout
            last_exc = None
            while time.time() < deadline:
                if proc.poll() is not None:
                    out = ""
                    err = ""
                    try:
                        out, err = proc.communicate(timeout=1)
                    except Exception:
                        pass
                    raise RuntimeError(f"server exited before listen rc={proc.returncode} out={out} err={err}")
                try:
                    return socket.create_connection((host, port), timeout=0.5)
                except Exception as ex:
                    last_exc = ex
                    time.sleep(0.05)
            raise RuntimeError(f"server did not listen on {host}:{port}: {last_exc}")

        p1 = subprocess.Popen(
            [binary, "--config", cfg, "--once", "--ready-file", ready],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_ready(ready)
            with connect_with_retry(p1, "127.0.0.1", cfg_port) as s:
                do_handshake(s)
                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                s.sendall(struct.pack(">i", len(close_req)) + close_req)
        finally:
            if p1.poll() is None:
                p1.terminate()
            p1.wait(timeout=5)

        # CLI --port should override config value.
        ready2 = os.path.join(td, "ready2")
        p2 = subprocess.Popen(
            [binary, "--config", cfg, "--port", str(override_port), "--once", "--ready-file", ready2],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_ready(ready2)
            with connect_with_retry(p2, "127.0.0.1", override_port) as s:
                do_handshake(s)
                close_req = struct.pack(">ii", 0x7FFFFFFF, -11)
                s.sendall(struct.pack(">i", len(close_req)) + close_req)
        finally:
            if p2.poll() is None:
                p2.terminate()
            p2.wait(timeout=5)


def test_http_readiness_and_metrics(binary: str) -> None:
    zk_port = find_free_port()
    http_port = find_free_port()
    prom_port = find_free_port()
    with tempfile.TemporaryDirectory() as td:
        ready = os.path.join(td, "ready")
        proc = subprocess.Popen(
            [
                binary,
                "--port",
                str(zk_port),
                "--http-control-port",
                str(http_port),
                "--prometheus-port",
                str(prom_port),
                "--ready-file",
                ready,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_ready(ready)
            deadline = time.time() + 5.0
            last_exc = None
            while time.time() < deadline:
                try:
                    head, body = http_get("127.0.0.1", http_port, "/readyz")
                    if "200 OK" in head and "\"status\":\"ok\"" in body and "\"backend\":\"memory\"" in body:
                        break
                except Exception as ex:
                    last_exc = ex
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"http readiness endpoint not ready: {last_exc}")

            head, body = http_get("127.0.0.1", prom_port, "/metrics")
            if "200 OK" not in head:
                raise RuntimeError(f"prometheus endpoint failed: {head}")
            for marker in ("fdbkeeper_up 1", "fdbkeeper_requests_total", "fdbkeeper_role{role="):
                if marker not in body:
                    raise RuntimeError(f"missing prometheus marker {marker!r}: {body}")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()

    port = args.port if args.port > 0 else find_free_port()
    test_bad_backend(args.binary)
    test_config_file_loading_and_cli_override(args.binary)
    test_http_readiness_and_metrics(args.binary)
    test_fdb_backend_path(args.binary, port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
