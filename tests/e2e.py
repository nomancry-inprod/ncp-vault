"""End-to-end checks against a built vault binary: python tests/e2e.py <path-to-binary>

Each case is a way the vault once became unopenable or stored a cut-off secret.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BIN = str(Path(sys.argv[1]).resolve())
TOKEN = "e2e-token"
PASS = ["--master-pass", "e2e-pass"]


def cli(directory, *args):
    p = subprocess.run([BIN, *args, "--dir", str(directory), *PASS], capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout.strip()


def put(directory, name, value):
    return cli(directory, "exec", "--q", f"PUT default {name} {value}")


def frames(directory):
    code, out = cli(directory, "verify")
    assert code == 0, out
    return json.loads(out)


class Server:
    def __init__(self, directory, start_timeout=10):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(
            [BIN, "serve", "--dir", str(directory), "--port", str(self.port), "--auth-token", TOKEN, *PASS],
            stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + start_timeout
        while True:
            try:
                if self.request(b"GET /health HTTP/1.1\r\n\r\n")[0] == 200:
                    return
            except OSError:
                pass
            if self.proc.poll() is not None or time.monotonic() > deadline:
                self.proc.kill()
                self.proc.wait()
                self.log.seek(0)
                raise AssertionError(f"server did not start: {self.log.read()!r}")
            time.sleep(0.1)

    def request(self, *parts, half_close=False):
        """Sends each part as its own segment and returns (status, body)."""
        with socket.create_connection(("127.0.0.1", self.port), 5) as s:
            s.settimeout(20)
            for i, part in enumerate(parts):
                if i:
                    time.sleep(0.3)
                s.sendall(part)
            if half_close:
                s.shutdown(socket.SHUT_WR)
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        return int(head.split()[1]), body

    def call(self, method, path, body=None, length_header="Content-Length", split=None, **kw):
        head = f"{method} {path} HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n"
        if body is not None:
            head += f"{length_header}: {len(body)}\r\n"
        raw = head.encode() + b"\r\n"
        parts = [raw + (body or b"")] if split is None else [raw + body[:split], body[split:]]
        return self.request(*[p for p in parts if p], **kw)

    def lease(self, name):
        status, body = self.call("POST", f"/v1/leases/{name}")
        return json.loads(body)["value"] if status == 200 else None

    def kill(self):
        self.proc.kill()
        self.proc.wait()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.kill()


def test_bad_name_does_not_break_vault(d):
    assert put(d, "ok", "v1")[0] == 0
    assert put(d, "a|b", "v2")[0] == 1
    with Server(d) as s:
        assert s.call("PUT", "/v1/secrets/c|d", b"v3")[0] == 400
        assert s.call("PUT", "/v1/secrets/fine", b"v4")[0] == 200
    assert frames(d)["frames"] == 2


def test_torn_tail_is_repaired(d):
    assert put(d, "ok", "v1")[0] == 0
    with open(d / "wal.veil", "ab") as f:
        f.write(b"2|17|PU")
    assert frames(d) == {"ok": True, "frames": 1, "torn_tail": True}
    assert put(d, "next", "v2")[0] == 0
    assert frames(d) == {"ok": True, "frames": 2, "torn_tail": False}


def test_cli_cannot_write_while_serving(d):
    with Server(d) as s:
        assert s.call("PUT", "/v1/secrets/one", b"v1")[0] == 200
        code, out = put(d, "two", "v2")
        assert code == 1 and "in use" in out, out
        assert cli(d, "exec", "--q", "STATS")[0] == 0
        assert s.call("PUT", "/v1/secrets/three", b"v3")[0] == 200
        assert json.loads(s.call("GET", "/v1/verify")[1])["ok"]
    assert frames(d)["frames"] == 2


def test_parallel_cli_writes_stay_consistent(d):
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda i: put(d, f"k{i}", "v")[0], range(16)))
    assert codes.count(0) > 0
    assert frames(d)["frames"] == codes.count(0)


def test_body_is_stored_whole_or_not_at_all(d):
    with Server(d) as s:
        assert s.call("PUT", "/v1/secrets/split", b"first-second", split=6)[0] == 200
        assert s.lease("split") == "first-second"
        assert s.call("PUT", "/v1/secrets/lower", b"first-second", split=6, length_header="content-length")[0] == 200
        assert s.lease("lower") == "first-second"
        large = b"x" * 60000
        assert s.call("PUT", "/v1/secrets/large", large)[0] == 200
        assert s.lease("large") == large.decode()

        head = f"PUT /v1/secrets/cut HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n".encode()
        assert s.request(head + b"Content-Length: 12\r\n\r\nfirst-", half_close=True)[0] == 400
        assert s.request(head + b"Content-Length: 12\r\n\r\nfirst-")[0] == 408
        assert s.request(head + b"\r\n")[0] == 411
        assert s.request(head + b"Content-Length: 70000\r\n\r\n")[0] == 413
        assert s.lease("cut") is None


def test_restart_after_crash_waits_for_stale_lock(d):
    with Server(d) as s:
        assert s.call("PUT", "/v1/secrets/one", b"v1")[0] == 200
    with Server(d, start_timeout=30) as s:
        assert s.lease("one") == "v1"


def test_sigterm_releases_lock(d):
    if os.name == "nt":
        return  # Popen cannot deliver a catchable stop signal to one Windows child.
    with Server(d) as s:
        s.proc.send_signal(signal.SIGTERM)
        assert s.proc.wait(5) == 0
    assert not list(d.glob("writer.*.lock"))
    with Server(d, start_timeout=5):
        pass


def main():
    tests = [(n, f) for n, f in globals().items() if n.startswith("test_")]
    failed = 0
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
        for name, fn in tests:
            directory = Path(root) / name
            directory.mkdir()
            start = time.monotonic()
            try:
                fn(directory)
                result = "PASS"
            except Exception as e:
                failed += 1
                result = f"FAIL {type(e).__name__}: {e}"
            print(f"[{result}] {name} ({time.monotonic() - start:.1f}s)", flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
