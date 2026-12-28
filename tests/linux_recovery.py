"""Linux CI: interrupt a real CLI process and impose a kernel file size limit."""
import hashlib
import os
import json
import socket
import time
import urllib.request
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DATA = hashlib.shake_256(b"Varno recovery fixture").digest(2 << 20)
SHA = hashlib.sha256(DATA).hexdigest()
BIN = Path(sys.argv[1]).resolve()
blocked = threading.Event()
release = threading.Event()
proxy_auth = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def headers_for(self, start, end):
        ranged = "Range" in self.headers
        self.send_response(206 if ranged else 200)
        if ranged:
            self.send_header("Content-Range", f"bytes {start}-{end-1}/{len(DATA)}")
        self.send_header("Content-Length", str(end - start))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", '"stable"')
        self.end_headers()

    def do_HEAD(self):
        if self.path.startswith("http://"):
            proxy_auth.append("Proxy-Authorization" in self.headers)
        self.headers_for(0, len(DATA))

    def do_GET(self):
        if self.path == "/broken":
            self.send_error(503)
            return
        if self.path == "/swap":
            (root / "swap").rename(root / "opened")
            (root / "swap").write_bytes(b"unrelated")
        start, end = 0, len(DATA)
        if "Range" in self.headers:
            start, last = map(int, self.headers["Range"].removeprefix("bytes=").split("-"))
            end = last + 1
        self.headers_for(start, end)
        try:
            if self.path == "/kill" and not release.is_set():
                self.wfile.write(DATA[:len(DATA)//2])
                blocked.set()
                release.wait(15)
                return
            self.wfile.write(DATA[start:end])
        except (BrokenPipeError, ConnectionResetError):
            pass


class Fixture(ThreadingHTTPServer):
    request_queue_size = 128


with tempfile.TemporaryDirectory() as directory, Fixture(("127.0.0.1", 0), Handler) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = Path(directory)
    base = f"http://127.0.0.1:{server.server_port}/"
    proxy = [BIN, "--no-conf", "--no-netrc", "--dry-run", "--all-proxy-user=test",
             "--all-proxy-passwd=fixture", f"--all-proxy={base}"]
    for extra in [[f"--http-proxy={base}"], []]:
        subprocess.run([*proxy, *extra, "http://fixture.invalid/test"], cwd=root,
                       check=True, timeout=10)
    assert proxy_auth == [False, True]
    cmd = [BIN, "--no-conf", "--no-netrc", "--no-proxy=*", "-m1", "--piece-length=64K",
           f"--checksum=sha-256={SHA}"]
    with subprocess.Popen(cmd + [base + "kill"], cwd=root) as child:
        try:
            assert blocked.wait(10)
            assert child.poll() is None and (root / "kill.aria2").exists()
        finally:
            child.kill()
            child.wait(timeout=5)
            release.set()

    limited = ["prlimit", "--fsize=262144", "--", *cmd, base + "limited"]
    result = subprocess.run(limited, cwd=root, timeout=15)
    assert result.returncode != 0 and (root / "limited.aria2").exists()
    assert (root / "limited").stat().st_size == 262144

    names = ["kill", "limited", *(f"job-{n}" for n in range(32))]
    batch = [*cmd, "-Z", "-j8", "-x4", "-s4", "-k64K", *(base + name for name in names)]
    subprocess.run(batch, cwd=root, check=True, timeout=60)
    for name in names:
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == SHA
    assert not list(root.glob("*.aria2"))

    # Changing the name after open must never redirect writes or report success.
    swapped = subprocess.run(cmd + [base + "swap"], cwd=root, timeout=15)
    assert swapped.returncode != 0
    assert (root / "opened").read_bytes() == DATA
    assert (root / "swap").read_bytes() == b"unrelated"

    mirrors = [*cmd[:4], "-m2", *cmd[5:], "-s2", "-x2", "-k64K", base + "broken", base + "good"]
    subprocess.run(mirrors, cwd=root, check=True, timeout=15)
    assert (root / "broken").read_bytes() == DATA

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    daemon = [BIN, "--no-conf", "-D", "--enable-rpc", f"--rpc-listen-port={port}"]
    env = dict(os.environ, VARNO_RPC_SECRET="local-fixture")

    def rpc(method):
        request = json.dumps(dict(jsonrpc="2.0", id=1, method=f"aria2.{method}",
                                  params=["token:local-fixture"])).encode()
        url = f"http://127.0.0.1:{port}/jsonrpc"
        req = urllib.request.Request(url, request, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as response:
            return json.load(response)["result"]

    subprocess.run(daemon, cwd=root, env=env, check=True, timeout=10)
    try:
        assert rpc("getVersion")["version"]
        assert subprocess.run(daemon, cwd=root, env=env, timeout=10).returncode != 0
    finally:
        assert rpc("shutdown") == "OK"
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) != 0:
                break
        time.sleep(0.05)
    else:
        raise AssertionError("daemon did not release listener")
    server.shutdown()
