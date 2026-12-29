"""CLI recovery and RPC endurance checks for Linux and macOS."""
import gzip
import hashlib
import json
import os
import secrets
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
range_started = threading.Event()
range_release = threading.Event()
range_requests = []
encoded_requests = []
compressed = gzip.compress(DATA, compresslevel=1)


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
        if self.path in ("/gzip", "/forced-gzip"):
            encoded_requests.append(self.headers.get("Accept-Encoding"))
            self.send_response(200)
            if self.path == "/forced-gzip":
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(compressed)))
            else:
                self.send_header("Content-Length", str(len(DATA)))
            self.end_headers()
            return
        if self.path.startswith("http://"):
            proxy_auth.append("Proxy-Authorization" in self.headers)
        self.headers_for(0, len(DATA))

    def do_GET(self):
        if self.path in ("/gzip", "/forced-gzip"):
            encoded_requests.append(self.headers.get("Accept-Encoding"))
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(compressed)))
            self.end_headers()
            self.wfile.write(compressed)
            return
        if self.path == "/soak-0":
            range_requests.append((self.headers.get("Range"), self.headers.get("Accept-Encoding")))
            range_started.set()
            range_release.wait(10)
        if self.path == "/broken":
            self.send_error(503)
            return
        if self.path == "/swap":
            (root / "swap").rename(root / "opened")
            (root / "swap").write_bytes(b"unrelated")
        if self.path == "/moved":
            (root / "parent").rename(root / "pinned")
            (root / "parent").symlink_to(root / "other", target_is_directory=True)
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


def soak(root, base, port, seconds):
    """Reuse one RPC process across batches and sample resources while idle."""
    token = secrets.token_hex(32)
    env = dict(os.environ, VARNO_RPC_SECRET=token)
    cmd = [BIN, "--no-conf", "--no-netrc", "--no-proxy=*", "--quiet", "--enable-rpc",
           f"--rpc-listen-port={port}", "--max-download-result=32", "-j4", "-s3",
           "-x3", "-k128K", "--piece-length=64K", "--http-accept-gzip=true",
           f"--checksum=sha-256={SHA}"]
    endpoint = f"http://127.0.0.1:{port}/jsonrpc"

    def call(method, *args):
        data = json.dumps(dict(jsonrpc="2.0", id=1, method=f"aria2.{method}",
                               params=["token:" + token, *args])).encode()
        req = urllib.request.Request(endpoint, data, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as response:
            return json.load(response)["result"]

    child = subprocess.Popen(cmd, cwd=root, env=env)
    try:
        proc = Path(f"/proc/{child.pid}")
        start = time.monotonic()
        while True:
            try:
                call("getVersion")
                break
            except urllib.error.URLError:
                assert child.poll() is None and time.monotonic() - start < 10
                time.sleep(0.05)
        count = peak_rss = peak_fds = peak_threads = 0
        hourly = {}
        report_at = 0
        while time.monotonic() - start < seconds:
            batch = [f"soak-{count+i}" for i in range(8)]
            for name in batch:
                gid = call("addUri", [base + name])
                if name == "soak-0":
                    try:
                        assert range_started.wait(5)
                        info = call("tellStatus", gid)
                        assert info["status"] == "active" and int(info["totalLength"]) == len(DATA)
                    finally:
                        range_release.set()
            count += len(batch)
            deadline = time.monotonic() + 30
            while True:
                stats = call("getGlobalStat")
                if int(stats["numStoppedTotal"]) == count:
                    break
                assert time.monotonic() < deadline, stats
                time.sleep(0.05)
            assert int(stats["numStopped"]) <= 32
            if count == 8:
                assert len(range_requests) >= 2, range_requests
                assert all(span and enc == "identity" for span, enc in range_requests)
            for name in batch:
                path = root / name
                assert hashlib.sha256(path.read_bytes()).hexdigest() == SHA
                path.unlink()
            if sys.platform == "darwin":
                pid = str(child.pid)
                rss = int(subprocess.check_output(["ps", "-o", "rss=", "-p", pid]))
                high_water = max(peak_rss, rss)
                threads = len(subprocess.check_output(["ps", "-M", "-p", pid]).splitlines()) - 1
                files = subprocess.check_output(["lsof", "-nP", "-a", "-p", pid, "-Ff"])
                fds = sum(line.startswith(b"f") and line[1:].isdigit() for line in files.splitlines())
                assert threads > 0 and fds > 0
            else:
                status = (proc / "status").read_text()
                rss = int(status.split("VmRSS:")[1].split()[0])
                high_water = int(status.split("VmHWM:")[1].split()[0])
                threads = int(status.split("Threads:")[1].split()[0])
                fds = len(list((proc / "fd").iterdir()))
            peak_rss, peak_fds = max(peak_rss, rss), max(peak_fds, fds)
            peak_threads = max(peak_threads, threads)
            assert high_water < 128 * 1024 and fds < 128 and threads < 64, (high_water, fds, threads)
            assert int(stats["numActive"]) == int(stats["numWaiting"]) == 0
            elapsed = time.monotonic() - start
            hour = int(elapsed // 3600)
            hourly[hour] = max(hourly.get(hour, 0), fds)
            if elapsed >= report_at:
                print(json.dumps(dict(elapsed=int(elapsed), verified=count, rss_kib=rss,
                                      high_water_kib=high_water, threads=threads, fds=fds,
                                      history=stats["numStopped"])), flush=True)
                report_at += 600
            time.sleep(10 if seconds >= 3600 else 0.5)
        assert not list(root.glob("*.aria2"))
        if seconds >= 86400:
            assert hourly[23] <= hourly[0] + 2, hourly
            assert not all(hourly[h] > hourly[h-1] for h in range(13, 24)), hourly
        print(f"Soak: {count} verified files in {seconds}s; peak sampled idle RSS "
              f"{peak_rss} KiB, {peak_fds} descriptors", flush=True)
        assert call("shutdown") == "OK"
        assert child.wait(timeout=10) == 0
        print(f"Clean shutdown; final idle RSS {rss} KiB, {fds} descriptors, "
              f"{threads} threads (peak idle {peak_threads}); hourly FD peaks: {hourly}")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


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
    for name in ("gzip", "forced-gzip"):
        encoded_requests.clear()
        subprocess.run([*cmd, "--http-accept-gzip=true", base + name], cwd=root,
                       timeout=15, check=True)
        assert encoded_requests[0] == "identity" and "gzip" in encoded_requests[1]
        assert (root / name).read_bytes() == DATA
    with subprocess.Popen(cmd + [base + "kill"], cwd=root) as child:
        try:
            assert blocked.wait(10)
            assert child.poll() is None and (root / "kill.aria2").exists()
        finally:
            child.kill()
            child.wait(timeout=5)
            release.set()

    if sys.platform == "darwin":
        subprocess.run([*cmd, "-c", "--save-session=session", base + "kill"],
                       cwd=root, timeout=30, check=True)
        assert hashlib.sha256((root / "kill").read_bytes()).hexdigest() == SHA
        assert not (root / "kill.aria2").exists()
        assert (root / "session").stat().st_mode & 0o077 == 0
        if len(sys.argv) > 2:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            soak(root, base, port, int(sys.argv[2]))
        server.shutdown()
        sys.exit(0)

    limited = ["prlimit", "--fsize=262144", "--", *cmd, base + "limited"]
    result = subprocess.run(limited, cwd=root, timeout=15)
    assert result.returncode != 0 and (root / "limited.aria2").exists()
    assert (root / "limited").stat().st_size == 262144

    # Fill only a private tmpfs, then free space and resume on the same mount.
    if os.getenv("VARNO_TEST_ENOSPC") == "1":
        volume = root / "volume"
        volume.mkdir()
        subprocess.run(["sudo", "mount", "-t", "tmpfs", "-o", "size=4M", "tmpfs", volume],
                       check=True)
        try:
            filler = volume / "filler"
            filler.write_bytes(bytes(3 << 20))
            full = subprocess.run([*cmd, base + "full"], cwd=volume, timeout=15,
                                  capture_output=True)
            assert full.returncode != 0 and b"os error 28" in full.stderr, full
            assert (volume / "full.aria2").exists()
            filler.unlink()
            subprocess.run([*cmd, base + "full"], cwd=volume, check=True, timeout=15)
            assert (volume / "full").read_bytes() == DATA
            assert not (volume / "full.aria2").exists()
        finally:
            subprocess.run(["sudo", "umount", volume], check=True)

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
    assert (root / "swap.aria2").exists()
    (root / "other").mkdir()
    (root / "other/moved").write_bytes(b"untouched")
    moved = subprocess.run([*cmd, "-d", "parent", base + "moved"], cwd=root, timeout=15)
    assert moved.returncode != 0
    assert (root / "other/moved").read_bytes() == b"untouched"
    assert not (root / "other/moved.aria2").exists()
    assert (root / "pinned/moved.aria2").exists()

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
        idle = []
        try:
            for _ in range(72):
                idle.append(socket.create_connection(("127.0.0.1", port), timeout=2))
            for sock in idle:
                sock.settimeout(7)
                try:
                    assert sock.recv(1) == b""
                except ConnectionResetError:
                    pass
        finally:
            for sock in idle:
                sock.close()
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
    if len(sys.argv) > 2:
        workload = root / "workload"
        workload.mkdir()
        soak(workload, base, port, int(sys.argv[2]))
    server.shutdown()
