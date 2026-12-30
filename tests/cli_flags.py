"""Exercise the standalone Linux CLI against private loopback fixtures."""
import hashlib
import json
import os
import re
import secrets
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BIN = Path(sys.argv[1]).resolve()
DATA = hashlib.shake_256(b"cli regression").digest(2 << 20)
SHA = hashlib.sha256(DATA).hexdigest()
seen = []
used = set()
blocked = threading.Event()
release = threading.Event()
checkpoints = []
active = peak = 0
lock = threading.Lock()


class HTTP(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        seen.append(("CONNECT", self.path, self.headers))
        self.send_error(403)

    def do_HEAD(self):
        global active, peak
        seen.append((self.command, self.path, self.headers))
        if self.command == "GET" and self.path.startswith("/batch"):
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(.15)
            with lock:
                active -= 1
        if self.path == "/hold" and self.command == "GET":
            blocked.set()
            release.wait(12)
        if self.path == "/slow" and self.command == "GET":
            time.sleep(2)
        if self.path == "/retry" and self.command == "GET" and len(gets()) == 1:
            self.send_error(503)
            return
        if self.path == "/missing":
            self.send_error(404)
            return
        if self.path == "/auth" and self.headers.get("Authorization") != "Basic dTpw":
            self.send_error(401)
            return
        start, end = 0, len(DATA) - 1
        if span := self.headers.get("Range"):
            start, end = map(int, span.removeprefix("bytes=").split("-"))
        self.send_response(206 if span else 200)
        if span:
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(DATA)}")
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", '"cli"')
        if self.path == "/cookie":
            self.send_header("Set-Cookie", "test=ok; Max-Age=600; Path=/")
        self.end_headers()
        if self.command == "GET":
            try:
                if self.path == "/checkpoint":
                    sidecar = Path("checkpoint.aria2")
                    checkpoints.append(sidecar.read_bytes())
                    time.sleep(1.1)
                    self.wfile.write(DATA[:1 << 20])
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        current = sidecar.read_bytes()
                        if current != checkpoints[0]:
                            checkpoints.append(current)
                            break
                        time.sleep(.02)
                    self.wfile.write(DATA[1 << 20:])
                    return
                self.wfile.write(DATA[start:end+1])
            except (BrokenPipeError, ConnectionResetError):
                pass

    do_GET = do_HEAD


class FTP(socketserver.StreamRequestHandler):
    def handle(self):
        with socket.socket() as data:
            data.bind(("127.0.0.1", 0))
            data.listen()
            self.wfile.write(b"220 ready\r\n")
            for line in self.rfile:
                cmd = line.decode().strip()
                if cmd == "RETR file":
                    self.wfile.write(b"150 opening\r\n")
                    with data.accept()[0] as conn:
                        conn.sendall(DATA)
                    self.wfile.write(b"226 done\r\n")
                    return
                reply = {"USER u": "331 password", "PASS p": "230 logged in",
                         "TYPE I": "200 ok", "SIZE file": f"213 {len(DATA)}",
                         "EPSV": f"229 entering (|||{data.getsockname()[1]}|)"}.get(cmd, "530 denied")
                self.wfile.write((reply + "\r\n").encode())


class IPv6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def gets():
    return [headers for method, _, headers in seen if method == "GET"]


def run(*args, ok=True):
    seen.clear()
    used.update(a.split("=")[0] for a in args if a.startswith("--"))
    proc = subprocess.run([BIN, *args], capture_output=True, text=True, timeout=15)
    assert (proc.returncode == 0) == ok, (args, proc.returncode, proc.stderr[-400:])
    return proc.stdout + proc.stderr


def serve(handler, context=None):
    cls = socketserver.ThreadingTCPServer if handler is FTP else ThreadingHTTPServer
    srv = stack.enter_context(cls(("127.0.0.1", 0), handler))
    if context:
        srv.socket = context.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    stack.callback(srv.shutdown)
    return srv.server_address[1]


def flags():
    help_text = run("--help")
    assert "varno " in run("--version")
    names = set(re.findall(r"--[a-z][a-z0-9-]+", help_text))
    Path("custom").write_text("user-agent=from-file\nsplit=2\n")
    run("--conf-path=custom", "--dry-run", base + "probe")
    assert seen[0][2]["User-Agent"] == "from-file" and not Path("probe").exists()
    run("--conf-path=custom", "--no-conf", "--dry-run", base + "probe")
    assert seen[0][2]["User-Agent"] != "from-file"
    run("--dir=out", "--out=file", "--user-agent=test", "--header=X-Check: ok",
        "--referer=http://example.invalid/", "--disable-ipv6", "--enable-metalink=false",
        "--no-netrc", "--http-user=u", "--http-passwd=p", base + "auth")
    h = gets()[0]
    assert h["User-Agent"] == "test" and h["X-Check"] == "ok"
    assert h["Referer"] == "http://example.invalid/" and "Want-Digest" not in seen[0][2]
    assert Path("out/file").read_bytes() == DATA
    Path(".netrc").write_text("machine 127.0.0.1 login u password p\n")
    run("--dry-run", base + "auth")
    run("--dry-run", "--no-netrc", base + "auth", ok=False)
    Path(".netrc").unlink()
    run("--save-cookies=jar", base + "cookie")
    run("--load-cookies=jar", base + "again")
    assert seen[0][2]["Cookie"] == "test=ok" and not Path("jar").stat().st_mode & 0o077
    print("config, paths, headers, auth, netrc, cookies OK")
    Path("input").write_text(base + "from-input\n  out=custom-output\n")
    run("--input-file=input")
    assert Path("custom-output").read_bytes() == DATA
    run("--parameterized-uri", "--force-sequential", "--max-concurrent-downloads=2",
        base + "batch[1-4]")
    assert peak == 2 and all(Path(f"batch{i}").read_bytes() == DATA for i in range(1, 5))
    Path("meta").write_text('<metalink><file name="omit"><url>missing</url></file>'
                            '<file name="chosen"><url>relative</url></file></metalink>')
    run("--metalink-file=meta", "--select-file=2", "--metalink-base-uri=" + base,
        "--metalink-enable-unique-protocol=true")
    assert not Path("omit").exists() and Path("chosen").read_bytes() == DATA
    assert seen[0][1] == "/relative"
    print("input file, expansion, Metalink OK")
    Path("name.bin").write_bytes(b"old")
    run("--auto-file-renaming=false", base + "name.bin", ok=False)
    run("--auto-file-renaming=true", base + "name.bin")
    assert Path("name.1.bin").read_bytes() == DATA and Path("name.bin").read_bytes() == b"old"
    run("--allow-overwrite", base + "name.bin")
    assert Path("name.bin").read_bytes() == DATA
    Path("partial").write_bytes(DATA[:12345])
    run("--continue", base + "partial")
    assert Path("partial").read_bytes() == DATA
    run("--check-integrity", "--checksum=sha-256=" + SHA, base + "partial")
    assert not gets()
    run("--checksum=sha-256=" + "0"*64, base + "bad", ok=False)
    for mode in ("none", "trunc", "falloc", "prealloc"):
        run("--file-allocation=" + mode, "--disk-cache=512K", "--auto-save-interval=1",
            "--split=4", "--max-connection-per-server=2", "--min-split-size=128K",
            "--piece-length=64K", base + mode)
        assert len(gets()) == 2 and all("Range" in h for h in gets())
        assert Path(mode).read_bytes() == DATA
    run("--split=4", "--max-connection-per-server=4", "--min-split-size=4M", base + "small")
    assert len(gets()) == 1 and "Range" not in gets()[0]
    run("--disk-cache=0", "--auto-save-interval=1", "--piece-length=64K", base + "checkpoint")
    assert len(checkpoints) == 2 and int.from_bytes(checkpoints[0][10:14], "big") == 65536
    assert Path("checkpoint").read_bytes() == DATA and not Path("checkpoint.aria2").exists()
    print("overwrite, rename, resume, integrity, allocation, range caps OK")
    start = time.monotonic()
    run("--max-tries=2", "--retry-wait=1", base + "retry")
    assert len(gets()) == 2 and time.monotonic() - start >= .95
    start = time.monotonic()
    run("--timeout=1", "--max-tries=1", base + "slow", ok=False)
    assert time.monotonic() - start >= .9
    for key in ("max-download-limit", "max-overall-download-limit"):
        start = time.monotonic()
        output = run("--" + key + "=1M", "--show-console-readout=false",
                     "--summary-interval=1", base + key)
        assert time.monotonic() - start >= 1.9 and "B/s" in output
    assert not run("--quiet", base + "silent")
    run("--save-session=state", base + "missing", ok=False)
    assert "missing" in Path("state").read_text() and not Path("state").stat().st_mode & 0o077
    print("retry, timeout, bandwidth, summaries, session OK")
    return names


def protocols():
    ipv6 = stack.enter_context(IPv6(("::1", 0), HTTP))
    threading.Thread(target=ipv6.serve_forever, daemon=True).start()
    stack.callback(ipv6.shutdown)
    url6 = f"http://[::1]:{ipv6.server_port}/ipv6"
    run("--dry-run", url6)
    run("--dry-run", "--disable-ipv6", url6, ok=False)
    assert not seen
    with socket.socket() as stalled:
        stalled.bind(("127.0.0.1", 0))
        stalled.listen()
        start = time.monotonic()
        run("--dry-run", "--connect-timeout=1", "--timeout=8",
            f"https://127.0.0.1:{stalled.getsockname()[1]}/stall", ok=False)
        assert .9 < time.monotonic() - start < 5
    print("IPv6 disable and TLS connect timeout OK")
    proxy = base.rstrip("/")
    invalid = "http://fixture.invalid/target"
    run("--dry-run", "--http-proxy=" + proxy, invalid)
    assert seen[0][1] == invalid
    run("--dry-run", "--all-proxy=" + proxy, "--all-proxy-user=u", "--all-proxy-passwd=p", invalid)
    assert seen[0][2]["Proxy-Authorization"] == "Basic dTpw"
    run("--http-proxy=http://127.0.0.1:1", "--no-proxy=127.0.0.1", base + "direct")
    run("--http-proxy=http://127.0.0.1:1", "--no-proxy=*", base + "wildcard")
    run("--dry-run", "--https-proxy=" + proxy, "https://fixture.invalid/test", ok=False)
    assert seen[0][0] == "CONNECT"
    ftp = f"ftp://127.0.0.1:{serve(FTP)}/file"
    run("--ftp-user=u", "--ftp-passwd=p", "--out=ftp", ftp)
    assert Path("ftp").read_bytes() == DATA
    assert "direct connection" in run("--dry-run", "--ftp-proxy=" + proxy, ftp, ok=False)
    for hosts in ("127.0.0.1", "example.org, 127.0.0.0/8", "*"):
        run("--dry-run", "--ftp-user=u", "--ftp-passwd=p", "--ftp-proxy=" + proxy,
            "--no-proxy=" + hosts, ftp)
    run("--dry-run", "--ftp-user=u", "--ftp-passwd=p", "--ftp-proxy=" + proxy,
        "--no-proxy=127.0.0.2", ftp, ok=False)
    Path("mixed").write_text(f'<metalink><file name="mixed-out"><url>{base}missing</url>'
                             f'<url>{ftp}</url></file></metalink>')
    args = ["--metalink-file=mixed", "--ftp-user=u", "--ftp-passwd=p", "--dry-run"]
    run(*args, "--metalink-enable-unique-protocol=true", ok=False)
    run(*args, "--metalink-enable-unique-protocol=false")
    print("proxy routing, proxy credentials, FTP and direct-only restriction OK")
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=test-ca", "-keyout", "ca.key", "-out", "ca.pem")
    for name, purpose in [("server", "serverAuth"), ("client", "clientAuth")]:
        Path("ext").write_text(f"subjectAltName=IP:127.0.0.1\nextendedKeyUsage={purpose}\n")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name,
                "-keyout", name + ".key", "-out", "csr")
        openssl("x509", "-req", "-in", "csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-extfile", "ext", "-out", name + ".pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("server.pem", "server.key")
    ctx.load_verify_locations("ca.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    url = f"https://127.0.0.1:{serve(HTTP, ctx)}/tls"
    run("--dry-run", "--ca-certificate=ca.pem", url, ok=False)
    run("--ca-certificate=ca.pem", "--certificate=client.pem", "--private-key=client.key",
        "--connect-timeout=3", url)
    assert Path("tls").read_bytes() == DATA
    print("mutual TLS OK")


def daemon():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    token = secrets.token_hex(32)
    def rpc(method, *args, key=token):
        body = json.dumps(dict(jsonrpc="2.0", id=1, method="aria2." + method,
                               params=["token:" + key, *args])).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{port}/jsonrpc", body,
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=4) as r:
            return json.load(r)
    os.environ["VARNO_RPC_SECRET"] = token
    run("--enable-rpc", "--daemon", f"--rpc-listen-port={port}",
        "--max-pending-downloads=1", "--max-download-result=1")
    try:
        assert "error" in rpc("getVersion", key="wrong")
        assert "result" in rpc("addUri", [base + "hold"])
        assert blocked.wait(4)
        assert "error" in rpc("addUri", [base + "overflow"])
        release.set()
        for n in (1, 2):
            if n == 2:
                assert "result" in rpc("addUri", [base + "next"])
            deadline = time.monotonic() + 5
            while int((stats := rpc("getGlobalStat")["result"])["numStoppedTotal"]) < n:
                assert time.monotonic() < deadline
                time.sleep(.05)
            assert stats["numStopped"] == "1"
        assert Path("next").read_bytes() == DATA
    finally:
        release.set()
        assert rpc("shutdown")["result"] == "OK"
    print("daemon, authenticated RPC, queue and history limits OK")


with ExitStack() as stack:
    tmp = stack.enter_context(tempfile.TemporaryDirectory())
    stack.callback(os.chdir, os.getcwd())
    os.chdir(tmp)
    for k in list(os.environ):
        if k.lower().endswith("_proxy") or k.startswith(("ARIA2_", "VARNO_")):
            del os.environ[k]
    os.environ.update(HOME=tmp, XDG_CONFIG_HOME=tmp)
    base = f"http://127.0.0.1:{serve(HTTP)}/"
    names = flags()
    protocols()
    daemon()
    separate = {"--http-accept-gzip", "--ssh-known-hosts", "--ssh-private-key"}
    assert not names - used - separate, names - used - separate
    print(len(names), "public flags covered including linux_recovery.py and sftp.sh")
