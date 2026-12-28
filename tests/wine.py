"""Run the cross-compiled AMD64 executable under Wine on Ubuntu only."""
import hashlib
import os
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

binary = Path(sys.argv[1]).resolve()
assert sys.platform == "linux"
# Wine maps Windows descriptors onto a Unix filesystem. Restrict the host's
# initial permissions as well as checking the Windows DACL from Varno.
os.umask(0o077)
cmd = ["/usr/lib/wine/wine64", binary, "--no-conf", "--no-netrc", "--no-proxy=*", "-m1"]
subprocess.run([*cmd, "--version"], check=True, timeout=90)

with tempfile.TemporaryDirectory() as folder:
    os.chdir(folder)
    assert Path(".").stat().st_mode & 0o077 == 0
    data = b"Varno" * 65536
    Path("source").write_bytes(data)
    with ThreadingHTTPServer(("127.0.0.1", 0), SimpleHTTPRequestHandler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/source"
        Path("original").write_bytes(b"Varno")
        os.link("original", "linked")
        linked = subprocess.run([*cmd, "-c", "-o", "linked", url], capture_output=True, timeout=30)
        assert linked.returncode and b"hard-linked" in linked.stderr, linked
        assert Path("original").read_bytes() == b"Varno"
        checksum = "--checksum=sha-256=" + hashlib.sha256(data).hexdigest()
        subprocess.run([*cmd, checksum, "-o", "output", url], check=True, timeout=30)
        assert Path("output").read_bytes() == data
        assert not Path("output.aria2").exists()

        # Wine can report an Everyone ACE despite a successful SetSecurityInfo.
        # Refusal must leave the previous private file untouched.
        for flag, name in [("--save-session", "session"), ("--save-cookies", "cookies")]:
            path = Path(name)
            path.write_bytes(b"previous")
            result = subprocess.run([*cmd, f"{flag}={name}", "-o", f"{name}.data", url],
                                    capture_output=True, timeout=30)
            if result.returncode:
                assert b"ACE grants read" in result.stderr, result
                assert path.read_bytes() == b"previous"
            else:
                assert path.read_bytes() != b"previous"
                # Wine can map one owner SID to both Unix owner and group.
                # Varno checks the handle's DACL before writing and after rename.
                # Check host isolation separately: private directory, no world bits.
                assert path.stat().st_mode & 0o007 == 0, (name, oct(path.stat().st_mode))
        server.shutdown()
