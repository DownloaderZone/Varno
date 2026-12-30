# Varno

**A segmented download manager for HTTP, HTTPS, FTP, SFTP and Metalink.**

[Quick start](#quick-start) · [Benchmarks](#benchmarks) · [Build](#linux-build-and-verification) · [CLI](#cli) · [Migration](#rpc-and-migration-limits)

Varno is the new name for Downloader Zone's Rust rewrite of aria2.
The Rust library and command are both called `varno`. Parallel workers write
directly to different offsets in the same file. You can combine mirrors,
resume interrupted transfers, verify checksums and manage a queue over RPC.

## Quick start

With current stable Rust and a C toolchain installed:

```sh
git clone https://github.com/DownloaderZone/Varno.git varno
cd varno
cargo build --release --locked
target/release/varno --version
target/release/varno --no-conf -x4 -s4 -k4M -d downloads https://example.org/file.iso
```

Replace the example URL with your file. `-x4` allows four connections to one
host, `-s4` requests up to four segments, and `-k4M` sets the minimum split
size. Use `-j` to control how many files download at once.

## Benchmarks

On a Linux loopback test with a 128 MiB file, the Rust engine reached
**1.44× the throughput** of aria2 1.37.0 with one connection and **2.51×**
with four. Peak memory fell by **52%** and **47%**, respectively.
Four connections cost the Rust client 0.02 more CPU seconds per file.

![Linux benchmark charts: historical loopback results and separate HTTPS medians for Varno 3.1.0 and curl. Values are in the tables below.](docs/benchmarks.svg)

| Median per download | aria2 1.37.0 · 1 conn. | Rust · 1 conn. | aria2 1.37.0 · 4 conn. | Rust · 4 conn. |
|:--|--:|--:|--:|--:|
| Throughput (MiB/s) ↑ | 775.8 | **1,114.5** | 775.4 | **1,948.5** |
| Peak RSS (MiB) ↓ | 16.67 | **7.97** | 19.46 | **10.33** |
| CPU time (s) ↓ | 0.13 | **0.06** | **0.10** | 0.12 |

### How the comparison was run

- **Builds:** the pre-release Rust engine that became v3.0.0 (still labelled
  2.0.1 during measurement), built with `cargo build --release --locked`
  and Rust 1.98.0, versus the system `/usr/bin/aria2c` 1.37.0.
  The previous DownloaderZone C++ 2.0.1 build was not measured.
- **Host:** Linux x86-64, four logical CPUs, about 8 GiB RAM. A local
  HTTP/1.1 server served random bytes from memory with range support.
  Both clients wrote to the same `tmpfs` filesystem.
- **Settings:** `--no-conf --no-netrc=true --quiet=true --file-allocation=none
  --disk-cache=16M -k1M`, with `-x1 -s1` or `-x4 -s4`. Client order
  alternated. One warm-up per configuration was excluded.
- **Measurement:** throughput uses file size divided by wall time including
  process startup. GNU `time` measured peak resident memory and combined
  user and system CPU time. Every output passed SHA-256 verification.

These results measure local transfer overhead. Internet bandwidth, round-trip
time, storage and server limits can change the outcome. In a separate
64 MiB run, four-connection throughput was 973.0 MiB/s for Rust and
387.9 MiB/s for aria2 1.37.0. The fixture observed some early socket
closures during range requests; all final file hashes matched.

### HTTPS downloads over the internet

On 2026-12-28, the Linux AMD64 release candidate (`a7175199`) downloaded
the [Ubuntu 24.04 minimal image](https://cloud-images.ubuntu.com/minimal/releases/noble/release/)
on a 32-logical-CPU Ubuntu server. Each file was 244,645,888 bytes. The
three clients/configurations ran sequentially in rotating order after a
single four-connection Varno warm-up. All ten files matched Ubuntu's
SHA-256 (`998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60`).

| Client | Connections | Median Mbit/s | Range, Mbit/s |
|:--|--:|--:|--:|
| Varno 3.1.0 | 1 | 1,228 | 1,114–1,234 |
| Varno 3.1.0 | 4 | 1,158 | 831–1,228 |
| curl 8.18.0 | 1 | 1,247 | 1,164–1,280 |

Rates use decimal megabits and elapsed time from process launch through
exit, sampled every 25 ms. Hashing was excluded. Varno used
`--no-conf --no-netrc=true --file-allocation=none --disk-cache=16M -k4M`
with `-x1 -s1` or `-x4 -s4`. One connection performed best for Varno
on this route. Short transfers exceeded the nominal 1 Gbit/s port rate;
these figures measure application throughput and cannot establish link capacity.

A separate single-connection Varno download of Ubuntu Server 24.04.5
(4,080,486,400 bytes) took 54.782 s, or **596 Mbit/s**, and matched the
[published SHA-256](https://releases.ubuntu.com/24.04/SHA256SUMS). The
sampled process memory high-water mark was 9,840 KiB. These results
cover two sources on one host; performance varies by route and server.

## Architecture

Varno is a segmented download manager built with Cargo. The CLI, scheduler,
range planning, file writes, progress files, checksum handling, Metalink parser
and RPC dispatch are Rust. HTTP uses reqwest with rustls, FTP uses Tokio
sockets, and SFTP uses russh and russh-sftp. The Cargo target has no
dependency on libcurl, OpenSSL, libssh2 or the C++ downloader. The `ring`
cryptography provider includes native C and assembly routines.

## Linux build and verification

Use current stable Rust and a system linker and C toolchain (`build-essential`
on Debian/Ubuntu) for the cryptography dependency. HTTPS uses WebPKI roots
and can load additional PEM roots with `--ca-certificate`.

From the repository root on Linux:

```sh
cargo fmt --all --check
cargo check --all-targets --locked
cargo test --all-targets --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
target/release/varno --version
python3 tests/cli_flags.py target/release/varno
python3 tests/linux_recovery.py target/release/varno 3
```

The standalone flag tests use Python 3, OpenSSL and IPv4/IPv6 loopback.
Run `bash tests/sftp.sh target/release/varno` on a disposable Linux runner
with OpenSSH and sudo for the SFTP key and host verification checks.

The repository includes `Cargo.lock` for repeatable dependency resolution.
Tests under `tests/` serve deterministic bytes over loopback. Unit tests use
the original `.aria2` fixture and exercise RPC without listening on a public
port. To compare builds, use identical sources, concurrency, disk cache and
output filesystem, and verify the output checksum before recording results.

## CLI

```sh
target/release/varno --no-conf -x4 -s4 -k4M -d downloads https://example.org/file
target/release/varno --no-conf -c -o image.iso https://example.org/image.iso
target/release/varno --no-conf -j3 -i queue.txt --save-session=pending.txt
target/release/varno --no-conf -M files.meta4 --select-file=1,3-5 -V
```

URI arguments are mirrors of one file unless `-Z` is set. Input files use
one job per line, tab-separated mirrors and indented per-job options.
`-P` expands numeric ranges, letter ranges and brace lists. Use `--help`
for the implemented flags. Use `--conf-path` to specify a config file.
Otherwise Varno looks in `$XDG_CONFIG_HOME/varno/varno.conf` (default
`~/.config/varno/varno.conf`), then `~/.varno/varno.conf`, then the
legacy aria2 locations. CLI settings override
scalar config values. Use `--no-conf` when trying the Rust build alongside
an existing installation with other options.

HTTP ranges are checked against the requested offsets and total length
before writing. Servers that ignore parallel ranges trigger a single-stream
restart for a fresh download. With `--http-accept-gzip=true`, Varno requests
uncompressed metadata and byte ranges so servers can report the output size
and serve parallel downloads. Full downloads without a strong ETag can use
gzip or deflate. A compressed stream alone may have no known decoded size.
SFTP requires an existing OpenSSH `known_hosts` file at `~/.ssh/known_hosts`
or `--ssh-known-hosts`. Use `--ssh-private-key` for key authentication.
FTP uses passive binary mode. FTP and SFTP currently require direct
connections. With a proxy configured, use `--no-proxy` for direct destinations
(comma-separated domains, IP addresses or CIDR networks). `--no-proxy='*'`
bypasses all proxies. Cookie files use `cookie_store` JSON; legacy Netscape cookie
files need conversion. Each job maintains its own cookie jar, so separate
jobs writing one cookie file can overwrite each other's updates.

Each job uses at most `--split` transfer workers, additionally limited by
the file size, per-host limit and session concurrency. `--disk-cache` bounds
the per-job write buffers, capped at 128 KiB per lane. The OS page cache is
separate. `--max-download-limit` is divided between lanes; the overall limit
uses a shared clock. `--file-allocation` defaults to `none`.
Each manager budgets up to 128 transfer workers across active jobs. Workers
claim more ranges as they finish on large files. This limit excludes RPC,
DNS and other runtime threads. The loopback benchmarks above predate this change.

## Progress and sessions

Data is written directly to the destination. A partial destination is not
evidence of a successful transfer. For known lengths the `.aria2` sidecar
records complete pieces. The writer syncs data before replacing the sidecar.
Choose a private output directory with no symlinks or junctions in the path.
Unix downloads and progress updates use the opened directory handle.
Windows holds ancestor handles until completion and compares the destination's
volume and file index with the open output handle.
Version 1 files use the original network-order fields, followed by a Rust
source/validator tag. The reader also accepts native-endian version 0.
Maps without a verified source tag restart from zero unless piece hashes
are independently checked. Bitmap memory is limited to 8 MiB per job and
64 MiB across the process. Increase `--piece-length` for very large files.
Keep backups of important
partial files until interoperability has been validated on the target server.
No control file is generated for an unknown-length stream.

With `-c` and no sidecar or checksum, Varno streams from byte zero and
compares the existing prefix before appending. A mismatch leaves the file
unchanged. This costs a full transfer, even for a complete file. Without
a checksum, saved pieces are reused only with a matching source tag and
strong HTTP ETag. Other checkpoints restart from zero. Use a trusted
SHA-256 checksum for mutable sources: an ETag cannot detect local edits,
and a server without validators can change between range requests.

`--checksum=sha-256=HEX` verifies the result. `-V` checks existing bytes
against available checksums; Metalink pieces with matching hashes can be
reused. The saved session contains pending URI groups, output paths and
whole-file checksums. A checksum mismatch after reusing a bare prefix triggers
one full restart. This can replace the existing bytes. Saved sessions omit
URL usernames and passwords; supply credentials separately after reloading.
Query strings can still contain access tokens. Store sessions, cookies and
downloads under private directories. On Windows, Varno applies and checks
an owner-only ACL before writing sessions and cookies. These writes fail
if the filesystem cannot confirm private access. Downloaded content and
progress maps inherit the destination directory's permissions. Progress
maps store a hash of the source and validator, never the URL itself.
Reload the original Metalink to retain its piece hashes.

## RPC and migration limits

Set `VARNO_RPC_SECRET` in the server environment, then start with
`--enable-rpc`. JSON-RPC over HTTP POST and WebSocket uses `/jsonrpc`;
XML-RPC uses `/rpc`. The listener binds to `127.0.0.1:6800` by default.
Supply `token:<secret>` as the first parameter, including within each
`system.multicall` item. Use `system.listMethods` to discover methods.
Use a private SSH tunnel for remote clients. RPC grants filesystem write
access as the process user; run it under an unprivileged account.
Inject `VARNO_RPC_SECRET` via the service manager's protected environment.
It takes precedence over `ARIA2_RPC_SECRET` and the legacy config option.
An explicitly empty environment value rejects startup. The deprecated
`--rpc-secret` flag warns because arguments can appear in process listings.
`--max-pending-downloads` limits active, paused and waiting jobs to 10,000
by default. A Metalink group must fit in full. Each listener allows 64 HTTP
connections with a five-second header deadline and 30-second connection
lifetime before upgrade. Clients should reconnect after a timeout.
RPC accepts up to 256 calls per batch including multicall entries, with
eight concurrent dispatches and 32 WebSockets per process. Authenticate a
WebSocket within 15 seconds using a single request to receive events.
On Unix, `-D` starts a detached process and waits for queue setup and RPC
socket binding. For service managers, run in the foreground.

## Release checks

Linux CI runs `cargo audit --deny warnings`, strict Clippy, Rust tests,
standalone CLI checks, loopback OpenSSH transfers and recovery checks
including a full tmpfs.
Manual release rehearsals also run a ten-minute RPC download workload
and verify GitHub attestations for the archives and `SHA256SUMS`.
The optional `include_macos` input adds an Apple Silicon binary cross-compiled
on an Intel Mac. It requires a native ARM64 Mac to extract the archive, run the Rust tests,
and check resume, private session permissions and ten minutes of RPC transfers.
CI also runs `cargo publish --locked --dry-run` to verify the crate locally.
Publication requires an explicit `publish` input on `master` and approval
in the `release` environment. No packages are published by a push.
The default release includes source, Linux AMD64 and ARM64, and Windows
AMD64 and x86. The v3.1.0 Windows builds passed 32 tests each on Windows 10 x64;
the x86 tests ran under WoW64. Windows builds use Rust 1.100.1 after startup
failures with the 1.101.0 GNU builds.

On Ubuntu AMD64, the earlier `a7175199` build verified 68,008 files in a
24-hour loopback RPC run. Peak sampled idle RSS was 18,116 KiB, with seven
open file descriptors and a clean shutdown. This result predates the final
hardening changes.

The v3.0.0 release predates the rename. Build from the current branch for
`varno`. To also build the legacy `aria2c` command, run
`cargo build --locked --release --features aria2c-compat`. Avoid installing
that alias over an existing system `aria2c`. The `aria2.*` RPC methods,
`.aria2` sidecars and `ARIA2_RPC_SECRET` fallback remain available.

| Migrating from the C++ fork | v3.0.0 |
|:--|:--|
| Build and library | Cargo; Rust API via `Options`, `jobs`, `Manager` and `State`. No C++ ABI adapter. |
| CLI and configuration | Partial compatibility. Start with `--no-conf` and check `--help` before reusing a configuration. |
| RPC | Loopback only. Pause a download before changing its URIs or options. |
| Cookies | JSON files. Browser SQLite and Netscape imports are unavailable. |
| Localization | English CLI output. |
| BitTorrent and DHT | Excluded since this fork's 2.0 release. |

The Linux test suite covers the Rust engine and selected legacy fixtures.
Full parity with the historical C++ test suite remains unverified.

## License

[GPL-2.0-or-later](COPYING) · [Contributors](AUTHORS)
