//! HTTP fault injection. Every listener binds to loopback and has a deadline.
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const BODY: &[u8] = b"abcdefghijk";

fn request(socket: &mut TcpStream) -> String {
    // macOS inherits O_NONBLOCK from the listener. Read headers with a deadline.
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    BufReader::new(socket)
        .lines()
        .map(Result::unwrap)
        .take_while(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn exchange(dir: &tempfile::TempDir, replies: &[&str]) -> (i32, Vec<String>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    run(dir, &listener, replies)
}

fn run(dir: &tempfile::TempDir, listener: &TcpListener, replies: &[&str]) -> (i32, Vec<String>) {
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/file", listener.local_addr().unwrap());
    let (done, stop) = mpsc::channel();
    let requests = thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let mut log = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(10);
            for reply in replies {
                loop {
                    assert!(Instant::now() < deadline, "HTTP fixture timed out");
                    match listener.accept() {
                        Ok((mut socket, _)) => {
                            log.push(request(&mut socket));
                            // This fixture serves one request per TCP connection.
                            let response = reply.replacen("\r\n", "\r\nConnection: close\r\n", 1);
                            let _ = write!(socket, "HTTP/1.1 {response}");
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if stop.recv_timeout(Duration::from_millis(2)).is_ok() {
                                return log;
                            }
                        }
                        Err(e) => panic!("{e}"),
                    }
                }
            }
            log
        });
        let status = Command::new(env!("CARGO_BIN_EXE_varno"))
            .current_dir(dir)
            .args([
                "--no-conf",
                "--no-netrc",
                "--no-proxy=*",
                "--timeout=3",
                "--piece-length=4",
                "-m1",
                "-c",
                &url,
            ])
            .status()
            .unwrap();
        let _ = done.send(());
        (status.code().unwrap(), worker.join().unwrap())
    });
    assert_eq!(requests.1.len(), replies.len());
    requests
}

const HEAD: &str = "200 OK\r\nContent-Length: 11\r\nETag: \"v1\"\r\n\r\n";
const FULL: &str = "200 OK\r\nContent-Length: 11\r\nETag: \"v1\"\r\n\r\nabcdefghijk";

#[test]
fn bare_resume_compares_before_appending() {
    for existing in [b"abc".as_slice(), BODY] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, existing).unwrap();
        let (code, log) = exchange(&dir, &[HEAD, FULL]);
        assert_eq!(code, 0);
        assert!(log[1].starts_with("GET "));
        assert_eq!(fs::read(path).unwrap(), BODY);
    }
}

#[test]
fn wrong_prefix_and_same_length_collision_are_preserved() {
    for existing in [b"abX".as_slice(), b"abcdefghijX"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, existing).unwrap();
        assert_eq!(exchange(&dir, &[HEAD, FULL]).0, 8);
        assert_eq!(fs::read(path).unwrap(), existing);
        assert!(!dir.path().join("file.aria2").exists());
    }
}

#[test]
fn conflicting_etag_never_commits_data() {
    let dir = tempfile::tempdir().unwrap();
    let changed = "200 OK\r\nContent-Length: 11\r\nETag: \"v2\"\r\n\r\nXXXXXXXXXXX";
    let (code, log) = exchange(&dir, &[HEAD, changed]);
    assert_eq!(code, 8);
    assert!(log[1].contains("if-match: \"v1\""));
    assert!(fs::read(dir.path().join("file")).unwrap().is_empty());
}

#[test]
fn zero_length_head_still_requires_successful_get() {
    let dir = tempfile::tempdir().unwrap();
    let head = "200 OK\r\nContent-Length: 0\r\n\r\n";
    let denied = "403 Forbidden\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(exchange(&dir, &[head, denied]).0, 24);
}

#[test]
fn failed_final_chunk_does_not_complete_download() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let bad = "200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nabcdefghijk\r\n";
    assert_ne!(run(&dir, &listener, &[HEAD, bad]).0, 0);
    let saved = fs::read(dir.path().join("file.aria2")).unwrap();
    assert_eq!(saved[34] & 0x20, 0);
    let tail =
        "206 Partial Content\r\nContent-Range: bytes 8-10/11\r\nContent-Length: 3\r\n\r\nijk";
    let (code, log) = run(&dir, &listener, &[HEAD, tail]);
    assert_eq!(code, 0);
    assert!(log[1].contains("range: bytes=8-10"));
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), BODY);
    assert!(!dir.path().join("file.aria2").exists());
}

#[test]
fn restart_without_validator_replaces_old_pieces() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let head = "200 OK\r\nContent-Length: 11\r\n\r\n";
    let short = "200 OK\r\nContent-Length: 11\r\n\r\nXXXXXXXX";
    assert_ne!(run(&dir, &listener, &[head, short]).0, 0);
    assert!(dir.path().join("file.aria2").exists());
    let (code, log) = run(&dir, &listener, &[head, FULL]);
    assert_eq!(code, 0);
    assert!(!log[1].contains("range: bytes="));
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), BODY);
}

#[test]
fn corrupt_control_file_does_not_touch_destination() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("file.aria2"), [0; 7]).unwrap();
    fs::write(dir.path().join("file"), BODY).unwrap();
    assert_ne!(exchange(&dir, &[HEAD]).0, 0);
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), BODY);
}

#[test]
fn hard_link_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("original");
    fs::write(&original, b"abc").unwrap();
    fs::hard_link(&original, dir.path().join("file")).unwrap();
    assert_ne!(exchange(&dir, &[HEAD]).0, 0);
    assert_eq!(fs::read(original).unwrap(), b"abc");
}
