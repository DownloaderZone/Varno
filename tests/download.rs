//! Local-only integration tests. The fixture rejects unexpected requests and
//! records what the client actually sent, including each requested range.
use clap::Parser;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
use varno::{jobs, Manager, Options};

const DATA: &[u8] = b"0123456789abcdefghijklmnopq";

struct Fixture {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

fn serve(mut socket: TcpStream, requests: &Mutex<Vec<String>>, ignore: bool) {
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut lines = BufReader::new(&socket).lines();
    let Some(Ok(first)) = lines.next() else {
        return;
    };
    let head = first.starts_with("HEAD ");
    let mut range = None;
    for line in lines {
        let line = line.unwrap().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("range: bytes=") {
            requests.lock().unwrap().push(value.into());
            let (a, b) = value.split_once('-').unwrap();
            range = Some((a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap()));
        }
    }
    let (status, extra, data) = match range {
        Some((a, b)) if !ignore => (
            "206 Partial Content",
            format!("Content-Range: bytes {a}-{b}/{}\r\n", DATA.len()),
            &DATA[a..=b],
        ),
        _ => ("200 OK", String::new(), DATA),
    };
    let _ = write!(socket, "HTTP/1.1 {status}\r\nConnection: close\r\nAccept-Ranges: bytes\r\n{extra}Content-Length: {}\r\n\r\n", data.len());
    if !head {
        let _ = socket.write_all(data);
    }
}

impl Fixture {
    fn new(ignore: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let log = requests.clone();
        let done = stop.clone();
        let worker = thread::spawn(move || {
            for socket in listener.incoming() {
                if done.load(Ordering::Relaxed) {
                    break;
                }
                serve(socket.unwrap(), &log, ignore);
            }
        });
        Self {
            url,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn options(&self, dir: &tempfile::TempDir) -> Options {
        Options::try_parse_from([
            "varno",
            "--no-conf",
            "--no-proxy=*",
            "--no-netrc",
            "-d",
            dir.path().to_str().unwrap(),
            "--piece-length=4",
            "-k4",
            "-s3",
            "-x3",
            "--max-tries=1",
            "--quiet",
            &self.url,
        ])
        .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(
            self.url
                .trim_start_matches("http://")
                .trim_end_matches("/file"),
        );
        self.worker.take().unwrap().join().unwrap();
    }
}

fn run(opts: Options) -> u8 {
    let queue = jobs(&opts).unwrap();
    let manager = Manager::new(opts);
    for job in queue {
        manager.add(job).unwrap();
    }
    manager.run(false).unwrap()
}

#[test]
fn split_and_verify() {
    let dir = tempfile::tempdir().unwrap();
    let server = Fixture::new(false);
    let mut opts = server.options(&dir);
    opts.checksum = Some(format!("sha-256={:x}", Sha256::digest(DATA)));
    assert_eq!(run(opts), 0);
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), DATA);
    assert_eq!(server.requests.lock().unwrap().len(), 3);
    assert!(!dir.path().join("file.aria2").exists());
}

#[test]
fn range_ignored_restarts_single_stream() {
    let dir = tempfile::tempdir().unwrap();
    let server = Fixture::new(true);
    assert_eq!(run(server.options(&dir)), 0);
    assert!(!server.requests.lock().unwrap().is_empty());
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), DATA);
}

#[test]
fn resume_and_preserve_original_name_collision() {
    let dir = tempfile::tempdir().unwrap();
    let server = Fixture::new(false);
    let mut opts = server.options(&dir);
    opts.resume = true;
    opts.checksum = Some(format!("sha-256={:x}", Sha256::digest(DATA)));
    fs::write(dir.path().join("file"), &DATA[..9]).unwrap();
    assert_eq!(run(opts), 0);
    let first = server
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.split_once('-').unwrap().0.parse::<usize>().unwrap())
        .min();
    assert_eq!(first, Some(9));
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), DATA);
    assert_eq!(run(server.options(&dir)), 0);
    assert_eq!(fs::read(dir.path().join("file.1")).unwrap(), DATA);
}

#[test]
fn bare_resume_repairs_bad_prefix_after_checksum_failure() {
    let dir = tempfile::tempdir().unwrap();
    let server = Fixture::new(false);
    let mut opts = server.options(&dir);
    opts.resume = true;
    opts.checksum = Some(format!("sha-256={:x}", Sha256::digest(DATA)));
    fs::write(dir.path().join("file"), b"wrong").unwrap();
    assert_eq!(run(opts), 0);
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), DATA);
}

#[test]
fn untrusted_checkpoint_is_replayed_even_with_checksum() {
    let dir = tempfile::tempdir().unwrap();
    let server = Fixture::new(false);
    let mut opts = server.options(&dir);
    opts.checksum = Some(format!("sha-256={:x}", Sha256::digest(DATA)));
    let mut map = vec![0; 10];
    map[1] = 1;
    map.extend(4u32.to_be_bytes());
    map.extend((DATA.len() as u64).to_be_bytes());
    map.extend(0u64.to_be_bytes());
    map.extend(1u32.to_be_bytes());
    map.push(0x80);
    map.extend(1u32.to_be_bytes());
    map.extend(*b"A2RS");
    map.extend([0; 32]);
    fs::write(dir.path().join("file.aria2"), map).unwrap();
    fs::write(dir.path().join("file"), b"XXXX").unwrap();
    assert_eq!(run(opts), 0);
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), DATA);
}

#[test]
#[cfg(unix)]
fn output_ancestors_must_not_be_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let server = Fixture::new(false);
    let outside = tempfile::tempdir().unwrap();
    let link = dir.path().join("alias");
    std::os::unix::fs::symlink(outside.path(), &link).unwrap();
    for target in [link.clone(), link.join("nested")] {
        let mut options = server.options(&dir);
        options.dir = target;
        assert_ne!(run(options), 0);
        assert_eq!(outside.path().read_dir().unwrap().count(), 0);
    }
}

#[test]
fn saved_sessions_omit_url_userinfo() {
    let dir = tempfile::tempdir().unwrap();
    let args = ["varno", "--no-conf", "https://alice:private@example.org/x"];
    let opts = Options::try_parse_from(args).unwrap();
    let job = jobs(&opts).unwrap().remove(0);
    let manager = Manager::new(opts);
    manager.add(job).unwrap();
    let path = dir.path().join("session");
    manager.save(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    let saved = fs::read_to_string(path).unwrap();
    assert!(saved.starts_with("https://example.org/x\n"));
}

#[test]
fn reject_ambiguous_output_names() {
    for name in ["COM1.txt", "sub/nUl", "trailing.", "file\u{202e}txt"] {
        let args = ["varno", "-o", name, "https://example.org/x"];
        let opts = Options::try_parse_from(args).unwrap();
        assert!(jobs(&opts).is_err());
    }
}

#[test]
fn checksum_failure_is_not_success() {
    let dir = tempfile::tempdir().unwrap();
    let server = Fixture::new(false);
    let mut opts = server.options(&dir);
    opts.checksum = Some(format!("sha-256={}", "00".repeat(32)));
    assert_eq!(run(opts), 32);
    assert!(dir.path().join("file.aria2").exists());
}

#[test]
fn dry_run_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = Fixture::new(false);
    let mut opts = server.options(&dir);
    opts.dry_run = true;
    assert_eq!(run(opts), 0);
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn passive_ftp_resume() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("file"), &DATA[..9]).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("ftp://{}/file", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        for probe in [true, false] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut input = BufReader::new(socket.try_clone().unwrap());
            socket.write_all(b"220 ready\r\n").unwrap();
            let mut exchange = |expected: &str, reply: &str| {
                let mut line = String::new();
                input.read_line(&mut line).unwrap();
                assert_eq!(line.trim_end(), expected);
                write!(socket, "{reply}\r\n").unwrap();
            };
            exchange("USER anonymous", "331 password");
            exchange("PASS varno@", "230 logged in");
            exchange("TYPE I", "200 binary");
            exchange("SIZE file", &format!("213 {}", DATA.len()));
            if probe {
                continue;
            }
            let data = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            exchange(
                "EPSV",
                &format!("229 passive (|||{}|)", data.local_addr().unwrap().port()),
            );
            exchange("REST 9", "350 restarting");
            exchange("RETR file", "150 opening");
            data.accept().unwrap().0.write_all(&DATA[9..]).unwrap();
        }
    });
    let opts = Options::try_parse_from([
        "varno",
        "--no-conf",
        "--no-netrc",
        "-c",
        &format!("--checksum=sha-256={:x}", Sha256::digest(DATA)),
        "-d",
        dir.path().to_str().unwrap(),
        "--max-tries=1",
        &url,
    ])
    .unwrap();
    assert_eq!(run(opts), 0);
    server.join().unwrap();
    assert_eq!(fs::read(dir.path().join("file")).unwrap(), DATA);
}

#[test]
fn parse_inputs_and_reject_traversal() {
    let args = |v: &[&str]| jobs(&Options::try_parse_from(v).unwrap());
    assert_eq!(
        args(&["aria2c", "-M", "tests/fixtures/2files.metalink"])
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        args(&["aria2c", "-M", "tests/fixtures/metalink4.xml"])
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        args(&["aria2c", "-Z", "-P", "https://example.org/{a,b}[01-03]"])
            .unwrap()
            .len(),
        6
    );
    assert!(args(&[
        "aria2c",
        "-M",
        "tests/fixtures/metalink4-dosdirtraversal.xml"
    ])
    .is_err());
    assert!(args(&["aria2c", "-M", "tests/fixtures/metalink3-dirtraversal.xml"]).is_err());
    assert!(args(&["aria2c", "https://example.org/..%2fsecret"]).is_err());
    let input = args(&["aria2c", "-i", "tests/fixtures/input_uris.txt"]).unwrap();
    assert_eq!(input.len(), 2);
    assert_eq!(
        input[0].path(),
        std::path::Path::new("/mydownloads/myfile.out")
    );
}
