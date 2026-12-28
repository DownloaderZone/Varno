use crate::{
    control::{sidecar, Checkpoint, Control},
    exit_code, failure,
    manager::{Entry, Manager},
    network::{Client, Metadata, Request},
};
use anyhow::{ensure, Context, Result};
use fs2::FileExt;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, BufWriter, Read, Seek, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    thread,
    time::Duration,
};
use url::Url;

fn probe(entry: &Entry, easy: &mut Client) -> Result<(usize, Metadata)> {
    let job = &entry.job;
    let mut last = None;
    for (i, url) in job.sources.iter().enumerate() {
        if entry.cancelled() {
            return Err(failure(7, "interrupted"));
        }
        let head = Request {
            opts: &job.options,
            url,
            head: true,
            span: None,
            total: None,
            etag: None,
            limit: 0,
        };
        match head.perform(easy, || entry.cancelled(), |_| Ok(())) {
            Ok(meta) => {
                if let (Some(expected), Some(actual)) = (job.size, meta.size) {
                    if expected != actual {
                        last = Some(failure(32, "remote length differs from Metalink"));
                        continue;
                    }
                }
                return Ok((i, meta));
            }
            Err(e) => last = Some(e),
        }
    }
    if let Some(e) = last {
        if job.options.dry_run
            || job.sources[0].scheme() == "sftp"
            || matches!(exit_code(&e), 3 | 32)
        {
            return Err(e);
        }
    }
    // A GET may still be supported when a server rejects HEAD.
    Ok((0, Metadata::default()))
}

fn numbered(path: &Path, index: usize) -> PathBuf {
    let mut name = path.file_stem().unwrap_or_default().to_os_string();
    name.push(format!(".{index}"));
    if let Some(ext) = path.extension() {
        name.push(".");
        name.push(ext);
    }
    path.with_file_name(name)
}

#[cfg(unix)]
fn check_output(file: &File, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let opened = file.metadata()?;
    let parent = pin_directory(path.parent().context("missing parent")?, false)?;
    let name = path.file_name().context("missing filename")?;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let named = rustix::fs::openat(parent, name, flags, rustix::fs::Mode::empty())?;
    let named = File::from(named).metadata()?;
    ensure!(opened.nlink() == 1, "refusing hard-linked output");
    ensure!(
        opened.dev() == named.dev() && opened.ino() == named.ino(),
        "output path changed"
    );
    Ok(())
}

#[cfg(windows)]
fn check_output(file: &File, path: &Path) -> Result<()> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use winapi_util::file::information;
    ensure!(
        file.metadata()?.file_attributes() & 0x400 == 0,
        "refusing reparse point"
    );
    let info = information(file)?;
    ensure!(info.number_of_links() == 1, "refusing hard-linked output");
    let named = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x00200000)
        .open(path)?;
    let current = information(&named)?;
    ensure!(
        named.metadata()?.file_attributes() & 0x400 == 0
            && current.volume_serial_number() == info.volume_serial_number()
            && current.file_index() == info.file_index(),
        "output path changed"
    );
    Ok(())
}

#[cfg(unix)]
fn pin_directory(parent: &Path, create: bool) -> Result<File> {
    use rustix::fs::{mkdirat, openat, Mode, OFlags};
    use std::path::Component;
    // macOS uses immutable system aliases for its temporary directories.
    #[cfg(target_os = "macos")]
    let normalized = ["var", "tmp", "etc"].iter().find_map(|name| {
        parent
            .strip_prefix(format!("/{name}"))
            .ok()
            .map(|rest| Path::new("/private").join(name).join(rest))
    });
    #[cfg(target_os = "macos")]
    let parent = normalized.as_deref().unwrap_or(parent);
    let mut directory = File::open(if parent.is_absolute() { "/" } else { "." })?;
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for part in parent.components() {
        if matches!(part, Component::RootDir | Component::CurDir) {
            continue;
        }
        let name = part.as_os_str();
        let next = match openat(&directory, name, flags, Mode::empty()) {
            Err(rustix::io::Errno::NOENT) if create && matches!(part, Component::Normal(_)) => {
                if let Err(e) = mkdirat(&directory, name, Mode::from_raw_mode(0o777)) {
                    ensure!(e == rustix::io::Errno::EXIST, "mkdir: {e}");
                }
                openat(&directory, name, flags, Mode::empty())?
            }
            result => result?,
        };
        directory = next.into();
    }
    Ok(directory)
}

#[cfg(windows)]
fn pin_directory(parent: &Path) -> Result<Vec<File>> {
    use std::fs;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let mut parents = Vec::new();
    let mut current = PathBuf::new();
    for part in std::path::absolute(parent)?.components() {
        current.push(part);
        if !matches!(part, std::path::Component::Normal(_)) {
            continue;
        }
        if let Err(e) = fs::create_dir(&current) {
            ensure!(e.kind() == io::ErrorKind::AlreadyExists, "mkdir: {e}");
        }
        // Deny deletion throughout the download, including checkpoint updates.
        let handle = fs::OpenOptions::new()
            .read(true)
            .access_mode(0x80)
            .share_mode(3)
            .custom_flags(0x02200000)
            .open(&current)?;
        let meta = handle.metadata()?;
        ensure!(
            meta.is_dir() && meta.file_attributes() & 0x400 == 0,
            "invalid output directory"
        );
        parents.push(handle);
    }
    Ok(parents)
}

fn open(entry: &Entry, path: &Path) -> Result<(PathBuf, File, bool, Checkpoint)> {
    #[cfg(unix)]
    use rustix::fs::{openat, Mode, OFlags};
    #[cfg(windows)]
    use std::os::windows::fs::OpenOptionsExt;
    let opt = &entry.job.options;
    let parent = path.parent().context("missing directory")?;
    parent.strip_prefix(&opt.dir)?;
    let mut checkpoint = Checkpoint {
        path: sidecar(path),
        #[cfg(unix)]
        directory: pin_directory(parent, true)?,
        #[cfg(windows)]
        _parents: pin_directory(parent)?,
    };
    for n in 0..=9999 {
        let dest = if n == 0 {
            path.to_owned()
        } else {
            numbered(path, n)
        };
        checkpoint.path = sidecar(&dest);
        let saved = checkpoint.exists()?;
        let verify = opt.check_integrity
            && (entry.job.integrity.whole.is_some() || entry.job.integrity.pieces.is_some());
        let resume = n == 0 && (opt.resume || saved || verify || entry.completed.load(Relaxed) > 0);
        if n != 0 && saved {
            continue;
        }
        let exclusive = !(resume || (n == 0 && opt.allow_overwrite));
        #[cfg(unix)]
        let opened: io::Result<File> = {
            let mut flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            flags.set(OFlags::EXCL, exclusive);
            let name = dest.file_name().context("missing filename")?;
            openat(
                &checkpoint.directory,
                name,
                flags,
                Mode::from_raw_mode(0o666),
            )
            .map(File::from)
            .map_err(Into::into)
        };
        #[cfg(windows)]
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .create_new(exclusive)
            .share_mode(1)
            .custom_flags(0x00200000)
            .open(&dest);
        match opened {
            Ok(file) => {
                file.try_lock_exclusive()
                    .map_err(|_| failure(11, "destination in use"))?;
                ensure!(file.metadata()?.is_file(), "expected a regular file");
                check_output(&file, &dest)?;
                return Ok((dest, file, resume, checkpoint));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && opt.auto_file_renaming => {
                continue
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(failure(13, "file already exists"))
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(failure(14, "no unused output name"))
}

struct At<'a> {
    file: &'a File,
    pos: u64,
}

// Rebuild progress from the on-disk bytes instead of trusting file length
// when a manifest supplies independent piece hashes.
fn check_existing(entry: &Entry, mut data: &File, control: &mut Control) -> Result<()> {
    data.rewind()?;
    let existing = data.metadata()?.len();
    control.reset();
    if let Some((width, hashes)) = &entry.job.integrity.pieces {
        ensure!(
            *width == control.width && hashes.len() as u64 == control.count(),
            "piece list does not match the file"
        );
        for (i, hash) in hashes.iter().enumerate() {
            if control.offset(i as u64 + 1) > existing {
                break;
            }
            if hash.matches(&mut Read::by_ref(&mut data).take(*width), &|| {
                entry.cancelled()
            })? {
                control.mark(i as u64);
            }
        }
    } else if let Some(hash) = &entry.job.integrity.whole {
        if existing == control.total && hash.matches(&mut data, &|| entry.cancelled())? {
            for i in 0..control.count() {
                control.mark(i);
            }
        }
    }
    Ok(())
}

impl Write for At<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // Lanes own disjoint byte ranges. Positional writes avoid a shared
        // cursor and allow the filesystem to schedule concurrent writes.
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::write_at(self.file, data, self.pos)?;
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_write(self.file, data, self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Transfer<'a> {
    manager: &'a Manager,
    entry: &'a Entry,
    file: File,
    control: Mutex<Control>,
    sidecar: Checkpoint,
    total: Option<u64>,
    width: u64,
    prefix: u64,
    primary: usize,
    meta: Metadata,
    sources: Vec<Url>,
    lanes: usize,
    interrupted: AtomicBool,
    failed_source: Mutex<Option<usize>>,
}

impl Transfer<'_> {
    fn cancelled(&self) -> bool {
        self.interrupted.load(Relaxed) || self.entry.cancelled()
    }

    fn checkpoint(&self, force: bool) -> Result<()> {
        if self.total.is_some() {
            let mut c = self.control.lock();
            if force || c.due(self.entry.job.options.auto_save_interval) {
                c.save(&self.sidecar, &self.file)?;
            }
        }
        Ok(())
    }

    fn request(&self, easy: &mut Client, source: usize, span: Option<Range<u64>>) -> Result<()> {
        let job = &self.entry.job;
        let opts = &job.options;
        let url = &self.sources[source];
        let connection = self.entry.connect(url);
        let mut pos = span.as_ref().map_or(0, |s| s.start);
        let end = span.as_ref().map(|s| s.end).or(self.total);
        let capacity = (opts.disk_cache / self.lanes as u64).min(128 * 1024) as usize;
        let mut sink = BufWriter::with_capacity(
            capacity,
            At {
                file: &self.file,
                pos,
            },
        );
        let req = Request {
            opts,
            url,
            head: false,
            span,
            total: self.total,
            etag: if source == self.primary {
                self.meta.etag.as_deref()
            } else {
                None
            },
            limit: opts.max_download_limit.div_ceil(self.lanes as u64),
        };
        let mut pending = 0;
        let result = req.perform(
            easy,
            || self.cancelled(),
            |mut data| {
                if let Some(end) = end {
                    if data.len() as u64 > end - pos {
                        return Err(failure(8, "response longer than requested"));
                    }
                }
                self.manager.throttle(self.entry, data.len())?;
                connection.1.bytes.fetch_add(data.len() as u64, Relaxed);
                self.entry.transferred.fetch_add(data.len() as u64, Relaxed);
                while !data.is_empty() {
                    let n = (self.width - pos % self.width).min(data.len() as u64) as usize;
                    sink.write_all(&data[..n])?;
                    pos += n as u64;
                    pending += n as u64;
                    self.entry.completed.fetch_add(n as u64, Relaxed);
                    data = &data[n..];
                    // The last piece stays provisional until the protocol reports
                    // success (including HTTP framing and FTP completion status).
                    if end.is_some() && Some(pos) != end && pos.is_multiple_of(self.width) {
                        sink.flush()?;
                        self.control.lock().mark((pos - 1) / self.width);
                        pending = 0;
                        self.checkpoint(false)?;
                    }
                }
                Ok(())
            },
        );
        if let Err(e) = result {
            self.entry.completed.fetch_sub(pending, Relaxed);
            return Err(e);
        }
        sink.flush()?;
        if let Some(end) = end {
            if pos != end {
                self.entry.completed.fetch_sub(pending, Relaxed);
                return Err(failure(6, "short response"));
            }
            if pending != 0 {
                self.control.lock().mark((pos - 1) / self.width);
                self.checkpoint(false)?;
            }
        } else {
            self.file.set_len(pos)?;
            self.entry.total.store(pos, Relaxed);
        }
        Ok(())
    }

    fn lane(
        &self,
        easy: &mut Client,
        lane: usize,
        sources: &[usize],
        pieces: Range<u64>,
        ranges: bool,
    ) -> Result<()> {
        let opts = &self.entry.job.options;
        let mut start = pieces.start;
        let mut attempts = 0;
        loop {
            if self.cancelled() {
                return Err(failure(7, "interrupted"));
            }
            let span = if ranges {
                let control = self.control.lock();
                while start < pieces.end && control.has(start) {
                    start += 1;
                }
                if start == pieces.end {
                    return Ok(());
                }
                let mut end = start + 1;
                while end < pieces.end && !control.has(end) {
                    end += 1;
                }
                Some(control.offset(start).max(self.prefix)..control.offset(end))
            } else {
                self.control.lock().reset();
                if attempts > 0 {
                    self.checkpoint(true)?;
                }
                self.entry.completed.store(0, Relaxed);
                None
            };
            let source = if self.lanes == 1 {
                sources[attempts % sources.len()]
            } else {
                sources[lane]
            };
            match self.request(easy, source, span) {
                Ok(()) if !ranges => return Ok(()),
                Ok(()) => attempts = 0,
                Err(err) => {
                    attempts += 1;
                    if ranges && sources.iter().any(|&i| i != source) && !self.cancelled() {
                        self.failed_source.lock().get_or_insert(source);
                        return Err(err);
                    }
                    if self.cancelled()
                        || matches!(exit_code(&err), 7 | 8 | 9 | 17 | 32)
                        || (opts.max_tries != 0 && attempts >= opts.max_tries)
                        || (matches!(exit_code(&err), 3 | 22 | 24) && attempts >= sources.len())
                    {
                        return Err(err);
                    }
                    self.entry.wait(Duration::from_secs(opts.retry_wait))?;
                }
            }
        }
    }

    fn run_lanes(&self, sources: &[usize], ranges: bool, primary: &mut Client) -> Result<()> {
        let count = self.control.lock().count();
        let error = Mutex::new(None);
        let next = AtomicU64::new(0);
        // Give faster mirrors more work on large files. Keep small transfers
        // to one request per lane and avoid tiny requests near the tail.
        let lanes = self.lanes as u64;
        let minimum = self.entry.job.options.min_split_size.max(8 << 20);
        let windows = if ranges && lanes > 1 {
            (self.total.unwrap_or(0) / minimum)
                .clamp(lanes, lanes * 8)
                .min(count)
        } else {
            1
        };
        thread::scope(|scope| -> Result<()> {
            let run = |lane: usize, easy: &mut Client| {
                let edge = |i: u64| count * i / windows;
                while !self.cancelled() {
                    let i = next.fetch_add(1, Relaxed);
                    if i >= windows {
                        break;
                    }
                    if let Err(err) = self.lane(easy, lane, sources, edge(i)..edge(i + 1), ranges) {
                        error.lock().get_or_insert(err);
                        self.interrupted.store(true, Relaxed);
                        break;
                    }
                }
            };
            for lane in 1..self.lanes {
                let mut client = primary.fork()?;
                thread::Builder::new().spawn_scoped(scope, move || run(lane, &mut client))?;
            }
            run(0, primary);
            Ok(())
        })?;
        if let Some(e) = error.into_inner() {
            return Err(e);
        }
        if self.entry.cancelled() {
            return Err(failure(7, "interrupted"));
        }
        Ok(())
    }
}

// A file without a trusted digest or saved validator might be unrelated,
// even when its length matches. Compare the prefix in one pass and append
// only after the entire existing file matches. Never truncate on mismatch.
fn compare_and_append(
    manager: &Manager,
    entry: &Entry,
    client: &mut Client,
    mut file: &File,
    request: Request<'_>,
) -> Result<()> {
    let existing = file.metadata()?.len();
    let mut pos = 0u64;
    let mut scratch = vec![0; 64 * 1024];
    let connection = entry.connect(request.url);
    entry.completed.store(0, Relaxed);
    request.perform(
        client,
        || entry.cancelled(),
        |mut bytes| {
            if request.total.is_some_and(|n| bytes.len() as u64 > n - pos) {
                return Err(failure(8, "response longer than expected"));
            }
            manager.throttle(entry, bytes.len())?;
            entry.transferred.fetch_add(bytes.len() as u64, Relaxed);
            connection.1.bytes.fetch_add(bytes.len() as u64, Relaxed);
            while pos < existing && !bytes.is_empty() {
                let n = (existing - pos).min(bytes.len().min(scratch.len()) as u64) as usize;
                file.read_exact(&mut scratch[..n])?;
                if scratch[..n] != bytes[..n] {
                    return Err(failure(8, "existing bytes differ from remote file"));
                }
                pos += n as u64;
                bytes = &bytes[n..];
            }
            file.write_all(bytes)?;
            pos += bytes.len() as u64;
            entry.completed.store(pos, Relaxed);
            Ok(())
        },
    )?;
    if pos < existing || request.total.is_some_and(|n| n != pos) {
        return Err(failure(8, "remote file is shorter than expected"));
    }
    file.sync_all()?;
    entry.total.store(pos, Relaxed);
    Ok(())
}

pub(crate) fn run(manager: &Manager, entry: &Entry) -> Result<()> {
    let job = &entry.job;
    let opts = &job.options;
    let mut easy = Client::new()?;
    let (primary, mut meta) = probe(entry, &mut easy)?;
    let mut urls = job.sources.clone();
    let mut http_digest = None;
    if opts.enable_metalink && !opts.http_accept_gzip {
        if job.integrity.whole.is_none() {
            http_digest = meta.digest.take();
        }
        // Only accept server-supplied duplicates inside the original origin.
        // Explicit user-provided mirrors can span hosts and protocols.
        if job.integrity.whole.is_some() || http_digest.is_some() {
            for link in meta.duplicates.drain(..) {
                let Ok(mirror) = urls[primary].join(&link) else {
                    continue;
                };
                if mirror.origin() == urls[primary].origin()
                    && mirror.username().is_empty()
                    && mirror.password().is_none()
                    && !urls.contains(&mirror)
                {
                    urls.push(mirror);
                }
            }
        }
    }
    let total = job.size.or(meta.size);
    entry.total.store(total.unwrap_or(0), Relaxed);
    if opts.dry_run {
        return Ok(());
    }
    if entry.cancelled() {
        return Err(failure(7, "interrupted"));
    }
    let mut path = entry.status.lock().path.clone();
    if opts.out.is_none() && path == job.path {
        if let Some(name) = &meta.filename {
            path.set_file_name(name);
        }
    }
    let (path, file, resume, ctrl) = open(entry, &path)?;
    entry.status.lock().path = path.clone();
    let saved_progress = ctrl.exists()?;
    let existing = file.metadata()?.len();
    let identity = Sha256::digest(format!(
        "{}\n{}",
        job.sources[primary],
        meta.etag.as_deref().unwrap_or("")
    ))
    .into();
    let width = job
        .integrity
        .pieces
        .as_ref()
        .map_or(opts.piece_length, |(n, _)| *n);
    let has_digest =
        job.integrity.pieces.is_some() || job.integrity.whole.is_some() || http_digest.is_some();
    if resume && existing > 0 && !saved_progress && !has_digest {
        if total.is_some_and(|n| existing > n) {
            return Err(failure(8, "existing file is larger than remote file"));
        }
        compare_and_append(
            manager,
            entry,
            &mut easy,
            &file,
            Request {
                opts,
                url: &urls[primary],
                head: false,
                span: None,
                total,
                etag: meta.etag.as_deref(),
                limit: opts.max_download_limit,
            },
        )?;
        return check_output(&file, &path);
    }
    let verify = existing > 0
        && (opts.check_integrity || (!saved_progress && job.integrity.pieces.is_some()))
        && total.is_some()
        && (job.integrity.pieces.is_some() || job.integrity.whole.is_some());
    let mut prefix = 0;
    let mut control = if verify {
        let mut c = Control::new(width, total.unwrap(), identity)?;
        check_existing(entry, &file, &mut c)?;
        c
    } else if resume && saved_progress {
        let mut saved = Control::restore(
            &ctrl,
            total.context("cannot resume without length")?,
            existing,
            identity,
        )?;
        if !saved.identified || (!has_digest && meta.etag.is_none()) {
            saved.reset();
        }
        saved
    } else {
        let mut c = Control::new(width, total.unwrap_or(0), identity)?;
        if resume && existing > 0 {
            if total.is_none() && !opts.resume && entry.completed.load(Relaxed) > 0 {
                // A paused stream of unknown length can only be replayed.
                file.set_len(0)?;
            } else {
                if total.is_none() || existing > c.total {
                    return Err(failure(8, "cannot resume this file"));
                }
                prefix = existing;
                let complete = if existing == c.total {
                    c.count()
                } else {
                    existing / c.width
                };
                for i in 0..complete {
                    c.mark(i);
                }
            }
        }
        c
    };
    let completed = control.completed().max(prefix);
    entry.completed.store(completed, Relaxed);
    if !resume {
        file.set_len(0)?;
    }
    if let Some(total) = total {
        control.save(&ctrl, &file)?;
        match opts.file_allocation.as_str() {
            "prealloc" | "falloc" if total > 0 => FileExt::allocate(&file, total)?,
            "trunc" => file.set_len(total)?,
            _ => {}
        }
    }
    let mut sources = Vec::new();
    let mut hosts = HashMap::new();
    let cap = (opts.split as u64)
        .min((total.unwrap_or(0) / opts.min_split_size).max(1))
        .min(control.count().max(1)) as usize;
    let order = (primary..urls.len()).chain(0..primary).collect::<Vec<_>>();
    // Without a digest, different mirrors cannot be assumed byte-identical.
    let ranged_sources = if has_digest { &order[..] } else { &order[..1] };
    for &i in ranged_sources
        .iter()
        .cycle()
        .take(ranged_sources.len() * opts.max_connection_per_server)
    {
        let url = &urls[i];
        let used = hosts.entry(url.host_str()).or_insert(0);
        if *used < opts.max_connection_per_server {
            sources.push(i);
            *used += 1;
        }
        if sources.len() >= cap {
            break;
        }
    }
    let ranges = total.is_some()
        && !opts.http_accept_gzip
        && (completed > 0 || (meta.ranges && sources.len() > 1));
    if !ranges && completed > 0 && Some(completed) != total {
        return Err(failure(8, "cannot resume encoded data"));
    }
    let workers = manager.reserve_workers(if ranges { sources.len() } else { 1 });
    let lanes = workers.count();
    let mut tx = Transfer {
        manager,
        entry,
        file,
        sidecar: ctrl,
        total,
        width: control.width,
        prefix,
        control: Mutex::new(control),
        primary,
        meta,
        lanes,
        sources: urls,
        interrupted: AtomicBool::new(false),
        failed_source: Mutex::new(None),
    };
    if Some(completed) != total || total == Some(0) {
        let mut result = tx.run_lanes(
            if ranges { &sources[..lanes] } else { &order },
            ranges,
            &mut easy,
        );
        // After all writers have joined, retry only missing ranges on another
        // mirror. One lane keeps the original per-host connection cap intact.
        let failed = tx.failed_source.lock().take();
        if ranges && has_digest && opts.max_tries != 1 {
            for &source in &order {
                let retry = result
                    .as_ref()
                    .is_err_and(|e| matches!(exit_code(e), 2 | 3 | 6 | 8 | 22 | 24 | 29));
                if entry.cancelled() || !retry {
                    break;
                }
                if failed == Some(source) || order.len() == 1 {
                    continue;
                }
                tx.lanes = 1;
                tx.interrupted.store(false, Relaxed);
                result = tx.run_lanes(&[source], true, &mut easy);
            }
        }
        if ranges
            && completed == 0
            && !entry.cancelled()
            && result
                .as_ref()
                .is_err_and(|e| matches!(exit_code(e), 3 | 6 | 8 | 22 | 29))
        {
            // A mirror ignored Range, or failed after other lanes completed.
            // Restart with one stream; never append a 200 response to a partial file.
            tx.lanes = 1;
            tx.interrupted.store(false, Relaxed);
            tx.control.lock().reset();
            tx.checkpoint(true)?;
            result = tx.run_lanes(&order, false, &mut easy);
        }
        if let Err(error) = result {
            tx.checkpoint(true)?;
            return Err(error);
        }
    }
    drop(workers);
    if let Some(total) = total {
        ensure!(
            tx.control.lock().completed() == total,
            "incomplete transfer"
        );
        if tx.file.metadata()?.len() != total {
            tx.file.set_len(total)?;
        }
    }
    let verify_file = |tx: &Transfer<'_>| -> Result<()> {
        tx.file.sync_all()?;
        job.integrity.verify(&tx.file, || entry.cancelled())?;
        if let Some(hash) = &http_digest {
            let mut data = &tx.file;
            data.rewind()?;
            if !hash.matches(&mut data, &|| entry.cancelled())? {
                return Err(failure(32, "HTTP digest mismatch"));
            }
        }
        Ok(())
    };
    let mut verification = verify_file(&tx);
    if prefix > 0 && verification.as_ref().is_err_and(|e| exit_code(e) == 32) {
        // A bare prefix was provisional. Retry once without relying on it.
        tx.control.lock().reset();
        tx.checkpoint(true)?;
        tx.prefix = 0;
        tx.lanes = 1;
        tx.run_lanes(&order, false, &mut easy)?;
        verification = verify_file(&tx);
    }
    if let Err(e) = verification {
        if exit_code(&e) == 32 {
            if job.integrity.pieces.is_some() && total.is_some() {
                let mut c = tx.control.lock();
                check_existing(entry, &tx.file, &mut c)?;
                if c.completed() == c.total {
                    c.reset();
                }
            } else {
                tx.control.lock().reset();
            }
        }
        tx.checkpoint(true)?;
        return Err(e);
    }
    check_output(&tx.file, &path)?;
    if total.is_some() {
        tx.sidecar.remove()?;
    }
    Ok(())
}
