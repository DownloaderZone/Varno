use crate::{control::private_write, download, exit_code, Job, Options};
use anyhow::{bail, ensure, Context, Result};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::{BTreeMap, VecDeque},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering::Relaxed},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Waiting,
    Active,
    Paused,
    Complete,
    Error,
    Removed,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Complete => "complete",
            Self::Error => "error",
            Self::Removed => "removed",
        }
    }
    pub fn finished(self) -> bool {
        matches!(self, Self::Complete | Self::Error | Self::Removed)
    }
}

pub(crate) struct Status {
    pub state: State,
    pub path: PathBuf,
    pub code: u8,
    pub message: String,
    pub started: Instant,
    pub elapsed: Duration,
}

pub(crate) struct Entry {
    pub id: String,
    pub job: Job,
    pub status: Mutex<Status>,
    pub total: AtomicU64,
    pub completed: AtomicU64,
    pub transferred: AtomicU64,
    pub connections: Mutex<Vec<Arc<Connection>>>,
    stop: AtomicU8,
}

pub(crate) struct Connection {
    pub uri: url::Url,
    pub started: Instant,
    pub bytes: AtomicU64,
}

pub(crate) struct ActiveConnection<'a>(&'a Entry, pub Arc<Connection>);

impl Drop for ActiveConnection<'_> {
    fn drop(&mut self) {
        self.0
            .connections
            .lock()
            .retain(|c| !Arc::ptr_eq(c, &self.1));
    }
}

impl Entry {
    pub fn connect(&self, uri: &url::Url) -> ActiveConnection<'_> {
        let c = Arc::new(Connection {
            uri: uri.clone(),
            started: Instant::now(),
            bytes: AtomicU64::new(0),
        });
        self.connections.lock().push(c.clone());
        ActiveConnection(self, c)
    }
    pub fn cancelled(&self) -> bool {
        self.stop.load(Relaxed) != 0
    }

    pub fn speed(&self, status: &Status) -> u64 {
        if status.state != State::Active {
            return 0;
        }
        (self.transferred.load(Relaxed) as f64 / status.started.elapsed().as_secs_f64().max(0.001))
            as u64
    }

    pub fn wait(&self, duration: Duration) -> Result<()> {
        let start = Instant::now();
        while start.elapsed() < duration {
            if self.cancelled() {
                return Err(crate::failure(7, "interrupted"));
            }
            thread::sleep(
                duration
                    .saturating_sub(start.elapsed())
                    .min(Duration::from_millis(100)),
            );
        }
        Ok(())
    }
}

struct Queue {
    entries: BTreeMap<String, Arc<Entry>>,
    waiting: VecDeque<Arc<Entry>>,
    history: VecDeque<String>,
    stopped: u64,
    next: u64,
    active: usize,
    extra_workers: usize,
    result: u8,
}

struct Inner {
    queue: Mutex<Queue>,
    wake: Condvar,
    shutdown: AtomicBool,
    running: AtomicBool,
    options: Options,
    concurrent: AtomicUsize,
    overall_limit: AtomicU64,
    next_byte: Mutex<Instant>,
    pub events: tokio::sync::broadcast::Sender<(&'static str, String)>,
}

/// A session accepts jobs from the CLI, library and RPC through the same queue.
#[derive(Clone)]
pub struct Manager(Arc<Inner>);

pub(crate) struct Workers<'a> {
    inner: &'a Inner,
    extra: usize,
}

impl Workers<'_> {
    pub fn count(&self) -> usize {
        1 + self.extra
    }
}

impl Drop for Workers<'_> {
    fn drop(&mut self) {
        self.inner.queue.lock().extra_workers -= self.extra;
        self.inner.wake.notify_all();
    }
}

impl Manager {
    pub fn new(mut options: Options) -> Self {
        options.urls.clear();
        Self(Arc::new(Inner {
            queue: Mutex::new(Queue {
                entries: BTreeMap::new(),
                waiting: VecDeque::new(),
                history: VecDeque::new(),
                stopped: 0,
                next: 1,
                active: 0,
                extra_workers: 0,
                result: 0,
            }),
            wake: Condvar::new(),
            shutdown: AtomicBool::new(false),
            running: AtomicBool::new(false),
            concurrent: AtomicUsize::new(options.max_concurrent_downloads.clamp(1, 128)),
            overall_limit: AtomicU64::new(options.max_overall_download_limit),
            options,
            next_byte: Mutex::new(Instant::now()),
            events: tokio::sync::broadcast::channel(256).0,
        }))
    }

    pub(crate) fn opts(&self) -> &Options {
        &self.0.options
    }
    pub(crate) fn reserve_workers(&self, wanted: usize) -> Workers<'_> {
        let mut q = self.0.queue.lock();
        let concurrent = self.0.concurrent.load(Relaxed).clamp(1, 128);
        let available = 128usize.saturating_sub(q.active + q.extra_workers);
        let extra = wanted
            .min(128 / concurrent)
            .saturating_sub(1)
            .min(available);
        q.extra_workers += extra;
        Workers {
            inner: &self.0,
            extra,
        }
    }
    pub(crate) fn limits(&self, options: &Options) {
        self.0
            .concurrent
            .store(options.max_concurrent_downloads, Relaxed);
        self.0
            .overall_limit
            .store(options.max_overall_download_limit, Relaxed);
        self.0.wake.notify_all();
    }
    pub(crate) fn events(&self) -> tokio::sync::broadcast::Receiver<(&'static str, String)> {
        self.0.events.subscribe()
    }
    pub(crate) fn throttle(&self, entry: &Entry, bytes: usize) -> Result<()> {
        let limit = self.0.overall_limit.load(Relaxed);
        if limit == 0 {
            return Ok(());
        }
        let delay = {
            let mut next = self.0.next_byte.lock();
            let now = Instant::now();
            *next = (*next).max(now) + Duration::from_secs_f64(bytes as f64 / limit as f64);
            next.saturating_duration_since(now)
        };
        entry.wait(delay)
    }

    pub fn add(&self, job: Job) -> Result<String> {
        self.enqueue(job, None)
    }

    pub(crate) fn enqueue(&self, job: Job, position: Option<usize>) -> Result<String> {
        self.enqueue_many(vec![job], position)
            .map(|mut ids| ids.remove(0))
    }

    pub(crate) fn enqueue_many(
        &self,
        jobs: Vec<Job>,
        position: Option<usize>,
    ) -> Result<Vec<String>> {
        let mut q = self.0.queue.lock();
        ensure!(!self.stopping(), "session shutting down");
        let pending = q.entries.len().saturating_sub(q.history.len());
        ensure!(
            jobs.len() <= self.opts().max_pending_downloads.saturating_sub(pending),
            "download queue full"
        );
        let mut ids = Vec::with_capacity(jobs.len());
        for (i, job) in jobs.into_iter().enumerate() {
            let pos = position.map(|n| n.saturating_add(i));
            ids.push(Self::insert(&mut q, job, pos));
        }
        self.0.wake.notify_all();
        Ok(ids)
    }

    fn insert(q: &mut Queue, job: Job, position: Option<usize>) -> String {
        let id = format!("{:016x}", q.next);
        q.next += 1;
        let status = Status {
            state: State::Waiting,
            path: job.path.clone(),
            code: 0,
            message: String::new(),
            started: Instant::now(),
            elapsed: Duration::ZERO,
        };
        let entry = Arc::new(Entry {
            id: id.clone(),
            job,
            status: Mutex::new(status),
            stop: AtomicU8::new(0),
            total: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            transferred: AtomicU64::new(0),
            connections: Mutex::new(Vec::new()),
        });
        q.entries.insert(id.clone(), entry.clone());
        let index = position.unwrap_or(q.waiting.len()).min(q.waiting.len());
        q.waiting.insert(index, entry);
        id
    }

    pub(crate) fn entries(&self) -> Vec<Arc<Entry>> {
        self.0.queue.lock().entries.values().cloned().collect()
    }
    pub(crate) fn waiting(&self) -> Vec<Arc<Entry>> {
        let q = self.0.queue.lock();
        q.waiting
            .iter()
            .chain(
                q.entries
                    .values()
                    .filter(|e| e.status.lock().state == State::Paused),
            )
            .cloned()
            .collect()
    }
    pub(crate) fn history(&self) -> Vec<Arc<Entry>> {
        let q = self.0.queue.lock();
        q.history
            .iter()
            .filter_map(|id| q.entries.get(id).cloned())
            .collect()
    }
    pub(crate) fn clear_results(&self, gid: Option<&str>) -> Result<()> {
        let mut q = self.0.queue.lock();
        if let Some(gid) = gid {
            ensure!(
                q.history.iter().any(|id| id == gid),
                "not a stopped download"
            );
            q.history.retain(|id| id != gid);
            q.entries.remove(gid);
        } else {
            while let Some(id) = q.history.pop_front() {
                q.entries.remove(&id);
            }
        }
        Ok(())
    }
    pub(crate) fn reposition(&self, gid: &str, offset: i64, how: &str) -> Result<usize> {
        let mut q = self.0.queue.lock();
        let index = q
            .waiting
            .iter()
            .position(|e| e.id == gid)
            .context("not waiting")?;
        let last = q.waiting.len() - 1;
        let base = match how {
            "POS_SET" => 0,
            "POS_CUR" => index,
            "POS_END" => last,
            _ => bail!("invalid position mode"),
        };
        let new = (base as i64).saturating_add(offset).clamp(0, last as i64) as usize;
        let entry = q.waiting.remove(index).context("unknown GID")?;
        q.waiting.insert(new, entry);
        Ok(new)
    }
    pub(crate) fn replace(&self, old: &Arc<Entry>, job: Job) -> Result<()> {
        let mut q = self.0.queue.lock();
        ensure!(
            q.entries.get(&old.id).is_some_and(|e| Arc::ptr_eq(e, old)),
            "job changed"
        );
        let s = old.status.lock();
        ensure!(
            matches!(s.state, State::Waiting | State::Paused),
            "pause the download before editing it"
        );
        let path = if old.job.path == job.path {
            s.path.clone()
        } else {
            job.path.clone()
        };
        let entry = Arc::new(Entry {
            id: old.id.clone(),
            job,
            stop: AtomicU8::new(0),
            status: Mutex::new(Status {
                state: s.state,
                path,
                code: 0,
                message: String::new(),
                started: Instant::now(),
                elapsed: Duration::ZERO,
            }),
            total: AtomicU64::new(old.total.load(Relaxed)),
            completed: AtomicU64::new(old.completed.load(Relaxed)),
            connections: Mutex::new(Vec::new()),
            transferred: AtomicU64::new(0),
        });
        if let Some(slot) = q.waiting.iter_mut().find(|e| e.id == old.id) {
            *slot = entry.clone();
        }
        q.entries.insert(old.id.clone(), entry);
        Ok(())
    }
    pub(crate) fn stopped(&self) -> u64 {
        self.0.queue.lock().stopped
    }
    pub(crate) fn find(&self, id: &str) -> Result<Arc<Entry>> {
        ensure!(!id.is_empty(), "missing GID");
        let q = self.0.queue.lock();
        if let Some(e) = q.entries.get(id) {
            return Ok(e.clone());
        }
        let mut matches = q.entries.values().filter(|e| e.id.starts_with(id));
        let entry = matches.next().context("unknown GID")?;
        ensure!(matches.next().is_none(), "ambiguous GID");
        Ok(entry.clone())
    }

    pub fn status(&self, id: &str) -> Result<(State, PathBuf, u64, u64)> {
        let e = self.find(id)?;
        let s = e.status.lock();
        Ok((
            s.state,
            s.path.clone(),
            e.completed.load(Relaxed),
            e.total.load(Relaxed),
        ))
    }

    pub fn change(&self, id: &str, target: State) -> Result<()> {
        let entry = self.find(id)?;
        let mut queue = self.0.queue.lock();
        ensure!(
            queue
                .entries
                .get(&entry.id)
                .is_some_and(|e| Arc::ptr_eq(e, &entry)),
            "job changed"
        );
        let mut status = entry.status.lock();
        match (status.state, target) {
            (State::Active, State::Paused) => entry.stop.store(1, Relaxed),
            (State::Active, State::Removed) => entry.stop.store(2, Relaxed),
            (State::Paused, State::Waiting) => {
                entry.stop.store(0, Relaxed);
                status.state = target;
                queue.waiting.push_back(entry.clone());
            }
            (State::Paused | State::Waiting, State::Removed) | (State::Waiting, State::Paused) => {
                queue.waiting.retain(|e| e.id != entry.id);
                status.state = target;
                if target.finished() {
                    self.archive(&mut queue, &entry);
                }
            }
            _ => bail!("invalid state transition"),
        }
        self.0.wake.notify_all();
        Ok(())
    }

    pub fn stopping(&self) -> bool {
        self.0.shutdown.load(Relaxed)
    }
    pub fn shutdown(&self) {
        self.0.shutdown.store(true, Relaxed);
        let q = self.0.queue.lock();
        for entry in q.entries.values() {
            if entry.status.lock().state == State::Active {
                let _ = entry.stop.compare_exchange(0, 1, Relaxed, Relaxed);
            }
        }
        self.0.wake.notify_all();
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let entries = self.entries();
        private_write(path, |file| {
            for e in entries {
                let s = e.status.lock();
                if matches!(s.state, State::Complete | State::Removed) {
                    continue;
                }
                let dir = s.path.parent().context("invalid path")?.to_string_lossy();
                let name = s
                    .path
                    .file_name()
                    .context("invalid name")?
                    .to_string_lossy();
                ensure!(!dir.contains(['\n', '\r']), "invalid session directory");
                for (i, u) in e.job.sources.iter().enumerate() {
                    if i > 0 {
                        write!(file, "\t")?;
                    }
                    let mut saved = u.clone();
                    let _ = saved.set_password(None);
                    let _ = saved.set_username("");
                    write!(file, "{saved}")?;
                }
                writeln!(file, "\n  dir={dir}\n  out={name}\n  continue=true")?;
                if let Some(hash) = &e.job.integrity.whole {
                    writeln!(
                        file,
                        "  checksum={}={}",
                        hash.algorithm,
                        hex::encode(&hash.expected)
                    )?;
                }
            }
            Ok(())
        })
    }

    fn archive(&self, queue: &mut Queue, entry: &Entry) {
        queue.stopped += 1;
        queue.history.push_back(entry.id.clone());
        while queue.history.len() > self.opts().max_download_result {
            if let Some(id) = queue.history.pop_front() {
                queue.entries.remove(&id);
            }
        }
    }

    fn finish(&self, entry: &Entry, result: Result<()>) {
        let mut q = self.0.queue.lock();
        q.active -= 1;
        let mut s = entry.status.lock();
        s.elapsed = s.started.elapsed();
        let (state, event) = match (entry.stop.load(Relaxed), result) {
            (_, Ok(())) => (State::Complete, "aria2.onDownloadComplete"),
            (2, _) => (State::Removed, "aria2.onDownloadStop"),
            (1, _) => (State::Paused, "aria2.onDownloadPause"),
            (_, Err(e)) => {
                s.code = exit_code(&e);
                s.message = format!("{e:#}");
                q.result = s.code;
                (State::Error, "aria2.onDownloadError")
            }
        };
        s.state = state;
        if !self.opts().quiet {
            eprintln!(
                "[{}] {} {} {}",
                entry.id,
                state.name(),
                s.path.display(),
                s.message
            );
        }
        let _ = self.0.events.send((event, entry.id.clone()));
        drop(s);
        if state.finished() {
            self.archive(&mut q, entry);
        }
        self.0.wake.notify_all();
    }

    /// Run until all jobs finish, or until shutdown for a persistent session.
    pub fn run(&self, persistent: bool) -> Result<u8> {
        ensure!(
            !self.0.running.swap(true, Relaxed),
            "session already running"
        );
        let mut q = self.0.queue.lock();
        let mut last_summary = Instant::now();
        let mut last_readout = Instant::now();
        loop {
            if !self.stopping()
                && q.active < self.0.concurrent.load(Relaxed)
                && q.active + q.extra_workers < 128
            {
                if let Some(entry) = q.waiting.pop_front() {
                    {
                        let mut s = entry.status.lock();
                        s.state = State::Active;
                        s.started = Instant::now();
                    }
                    entry.transferred.store(0, Relaxed);
                    q.active += 1;
                    drop(q);
                    let manager = self.clone();
                    let job = entry.clone();
                    let _ = self
                        .0
                        .events
                        .send(("aria2.onDownloadStart", job.id.clone()));
                    let start = thread::Builder::new()
                        .name(format!("download-{}", job.id))
                        .spawn(move || {
                            let result =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    download::run(&manager, &job)
                                }))
                                .unwrap_or_else(|_| {
                                    Err(anyhow::anyhow!("download worker panicked"))
                                });
                            manager.finish(&job, result);
                        });
                    if let Err(e) = start {
                        self.finish(&entry, Err(e.into()));
                    }
                    q = self.0.queue.lock();
                    continue;
                }
            }
            if q.active == 0 && (!persistent || self.stopping()) {
                break;
            }
            if !self.opts().quiet
                && q.active > 0
                && last_readout.elapsed() >= Duration::from_secs(1)
            {
                last_readout = Instant::now();
                let interval = self.opts().summary_interval;
                let summary = interval > 0 && last_summary.elapsed().as_secs() >= interval;
                if summary {
                    last_summary = Instant::now();
                }
                if self.opts().show_console_readout || summary {
                    for e in q.entries.values() {
                        let s = e.status.lock();
                        if s.state != State::Active {
                            continue;
                        }
                        eprintln!(
                            "[{}] {} / {} B  {} B/s  {}",
                            e.id,
                            e.completed.load(Relaxed),
                            e.total.load(Relaxed),
                            e.speed(&s),
                            s.path.display()
                        );
                    }
                }
            }
            self.0.wake.wait_for(&mut q, Duration::from_secs(1));
        }
        let result = if self.stopping() && !persistent {
            7
        } else {
            q.result
        };
        drop(q);
        self.0.running.store(false, Relaxed);
        if let Some(path) = &self.opts().save_session {
            self.save(path)?;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn changing_concurrency_respects_live_reservations() {
        let mut opts = Options::try_parse_from(["varno", "-j2"]).unwrap();
        let manager = Manager::new(opts.clone());
        manager.0.queue.lock().active = 2;
        let first = manager.reserve_workers(128);
        assert_eq!(first.count(), 64);
        opts.max_concurrent_downloads = 1;
        manager.limits(&opts);
        let second = manager.reserve_workers(128);
        assert_eq!(first.count() + second.count(), 128);
        drop((first, second));
        assert_eq!(manager.0.queue.lock().extra_workers, 0);
    }
}
