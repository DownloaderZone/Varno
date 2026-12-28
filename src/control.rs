//! Version 1 aria2 progress files. Only complete, flushed pieces are recorded.
use crate::failure;
use anyhow::{ensure, Context, Result};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

pub(crate) fn sidecar(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".aria2");
    name.into()
}

pub(crate) struct Checkpoint {
    pub path: PathBuf,
    #[cfg(unix)]
    pub directory: File,
    #[cfg(windows)]
    pub _parents: Vec<File>,
}

impl Checkpoint {
    #[cfg(unix)]
    fn name(&self) -> &std::ffi::OsStr {
        self.path.file_name().expect("checkpoint filename")
    }

    fn read(&self) -> Result<File> {
        #[cfg(unix)]
        let file = {
            use rustix::fs::{openat, Mode, OFlags};
            let flags = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
            let fd = openat(&self.directory, self.name(), flags, Mode::empty());
            File::from(fd.map_err(std::io::Error::from)?)
        };
        #[cfg(windows)]
        let file = {
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(0x00200000)
                .open(&self.path)?;
            ensure!(
                file.metadata()?.file_attributes() & 0x400 == 0,
                "reparse point"
            );
            file
        };
        ensure!(file.metadata()?.is_file(), "invalid progress file");
        Ok(file)
    }

    pub fn exists(&self) -> Result<bool> {
        match self.read() {
            Ok(_) => Ok(true),
            Err(e) => match e.downcast_ref::<std::io::Error>() {
                Some(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                _ => Err(e),
            },
        }
    }

    #[cfg(unix)]
    fn write(&self, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
        use rustix::fs::{openat, renameat, unlinkat, AtFlags, Mode, OFlags};
        let dir = &self.directory;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)?;
        let tmp = format!(".varno-{}", hex::encode(nonce));
        let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC;
        let mut file = File::from(openat(dir, &tmp, flags, Mode::from_raw_mode(0o600))?);
        let result = (|| -> Result<()> {
            write(&mut file)?;
            file.sync_all()?;
            renameat(dir, &tmp, dir, self.name())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = unlinkat(dir, &tmp, AtFlags::empty());
        }
        result?;
        dir.sync_all()?;
        Ok(())
    }

    #[cfg(windows)]
    fn write(&self, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
        atomic_write(&self.path, false, write)
    }

    pub fn remove(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use rustix::fs::{unlinkat, AtFlags};
            unlinkat(&self.directory, self.name(), AtFlags::empty())?;
            self.directory.sync_all()?;
        }
        #[cfg(windows)]
        std::fs::remove_file(&self.path)?;
        Ok(())
    }
}

pub(crate) fn private_write(
    path: &Path,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    atomic_write(path, true, write)
}

fn atomic_write(
    path: &Path,
    private: bool,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let mut temp = if private {
        private_temp(parent)?
    } else {
        NamedTempFile::new_in(parent)?
    };
    write(temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    let saved = temp.persist(path).map_err(|e| e.error)?;
    #[cfg(windows)]
    if private {
        confirm_private(path, &saved, active_rpc_key_acl::check_key_file_acl)?;
    }
    drop(saved);
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(any(windows, test))]
fn confirm_private(
    path: &Path,
    saved: &File,
    check: impl FnOnce(&File) -> Result<(), String>,
) -> Result<()> {
    if let Err(reason) = check(saved) {
        // Erase through the same open handle even if the name was moved.
        saved.set_len(0)?;
        saved.sync_all()?;
        std::fs::remove_file(path).context("cannot remove unverified private file")?;
        anyhow::bail!("private file ACL rejected: {reason}");
    }
    Ok(())
}

fn private_temp(parent: &Path) -> Result<NamedTempFile> {
    #[cfg(unix)]
    {
        Ok(NamedTempFile::new_in(parent)?)
    }
    #[cfg(windows)]
    {
        use active_rpc_key_acl::{check_key_file_acl, restrict_key_file_acl};
        use std::os::windows::fs::OpenOptionsExt;
        let temp = tempfile::Builder::new().make_in(parent, |name| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                // GENERIC_READ | GENERIC_WRITE | WRITE_DAC. Deny data access
                // to other handles until the inherited ACL has been replaced.
                .access_mode(0xc0040000)
                .share_mode(4)
                .open(name)
        })?;
        let file = temp.as_file();
        restrict_key_file_acl(file)
            .and_then(|()| check_key_file_acl(file))
            .map_err(anyhow::Error::msg)?;
        Ok(temp)
    }
}

pub(crate) struct Control {
    pub width: u64,
    pub total: u64,
    bits: Vec<u8>,
    identity: [u8; 32],
    pub identified: bool,
    last: Instant,
}

static BITMAP_BYTES: AtomicUsize = AtomicUsize::new(0);
const BUDGET: usize = 64 << 20;

impl Drop for Control {
    fn drop(&mut self) {
        BITMAP_BYTES.fetch_sub(self.bits.len(), Relaxed);
    }
}

impl Control {
    pub fn new(width: u64, total: u64, identity: [u8; 32]) -> Result<Self> {
        ensure!(
            (1..=u32::MAX as u64).contains(&width),
            "invalid piece length"
        );
        let bytes = total.div_ceil(width).div_ceil(8);
        ensure!(
            bytes <= 8 * 1024 * 1024,
            "too many pieces; increase --piece-length"
        );
        let bytes = bytes as usize;
        BITMAP_BYTES
            .try_update(Relaxed, Relaxed, |n| {
                (n + bytes <= BUDGET).then_some(n + bytes)
            })
            .map_err(|_| failure(1, "checkpoint memory budget exhausted"))?;
        let mut bits = Vec::new();
        if let Err(e) = bits.try_reserve_exact(bytes) {
            BITMAP_BYTES.fetch_sub(bytes, Relaxed);
            return Err(e.into());
        }
        bits.resize(bytes, 0);
        Ok(Self {
            width,
            total,
            identity,
            identified: false,
            bits,
            last: Instant::now(),
        })
    }

    #[cfg(test)]
    fn load(path: &Path, total: u64, existing: u64, identity: [u8; 32]) -> Result<Self> {
        Self::decode(File::open(path)?, total, existing, identity)
    }

    pub fn restore(
        ctrl: &Checkpoint,
        total: u64,
        existing: u64,
        identity: [u8; 32],
    ) -> Result<Self> {
        Self::decode(ctrl.read()?, total, existing, identity)
    }

    fn decode(mut file: File, total: u64, existing: u64, identity: [u8; 32]) -> Result<Self> {
        let mut header = [0u8; 34];
        file.read_exact(&mut header)?;
        ensure!(
            header[0] == 0 && header[1] <= 1 && header[2..10] == [0; 8],
            "unsupported aria2 control format"
        );
        // Legacy version 0 was written in the host byte order.
        let native = header[1] == 0;
        let u32_field = |a| {
            if native {
                u32::from_ne_bytes(a)
            } else {
                u32::from_be_bytes(a)
            }
        };
        let width = u32_field(header[10..14].try_into()?) as u64;
        let size = header[14..22].try_into()?;
        let saved_total = if native {
            u64::from_ne_bytes(size)
        } else {
            u64::from_be_bytes(size)
        };
        if existing > total {
            return Err(failure(8, "destination exceeds remote length"));
        }
        if saved_total != total {
            return Err(failure(8, "remote length changed"));
        }
        let mut map = Self::new(width, total, identity)?;
        ensure!(
            u32_field(header[30..34].try_into()?) as usize == map.bits.len(),
            "invalid progress bitmap"
        );
        file.read_exact(&mut map.bits)?;
        let unused = (8 - map.count() % 8) % 8;
        if unused != 0 {
            ensure!(
                map.bits.last().copied().unwrap_or(0) & ((1u8 << unused) - 1) == 0,
                "invalid padding in progress file"
            );
        }
        let mut count = [0; 4];
        file.read_exact(&mut count)?;
        // A legacy in-flight record contains index, length and block bitmap.
        // Never trust a partial block or seek past a malformed record to a tag.
        let records = u32_field(count) as u64;
        if records > map.count().min(65536) {
            map.reset();
            return Ok(map);
        }
        let mut budget = 8 << 20;
        for _ in 0..records {
            let mut fields = [0; 12];
            file.read_exact(&mut fields)?;
            let index = u32_field(fields[..4].try_into()?) as u64;
            let len = u32_field(fields[4..8].try_into()?) as u64;
            let bytes = u32_field(fields[8..].try_into()?) as u64;
            if index >= map.count() || len == 0 || len > width || bytes == 0 || bytes > budget {
                map.reset();
                return Ok(map);
            }
            budget -= bytes;
            let copied = std::io::copy(&mut (&file).take(bytes), &mut std::io::sink())?;
            ensure!(copied == bytes, "truncated in-flight bitmap");
            map.bits[(index / 8) as usize] &= !(128 >> (index % 8));
        }
        let mut trailer = Vec::new();
        file.take(37).read_to_end(&mut trailer)?;
        if !trailer.is_empty()
            && (trailer.len() != 36 || &trailer[..4] != b"A2RS" || trailer[4..] != identity)
        {
            return Err(failure(
                8,
                "source or validator changed; refusing to combine versions",
            ));
        }
        map.identified = !trailer.is_empty();
        for i in (existing / map.width)..map.count() {
            if map.has(i) && map.offset(i + 1) > existing {
                return Err(failure(8, "partial file shorter than saved progress"));
            }
        }
        Ok(map)
    }

    pub fn count(&self) -> u64 {
        self.total.div_ceil(self.width)
    }
    pub fn offset(&self, i: u64) -> u64 {
        i.saturating_mul(self.width).min(self.total)
    }
    pub fn has(&self, i: u64) -> bool {
        self.bits[(i / 8) as usize] & (128 >> (i % 8)) != 0
    }
    pub fn mark(&mut self, i: u64) {
        self.bits[(i / 8) as usize] |= 128 >> (i % 8);
    }
    pub fn reset(&mut self) {
        self.bits.fill(0);
    }
    pub fn completed(&self) -> u64 {
        let n = self.count();
        if n == 0 {
            return 0;
        }
        let mut count: u64 = self.bits.iter().map(|b| b.count_ones() as u64).sum();
        if self.has(n - 1) {
            count -= 1;
            count * self.width + (self.total - self.offset(n - 1))
        } else {
            count * self.width
        }
    }
    pub fn due(&self, seconds: u64) -> bool {
        seconds > 0 && self.last.elapsed() >= Duration::from_secs(seconds)
    }
    pub fn save(&mut self, ctrl: &Checkpoint, data: &File) -> Result<()> {
        data.sync_data()?;
        // The progress map contains a source digest and bitmap, never the URL.
        ctrl.write(|file| {
            file.write_all(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0])?;
            file.write_all(&(self.width as u32).to_be_bytes())?;
            file.write_all(&self.total.to_be_bytes())?;
            file.write_all(&0u64.to_be_bytes())?;
            file.write_all(&(self.bits.len() as u32).to_be_bytes())?;
            file.write_all(&self.bits)?;
            file.write_all(&0u32.to_be_bytes())?;
            file.write_all(b"A2RS")?;
            file.write_all(&self.identity)?;
            Ok(())
        })?;
        self.last = Instant::now();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_acl_recheck_erases_persisted_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private");
        let mut file = File::create(&path).unwrap();
        file.write_all(b"fixture secret").unwrap();
        assert!(confirm_private(&path, &file, |_| Err("fixture".into())).is_err());
        assert_eq!(file.metadata().unwrap().len(), 0);
        assert!(!path.exists());
    }

    #[test]
    fn reject_oversized_bitmap_before_allocation() {
        assert!(Control::new(1, (64 << 20) + 1, [0; 32]).is_err());
    }

    #[test]
    fn cpp_control_file() {
        let size = 80 * 1024;
        let c = Control::load(
            Path::new("tests/fixtures/load-nonBt-v0001.aria2"),
            size,
            size,
            [0; 32],
        )
        .unwrap();
        assert_eq!(c.width, 1024);
        assert!(!c.identified);
        assert_eq!(c.completed(), 77 * 1024);
        assert!(!c.has(1) && !c.has(2));
        assert!(!c.has(79));
    }

    #[test]
    fn validate_identity_after_in_flight_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy");
        let mut bytes = include_bytes!("../tests/fixtures/load-nonBt-v0001.aria2").to_vec();
        bytes.extend(*b"A2RS");
        bytes.extend([3; 32]);
        std::fs::write(&path, &bytes).unwrap();
        let load = |tag| Control::load(&path, 81920, 81920, [tag; 32]);
        let map = load(3).unwrap();
        assert!(map.identified && map.has(0) && !map.has(1) && !map.has(2));
        assert!(load(4).is_err());
        std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(load(3).is_err());
        bytes.push(0);
        std::fs::write(&path, bytes).unwrap();
        assert!(load(3).is_err());
    }

    #[test]
    fn round_trip_rejects_mismatched_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.aria2");
        let data = tempfile::tempfile().unwrap();
        data.set_len(93).unwrap();
        let mut map = Control::new(10, 93, [1; 32]).unwrap();
        map.mark(0);
        map.mark(9);
        let ctrl = Checkpoint {
            path: path.clone(),
            #[cfg(unix)]
            directory: File::open(dir.path()).unwrap(),
            #[cfg(windows)]
            _parents: Vec::new(),
        };
        map.save(&ctrl, &data).unwrap();
        assert_eq!(
            Control::load(&path, 93, 93, [1; 32]).unwrap().completed(),
            13
        );
        assert!(Control::load(&path, 93, 93, [2; 32]).is_err());
        assert!(Control::load(&path, 93, 92, [1; 32]).is_err());
        assert!(Control::load(&path, 94, 93, [1; 32]).is_err());
    }
}
