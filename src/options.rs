use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use std::{env, ffi::OsString, fs, path::PathBuf};

pub(crate) fn bytes(s: &str) -> Result<u64, String> {
    let s = s.trim_end_matches(['b', 'B']);
    let (n, factor) = match s.as_bytes().last() {
        Some(b'K' | b'k') => (&s[..s.len() - 1], 1024),
        Some(b'M' | b'm') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'G' | b'g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    n.parse::<u64>()
        .ok()
        .and_then(|v| v.checked_mul(factor))
        .ok_or_else(|| "expected a byte count with optional K, M or G suffix".into())
}

fn count(s: &str) -> Result<usize, String> {
    s.parse()
        .ok()
        .filter(|v| (1..=128).contains(v))
        .ok_or_else(|| "expected a number between 1 and 128".into())
}

#[derive(Clone, Parser)]
#[command(
    name = "varno",
    version,
    disable_version_flag = true,
    about,
    args_override_self = true
)]
pub struct Options {
    #[arg(short='v', long, action=clap::ArgAction::Version)]
    pub version: Option<bool>,
    /// Mirrors of one file. Separate independent jobs with --input-file.
    #[arg(value_name = "URI")]
    pub urls: Vec<String>,
    #[arg(short, long, default_value = ".")]
    pub dir: PathBuf,
    #[arg(short, long)]
    pub out: Option<String>,
    #[arg(short, long)]
    pub input_file: Option<PathBuf>,
    #[arg(short = 'M', long)]
    pub metalink_file: Option<PathBuf>,
    #[arg(long)]
    pub select_file: Option<String>,
    #[arg(long)]
    pub metalink_base_uri: Option<String>,
    #[arg(long, default_value_t=true, action=clap::ArgAction::Set)]
    pub metalink_enable_unique_protocol: bool,
    #[arg(long, default_value_t=true, action=clap::ArgAction::Set)]
    pub enable_metalink: bool,
    #[arg(short = 'P', long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub parameterized_uri: bool,
    #[arg(short = 'Z', long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub force_sequential: bool,
    #[arg(short = 'c', long = "continue", action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub resume: bool,
    #[arg(long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub allow_overwrite: bool,
    #[arg(long, default_value_t=true, action=clap::ArgAction::Set)]
    pub auto_file_renaming: bool,
    #[arg(short = 'j', long, default_value_t=5, value_parser=count)]
    pub max_concurrent_downloads: usize,
    #[arg(short = 'x', long, default_value_t=1, value_parser=count)]
    pub max_connection_per_server: usize,
    #[arg(short = 's', long, default_value_t=5, value_parser=count)]
    pub split: usize,
    #[arg(short = 'k', long, default_value="20M", value_parser=bytes)]
    pub min_split_size: u64,
    #[arg(long, default_value="1M", value_parser=bytes)]
    pub piece_length: u64,
    #[arg(long, default_value="0", value_parser=bytes)]
    pub max_download_limit: u64,
    #[arg(long, default_value="0", value_parser=bytes)]
    pub max_overall_download_limit: u64,
    #[arg(long, default_value="16M", value_parser=bytes)]
    pub disk_cache: u64,
    #[arg(long, default_value="none", value_parser=["none", "trunc", "falloc", "prealloc"])]
    pub file_allocation: String,
    #[arg(short = 'm', long, default_value_t = 5)]
    pub max_tries: usize,
    #[arg(long, default_value_t = 1)]
    pub retry_wait: u64,
    #[arg(short = 't', long, default_value_t = 60)]
    pub timeout: u64,
    #[arg(long, default_value_t = 30)]
    pub connect_timeout: u64,
    #[arg(long, default_value_t = 60)]
    pub auto_save_interval: u64,
    #[arg(long)]
    pub checksum: Option<String>,
    #[arg(short='V', long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub check_integrity: bool,
    #[arg(long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub dry_run: bool,
    #[arg(short='U', long, default_value=concat!("varno/", env!("CARGO_PKG_VERSION")))]
    pub user_agent: String,
    #[arg(long)]
    pub header: Vec<String>,
    #[arg(long)]
    pub referer: Option<String>,
    #[arg(long)]
    pub http_user: Option<String>,
    #[arg(long)]
    pub http_passwd: Option<String>,
    #[arg(long)]
    pub ftp_user: Option<String>,
    #[arg(long)]
    pub ftp_passwd: Option<String>,
    #[arg(long)]
    pub all_proxy: Option<String>,
    #[arg(long)]
    pub http_proxy: Option<String>,
    #[arg(long)]
    pub https_proxy: Option<String>,
    #[arg(long)]
    pub ftp_proxy: Option<String>,
    #[arg(long)]
    pub no_proxy: Option<String>,
    #[arg(long)]
    pub all_proxy_user: Option<String>,
    #[arg(long)]
    pub all_proxy_passwd: Option<String>,
    #[arg(long)]
    pub load_cookies: Option<PathBuf>,
    #[arg(long)]
    pub save_cookies: Option<PathBuf>,
    #[arg(long)]
    pub ca_certificate: Option<PathBuf>,
    #[arg(long)]
    pub certificate: Option<PathBuf>,
    #[arg(long)]
    pub private_key: Option<PathBuf>,
    #[arg(long)]
    pub ssh_known_hosts: Option<PathBuf>,
    #[arg(long)]
    pub ssh_private_key: Option<PathBuf>,
    #[arg(long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub http_accept_gzip: bool,
    #[arg(long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub disable_ipv6: bool,
    #[arg(long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub no_netrc: bool,
    #[arg(short='q', long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub quiet: bool,
    #[arg(long, default_value_t=true, action=clap::ArgAction::Set)]
    pub show_console_readout: bool,
    #[arg(long, default_value_t = 60)]
    pub summary_interval: u64,
    #[arg(long)]
    pub save_session: Option<PathBuf>,
    #[arg(long)]
    pub conf_path: Option<PathBuf>,
    #[arg(long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub no_conf: bool,
    #[arg(long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub enable_rpc: bool,
    #[cfg(unix)]
    #[arg(short='D', long, action=clap::ArgAction::Set, default_value_t=false, num_args=0..=1, require_equals=true, default_missing_value="true")]
    pub daemon: bool,
    #[arg(long, default_value_t = 6800)]
    pub rpc_listen_port: u16,
    #[arg(long, hide = true)]
    pub rpc_secret: Option<String>,
    #[arg(long, default_value_t = 10000)]
    pub max_pending_downloads: usize,
    #[arg(long, default_value_t = 1000)]
    pub max_download_result: usize,
}

impl Options {
    pub fn load() -> Result<Self> {
        let args: Vec<OsString> = env::args_os().collect();
        let initial = Self::parse_from(&args);
        if initial.rpc_secret.is_some() {
            eprintln!("warning: --rpc-secret is deprecated; use VARNO_RPC_SECRET instead");
        }
        if initial.no_conf {
            return Ok(initial);
        }
        let mut candidates = Vec::new();
        if let Some(p) = initial.conf_path.as_ref() {
            candidates.push(p.clone());
        } else {
            if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
                let config = env::var_os("XDG_CONFIG_HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home.join(".config"));
                candidates.push(config.join("varno/varno.conf"));
                candidates.push(home.join(".varno/varno.conf"));
                candidates.push(home.join(".aria2/aria2.conf"));
                candidates.push(config.join("aria2/aria2.conf"));
            }
        }
        let Some(path) = candidates
            .into_iter()
            .find(|p| initial.conf_path.is_some() || p.is_file())
        else {
            return Ok(initial);
        };
        let conf = fs::read_to_string(&path).with_context(|| path.display().to_string())?;
        let mut merged = vec![args[0].clone()];
        for line in conf
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let (k, v) = line.split_once('=').unwrap_or((line, "true"));
            merged.push(format!("--{}={}", k.trim(), v.trim()).into());
        }
        merged.extend(args.into_iter().skip(1));
        Ok(Self::try_parse_from(merged)?)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (1..=u32::MAX as u64).contains(&self.piece_length),
            "invalid piece length"
        );
        ensure!(self.min_split_size > 0, "min-split-size must be positive");
        ensure!(
            (1..=128).contains(&self.split)
                && (1..=128).contains(&self.max_connection_per_server)
                && (1..=128).contains(&self.max_concurrent_downloads),
            "invalid connection limit"
        );
        for header in &self.header {
            let (key, _) = header
                .split_once(':')
                .context("expected header name:value")?;
            ensure!(!header.contains(['\n', '\r']), "invalid header");
            ensure!(
                !matches!(
                    key.trim().to_ascii_lowercase().as_str(),
                    "range"
                        | "if-range"
                        | "if-match"
                        | "accept-encoding"
                        | "content-length"
                        | "transfer-encoding"
                ),
                "transfer headers are controlled by the engine"
            );
        }
        Ok(())
    }

    pub(crate) fn set(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "dir" => self.dir = value.into(),
            "out" => self.out = Some(value.into()),
            "checksum" => self.checksum = Some(value.into()),
            "check-integrity" => self.check_integrity = value.parse()?,
            "header" => self.header.push(value.into()),
            "referer" => self.referer = Some(value.into()),
            "user-agent" => self.user_agent = value.into(),
            "continue" => self.resume = value.parse()?,
            "allow-overwrite" => self.allow_overwrite = value.parse()?,
            "auto-file-renaming" => self.auto_file_renaming = value.parse()?,
            "split" => self.split = count(value).map_err(anyhow::Error::msg)?,
            "max-connection-per-server" => {
                self.max_connection_per_server = count(value).map_err(anyhow::Error::msg)?
            }
            "min-split-size" => self.min_split_size = bytes(value).map_err(anyhow::Error::msg)?,
            "piece-length" => self.piece_length = bytes(value).map_err(anyhow::Error::msg)?,
            "max-download-limit" => {
                self.max_download_limit = bytes(value).map_err(anyhow::Error::msg)?
            }
            "max-tries" => self.max_tries = value.parse()?,
            "retry-wait" => self.retry_wait = value.parse()?,
            "timeout" => self.timeout = value.parse()?,
            "select-file" => self.select_file = Some(value.into()),
            _ => bail!("unsupported per-download option: {key}"),
        }
        Ok(())
    }
}
