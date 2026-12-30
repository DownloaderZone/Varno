use crate::{failure, Options};
use anyhow::{ensure, Context, Result};
use percent_encoding::percent_decode_str;
use reqwest_cookie_store::CookieStoreMutex;
use std::{
    fs::File,
    io::BufReader,
    ops::Range,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{runtime::Runtime, time::timeout};
use url::Url;

mod files;
mod http;

fn bypass_all(opts: &Options) -> bool {
    opts.no_proxy
        .as_deref()
        .is_some_and(|list| list.split(',').any(|s| s.trim() == "*"))
}

#[derive(Default)]
pub(crate) struct Metadata {
    pub size: Option<u64>,
    pub etag: Option<String>,
    pub ranges: bool,
    pub filename: Option<String>,
    pub digest: Option<crate::hash::Hash>,
    pub duplicates: Vec<String>,
}

pub(crate) struct Request<'a> {
    pub opts: &'a Options,
    pub url: &'a Url,
    pub head: bool,
    pub span: Option<Range<u64>>,
    pub total: Option<u64>,
    pub etag: Option<&'a str>,
    pub limit: u64,
}

// Each transfer worker drives its own I/O; no background thread pool per lane.
pub(crate) struct Client {
    runtime: Runtime,
    // Keep automatic decompression out of byte-range responses.
    http: [Option<reqwest::Client>; 2],
    cookies: Option<Arc<CookieStoreMutex>>,
}

impl Client {
    pub fn new() -> Result<Self> {
        Ok(Self {
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            http: [None, None],
            cookies: None,
        })
    }

    pub fn fork(&self) -> Result<Self> {
        let mut other = Self::new()?;
        other.cookies = self.cookies.clone();
        Ok(other)
    }

    fn cookies(&mut self, opts: &Options) -> Result<Arc<CookieStoreMutex>> {
        if let Some(jar) = &self.cookies {
            return Ok(jar.clone());
        }
        let store = match &opts.load_cookies {
            Some(path) => cookie_store::serde::json::load(BufReader::new(File::open(path)?))
                .map_err(|e| anyhow::anyhow!("cookie file: {e}"))?,
            None => cookie_store::CookieStore::default(),
        };
        let jar = Arc::new(CookieStoreMutex::new(store));
        self.cookies = Some(jar.clone());
        Ok(jar)
    }
}

fn decode(s: &str) -> Result<String> {
    Ok(percent_decode_str(s).decode_utf8()?.into_owned())
}

impl Request<'_> {
    fn credentials(&self, http: bool) -> Result<(Option<String>, Option<String>)> {
        let (mut user, mut pass) = if http {
            (self.opts.http_user.clone(), self.opts.http_passwd.clone())
        } else {
            (self.opts.ftp_user.clone(), self.opts.ftp_passwd.clone())
        };
        if user.is_none() && !self.url.username().is_empty() {
            user = Some(decode(self.url.username())?);
        }
        if pass.is_none() {
            pass = self.url.password().map(decode).transpose()?;
        }
        if !self.opts.no_netrc && user.is_none() && pass.is_none() {
            if let Some(home) = std::env::var_os("HOME") {
                let path = std::path::PathBuf::from(home).join(".netrc");
                if path.is_file() {
                    let data = std::fs::read_to_string(path)?;
                    let mut words = data
                        .lines()
                        .map(|l| l.split('#').next().unwrap_or(""))
                        .flat_map(str::split_whitespace);
                    let mut matched = false;
                    while let Some(key) = words.next() {
                        match key {
                            "machine" if !matched => matched = words.next() == self.url.host_str(),
                            "machine" | "default" if matched => break,
                            "login" | "password" | "account" => {
                                let value = words.next().map(str::to_owned);
                                if matched && key == "login" {
                                    user = value;
                                } else if matched && key == "password" {
                                    pass = value;
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }
        }
        Ok((user, pass))
    }

    pub fn perform(
        &self,
        client: &mut Client,
        cancelled: impl Fn() -> bool,
        mut consume: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Metadata> {
        crate::input::valid_url(self.url)?;
        if cancelled() {
            return Err(failure(7, "interrupted"));
        }
        let mut started = None;
        let mut bytes = 0u64;
        let mut write = |data: &[u8]| -> Result<()> {
            if cancelled() {
                return Err(failure(7, "interrupted"));
            }
            if self.limit != 0 {
                let start = started.get_or_insert_with(Instant::now);
                bytes += data.len() as u64;
                let due = Duration::from_secs_f64(bytes as f64 / self.limit as f64);
                while start.elapsed() < due {
                    if cancelled() {
                        return Err(failure(7, "interrupted"));
                    }
                    std::thread::sleep(
                        due.saturating_sub(start.elapsed())
                            .min(Duration::from_millis(100)),
                    );
                }
            }
            consume(data)
        };
        let http = matches!(self.url.scheme(), "http" | "https");
        let mode = usize::from(self.accept_compression());
        if http && client.http[mode].is_none() {
            let jar = client.cookies(self.opts)?;
            client.http[mode] = Some(self.http_client(jar, true)?);
        }
        let result = client.runtime.block_on(async {
            let transfer = async {
                if http {
                    self.http(
                        client.http[mode].as_ref().context("missing HTTP client")?,
                        &mut write,
                    )
                    .await
                } else {
                    self.file_transfer(&mut write).await
                }
            };
            tokio::pin!(transfer);
            loop {
                tokio::select! {
                    r = &mut transfer => return r,
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {
                        if cancelled() { return Err(failure(7,"interrupted")); }
                    }
                }
            }
        });
        if let (Some(path), Some(jar)) = (&self.opts.save_cookies, &client.cookies) {
            let store = jar
                .lock()
                .map_err(|_| anyhow::anyhow!("cookie store unavailable"))?;
            crate::control::private_write(path, |f| {
                cookie_store::serde::json::save_incl_expired_and_nonpersistent(&store, f)
                    .map_err(|e| anyhow::anyhow!("cannot save cookies: {e}"))
            })?;
        }
        result
    }
}
