use super::*;
use crate::{hash::Hash, input::clean_name};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{header::HeaderMap, redirect::Policy, Proxy};

fn filename(value: &str) -> Option<String> {
    let mut fallback = None;
    let mut quoted = false;
    for part in value
        .split(|c| {
            if c == '"' {
                quoted = !quoted;
            }
            c == ';' && !quoted
        })
        .skip(1)
    {
        let Some((key, v)) = part.trim().split_once('=') else {
            continue;
        };
        let v = v.trim().trim_matches('"');
        if key.eq_ignore_ascii_case("filename*") {
            let mut fields = v.splitn(3, '\'');
            if fields.next()?.eq_ignore_ascii_case("utf-8") {
                fields.next()?;
                return decode(fields.next()?).ok();
            }
        } else if key.eq_ignore_ascii_case("filename") {
            fallback = Some(v.to_owned());
        }
    }
    fallback
}

impl Metadata {
    fn headers(headers: &HeaderMap) -> Self {
        let get = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
        let mut meta = Metadata {
            size: get("content-length").and_then(|s| s.parse().ok()),
            ranges: get("accept-ranges").is_some_and(|s| s.eq_ignore_ascii_case("bytes")),
            etag: get("etag")
                .filter(|s| s.len() >= 2 && s.starts_with('"') && s.ends_with('"'))
                .map(str::to_owned),
            filename: get("content-disposition")
                .and_then(filename)
                .filter(|s| !s.contains('/') && clean_name(s).is_ok()),
            ..Default::default()
        };
        for key in ["digest", "content-digest"] {
            for part in get(key).unwrap_or("").split(',') {
                let Some((alg, val)) = part.trim().split_once('=') else {
                    continue;
                };
                let Ok(raw) = STANDARD.decode(val.trim_matches(':')) else {
                    continue;
                };
                let Ok(hash) = Hash::parse(&format!("{alg}={}", hex::encode(raw))) else {
                    continue;
                };
                if hash.expected.len() > meta.digest.as_ref().map_or(0, |h| h.expected.len()) {
                    meta.digest = Some(hash);
                }
            }
        }
        for value in headers
            .get_all("link")
            .iter()
            .filter_map(|v| v.to_str().ok())
        {
            for link in value.split(',') {
                let Some((target, params)) = link
                    .trim()
                    .strip_prefix('<')
                    .and_then(|s| s.split_once('>'))
                else {
                    continue;
                };
                if params
                    .split(';')
                    .any(|s| matches!(s.trim(), "rel=duplicate" | "rel=\"duplicate\""))
                    && meta.duplicates.len() < 32
                {
                    meta.duplicates.push(target.into());
                }
            }
        }
        meta
    }
}

impl Request<'_> {
    pub(super) fn accept_compression(&self) -> bool {
        // Probe the size of the output bytes. Ranges and strong validators
        // must refer to that same representation, even when gzip is enabled.
        self.opts.http_accept_gzip && !self.head && self.span.is_none() && self.etag.is_none()
    }

    pub(super) fn http_client(
        &self,
        jar: Arc<CookieStoreMutex>,
        identity: bool,
    ) -> Result<reqwest::Client> {
        let o = self.opts;
        let mut b = reqwest::Client::builder()
            .redirect(Policy::none())
            .referer(false)
            .user_agent(&o.user_agent)
            .cookie_provider(jar)
            .connect_timeout(Duration::from_secs(o.connect_timeout))
            .read_timeout(Duration::from_secs(o.timeout))
            .gzip(self.accept_compression())
            .deflate(self.accept_compression());
        if o.disable_ipv6 {
            b = b.local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        }
        if let Some(path) = &o.ca_certificate {
            for cert in reqwest::Certificate::from_pem_bundle(&std::fs::read(path)?)? {
                b = b.add_root_certificate(cert);
            }
        }
        if let Some(path) = o.certificate.as_ref().filter(|_| identity) {
            let mut pem = std::fs::read(path)?;
            if let Some(key) = &o.private_key {
                pem.push(b'\n');
                pem.extend(std::fs::read(key)?);
            }
            b = b.identity(reqwest::Identity::from_pem(&pem)?);
        }
        if bypass_all(o) {
            // The proxy matcher's domain wildcard does not cover IP literals.
            b = b.no_proxy();
        } else if o.no_proxy.is_some()
            || o.all_proxy.is_some()
            || o.http_proxy.is_some()
            || o.https_proxy.is_some()
        {
            b = b.no_proxy();
            for (http, addr) in [(true, &o.http_proxy), (false, &o.https_proxy)] {
                let inherited = addr.is_none();
                let Some(addr) = addr
                    .as_ref()
                    .or(o.all_proxy.as_ref())
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let mut proxy = if http {
                    Proxy::http(addr.as_str())?
                } else {
                    Proxy::https(addr.as_str())?
                };
                if let Some(u) = o.all_proxy_user.as_ref().filter(|_| inherited) {
                    proxy = proxy.basic_auth(u, o.all_proxy_passwd.as_deref().unwrap_or(""));
                }
                b = b.proxy(
                    proxy.no_proxy(
                        o.no_proxy
                            .as_deref()
                            .and_then(reqwest::NoProxy::from_string),
                    ),
                );
            }
        }
        Ok(b.build()?)
    }

    pub(super) async fn http(
        &self,
        client: &reqwest::Client,
        write: &mut impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Metadata> {
        let mut url = self.url.clone();
        let _ = url.set_password(None);
        let _ = url.set_username("");
        let (user, pass) = self.credentials(true)?;
        let o = self.opts;
        for _ in 0..=10 {
            let same = url.origin() == self.url.origin();
            let other;
            let client = if !same && o.certificate.is_some() {
                other = self.http_client(Arc::new(CookieStoreMutex::default()), false)?;
                &other
            } else {
                client
            };
            let mut q = if self.head {
                client.head(url.clone())
            } else {
                client.get(url.clone())
            };
            if same {
                if let Some(user) = &user {
                    q = q.basic_auth(user, pass.as_ref());
                }
                if let Some(v) = &o.referer {
                    q = q.header("referer", v.as_str());
                }
                for h in &o.header {
                    let (key, val) = h.split_once(':').context("invalid header")?;
                    q = q.header(key.trim(), val.trim());
                }
            }
            if self.head && o.enable_metalink {
                q = q.header("want-digest", "sha-512, sha-256");
            }
            if !self.accept_compression() {
                q = q.header("accept-encoding", "identity");
            }
            if let Some(s) = &self.span {
                q = q.header("range", format!("bytes={}-{}", s.start, s.end - 1));
            }
            if let Some(tag) = self.etag {
                q = q.header("if-match", tag);
            }
            let mut response = q.send().await.map_err(reqwest::Error::without_url)?;
            let status = response.status().as_u16();
            let headers = response.headers();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let next = url.join(
                    headers
                        .get("location")
                        .context("missing Location")?
                        .to_str()?,
                )?;
                ensure!(
                    matches!(next.scheme(), "http" | "https")
                        && !(url.scheme() == "https" && next.scheme() == "http")
                        && next.username().is_empty()
                        && next.password().is_none(),
                    "invalid redirect"
                );
                url = next;
                continue;
            }
            if !(200..300).contains(&status) {
                let code = match status {
                    401 | 403 => 24,
                    404 | 410 => 3,
                    412 => 8,
                    429 | 500..=599 => 29,
                    _ => 22,
                };
                return Err(failure(code, format!("HTTP status {status}")));
            }
            if let Some(s) = &self.span {
                let expected = format!(
                    "bytes {}-{}/{}",
                    s.start,
                    s.end - 1,
                    self.total.context("unknown size")?
                );
                if status != 206
                    || !headers
                        .get("content-range")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.eq_ignore_ascii_case(&expected))
                {
                    return Err(failure(8, "incorrect HTTP range"));
                }
            } else if status == 206 {
                return Err(failure(22, "unexpected partial response"));
            }
            let mut meta = Metadata::headers(headers);
            if let Some(expected) = self.etag {
                if headers.contains_key("etag") && meta.etag.as_deref() != Some(expected) {
                    return Err(failure(8, "remote ETag changed during transfer"));
                }
            }
            if !self.head {
                let length = self.span.as_ref().map(|s| s.end - s.start).or(self.total);
                if let (Some(expected), Some(actual)) = (length, meta.size) {
                    if actual != expected {
                        return Err(failure(8, "response length changed during transfer"));
                    }
                }
            }
            if !same {
                meta.duplicates.clear();
            }
            if headers
                .get("content-encoding")
                .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                if !self.head {
                    return Err(failure(22, "unsupported content encoding"));
                }
                // Some origins ignore identity. Their wire size and validators
                // cannot describe the decoded output or its byte offsets.
                meta.ranges = false;
                meta.size = None;
                meta.digest = None;
                meta.etag = None;
            }
            if !self.head {
                while let Some(chunk) = response
                    .chunk()
                    .await
                    .map_err(reqwest::Error::without_url)?
                {
                    write(&chunk)?;
                }
            }
            return Ok(meta);
        }
        Err(failure(23, "too many redirects"))
    }
}
