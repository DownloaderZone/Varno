use super::*;
use russh::{client, keys};
use std::{io::SeekFrom, net::SocketAddr, path::PathBuf};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader},
    net::{lookup_host, TcpStream},
};

struct HostKey {
    host: String,
    port: u16,
    path: PathBuf,
}

impl client::Handler for HostKey {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, key: &keys::PublicKeyOrCertificate) -> Result<bool> {
        let keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        Ok(keys::check_known_hosts_path(
            &self.host, self.port, key, &self.path,
        )?)
    }
}

struct Ftp(BufReader<TcpStream>);

impl Ftp {
    async fn command(&mut self, cmd: &str) -> Result<(u16, String)> {
        ensure!(!cmd.contains(['\r', '\n', '\0']), "invalid FTP command");
        if !cmd.is_empty() {
            self.0
                .get_mut()
                .write_all(format!("{cmd}\r\n").as_bytes())
                .await?;
        }
        let mut first = None;
        for _ in 0..128 {
            let mut line = Vec::new();
            (&mut self.0)
                .take(8192)
                .read_until(b'\n', &mut line)
                .await?;
            ensure!(
                line.last() == Some(&b'\n'),
                "missing or oversized FTP reply"
            );
            let line = String::from_utf8_lossy(&line);
            let code = line.get(..3).and_then(|s| s.parse::<u16>().ok());
            if first.is_none() {
                first = Some(code.context("invalid FTP response")?);
            }
            if code == first && line.as_bytes().get(3) == Some(&b' ') {
                return Ok((code.unwrap(), line[4..].trim().to_owned()));
            }
        }
        Err(failure(6, "too many FTP reply lines"))
    }

    async fn passive(&mut self) -> Result<SocketAddr> {
        let mut addr = self.0.get_ref().peer_addr()?;
        let (code, msg) = self.command("EPSV").await?;
        let port = if code == 229 {
            let value = msg.split_once('(').context("invalid EPSV")?.1;
            let sep = value.chars().next().context("missing EPSV delimiter")?;
            value
                .split(sep)
                .nth(3)
                .context("missing EPSV port")?
                .parse::<u16>()?
        } else {
            ensure!(addr.is_ipv4(), "EPSV required for IPv6");
            let (code, msg) = self.command("PASV").await?;
            ensure!(code == 227, "passive mode unavailable");
            let values = msg
                .split_once('(')
                .context("invalid PASV")?
                .1
                .split(')')
                .next()
                .unwrap_or("")
                .split(',')
                .map(|s| s.trim().parse::<u8>())
                .collect::<std::result::Result<Vec<_>, _>>()?;
            ensure!(values.len() == 6, "invalid PASV endpoint");
            u16::from_be_bytes([values[4], values[5]])
        };
        // Only open data sockets to the authenticated control peer.
        ensure!(port != 0, "invalid FTP port");
        addr.set_port(port);
        Ok(addr)
    }
}

fn direct_host(host: &str, list: &str) -> bool {
    let ip = host.parse::<std::net::IpAddr>().ok();
    list.split(',').any(|part| {
        let rule = part.trim();
        if let Ok(net) = rule.parse::<ipnet::IpNet>() {
            return ip.is_some_and(|addr| net.contains(&addr));
        }
        if let Ok(addr) = rule.parse::<std::net::IpAddr>() {
            return ip == Some(addr);
        }
        if ip.is_some() {
            return false;
        }
        let domain = rule.trim_start_matches('.');
        let mut suffix = host;
        while !suffix.is_empty() {
            if suffix.eq_ignore_ascii_case(domain) {
                return true;
            }
            let Some((_, rest)) = suffix.split_once('.') else {
                break;
            };
            suffix = rest;
        }
        false
    })
}

impl Request<'_> {
    async fn copy_file(
        &self,
        mut data: impl AsyncRead + Unpin,
        write: &mut impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut left = self.span.as_ref().map_or(u64::MAX, |s| s.end - s.start);
        let mut buf = vec![0u8; 65536];
        while left != 0 {
            let n = left.min(buf.len() as u64) as usize;
            let n = timeout(
                Duration::from_secs(self.opts.timeout),
                data.read(&mut buf[..n]),
            )
            .await
            .map_err(|_| failure(2, "read timeout"))?
            .map_err(|e| failure(6, e.to_string()))?;
            if n == 0 {
                break;
            }
            write(&buf[..n])?;
            left -= n as u64;
        }
        Ok(())
    }

    pub(super) async fn file_transfer(
        &self,
        write: &mut impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Metadata> {
        let o = self.opts;
        let host = self
            .url
            .host_str()
            .context("missing host")?
            .trim_matches(['[', ']']);
        ensure!(
            o.ftp_proxy
                .as_ref()
                .or(o.all_proxy.as_ref())
                .is_none_or(String::is_empty)
                || bypass_all(o)
                || o.no_proxy.as_deref().is_some_and(|s| direct_host(host, s)),
            "FTP and SFTP require a direct connection"
        );
        let ssh = self.url.scheme() == "sftp";
        let port = self.url.port().unwrap_or(if ssh { 22 } else { 21 });
        let path = decode(self.url.path())?;
        let (user, pass) = self.credentials(false)?;
        let stream = timeout(Duration::from_secs(o.connect_timeout), async {
            let addresses = lookup_host((host, port))
                .await
                .map_err(|_| failure(19, "unknown host"))?
                .filter(|a| !o.disable_ipv6 || a.is_ipv4())
                .collect::<Vec<_>>();
            TcpStream::connect(addresses.as_slice())
                .await
                .map_err(|e| failure(6, e.to_string()))
        })
        .await
        .map_err(|_| failure(2, "connect timeout"))??;
        let wait = Duration::from_secs(o.timeout);
        if ssh {
            let known = o
                .ssh_known_hosts
                .clone()
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".ssh/known_hosts"))
                })
                .context("missing known_hosts")?;
            ensure!(known.is_file(), "SFTP requires a known_hosts file");
            let handler = HostKey {
                host: host.into(),
                port,
                path: known,
            };
            let user = user
                .or_else(|| std::env::var("USER").ok())
                .context("missing SFTP user")?;
            let (_session, sftp, size) = timeout(wait, async {
                let mut session =
                    client::connect_stream(Arc::new(client::Config::default()), stream, handler)
                        .await?;
                let auth = if let Some(key) = &o.ssh_private_key {
                    let key = keys::load_secret_key(key, pass.as_deref())?;
                    let alg = session.best_supported_rsa_hash().await?.flatten();
                    session
                        .authenticate_publickey(
                            user,
                            keys::PrivateKeyWithHashAlg::new(Arc::new(key), alg),
                        )
                        .await?
                } else {
                    session
                        .authenticate_password(user, pass.context("missing SFTP password or key")?)
                        .await?
                };
                if !auth.success() {
                    return Err(failure(24, "SFTP authentication failed"));
                }
                let channel = session.channel_open_session().await?;
                channel.request_subsystem(true, "sftp").await?;
                let sftp = russh_sftp::client::SftpSession::new(channel.into_stream()).await?;
                let size = sftp.metadata(path.as_str()).await?.size;
                Ok((session, sftp, size))
            })
            .await
            .map_err(|_| failure(2, "SFTP setup timeout"))??;
            if !self.head {
                let mut data = timeout(wait, sftp.open(path))
                    .await
                    .map_err(|_| failure(2, "SFTP open timeout"))??;
                if let Some(span) = &self.span {
                    data.seek(SeekFrom::Start(span.start)).await?;
                }
                self.copy_file(data, write).await?;
            }
            return Ok(Metadata {
                size,
                ranges: size.is_some(),
                ..Default::default()
            });
        }

        let mut ftp = Ftp(BufReader::new(stream));
        let path = path.strip_prefix('/').unwrap_or(&path);
        let (size, data) = timeout(wait, async {
            ensure!(ftp.command("").await?.0 == 220, "FTP server unavailable");
            let mut code = ftp
                .command(&format!("USER {}", user.as_deref().unwrap_or("anonymous")))
                .await?
                .0;
            if code == 331 {
                code = ftp
                    .command(&format!("PASS {}", pass.as_deref().unwrap_or("varno@")))
                    .await?
                    .0;
            }
            if code != 230 {
                return Err(failure(24, "FTP login failed"));
            }
            ensure!(
                ftp.command("TYPE I").await?.0 == 200,
                "FTP binary mode unavailable"
            );
            let (code, value) = ftp.command(&format!("SIZE {path}")).await?;
            let size = if code == 213 {
                Some(value.parse::<u64>()?)
            } else {
                None
            };
            if self.head {
                if code == 550 {
                    return Err(failure(3, "FTP file not found"));
                }
                ensure!(size.is_some(), "FTP SIZE unavailable");
                return Ok((size, None));
            }
            let data = TcpStream::connect(ftp.passive().await?).await?;
            if let Some(span) = &self.span {
                if span.start != 0 && ftp.command(&format!("REST {}", span.start)).await?.0 != 350 {
                    return Err(failure(8, "FTP restart refused"));
                }
            }
            let code = ftp.command(&format!("RETR {path}")).await?.0;
            if code == 550 {
                return Err(failure(3, "FTP file not found"));
            }
            ensure!(matches!(code, 125 | 150), "FTP transfer refused");
            Ok((size, Some(data)))
        })
        .await
        .map_err(|_| failure(2, "FTP setup timeout"))??;
        if let Some(data) = data {
            self.copy_file(data, write).await?;
            if self.span.is_none() {
                let (code, _) = timeout(wait, ftp.command(""))
                    .await
                    .map_err(|_| failure(2, "FTP timeout"))??;
                ensure!(matches!(code, 226 | 250), "FTP transfer incomplete");
            }
        }
        Ok(Metadata {
            size,
            ranges: size.is_some(),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::direct_host;

    #[test]
    fn proxy_exceptions_match_domains_and_ip_literals_separately() {
        let rules = " .EXAMPLE.org, 127.0.0.1, 192.0.2.0/24, ::1 ";
        for host in [
            "example.org",
            "a.example.org",
            "127.0.0.1",
            "192.0.2.4",
            "::1",
        ] {
            assert!(direct_host(host, rules));
        }
        for host in ["otherexample.org", "a.127.0.0.1", "192.0.3.4", "::2"] {
            assert!(!direct_host(host, rules));
        }
    }
}
