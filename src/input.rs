use crate::{
    failure,
    hash::{Hash, Integrity},
    network::Request,
    Options,
};
use anyhow::{bail, ensure, Context, Result};
use percent_encoding::percent_decode_str;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read},
    path::{Component, Path, PathBuf},
};
use url::Url;

#[derive(Clone)]
pub struct Job {
    pub(crate) options: Options,
    pub(crate) sources: Vec<Url>,
    pub(crate) path: PathBuf,
    pub(crate) size: Option<u64>,
    pub(crate) integrity: Integrity,
}

pub(crate) fn valid_url(u: &Url) -> Result<()> {
    ensure!(
        matches!(u.scheme(), "http" | "https" | "ftp" | "sftp") && u.host().is_some(),
        "expected an HTTP(S), FTP or SFTP URI"
    );
    Ok(())
}

pub(crate) fn clean_name(name: &str) -> Result<&str> {
    for part in name.split('/') {
        let stem = part
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        let device = stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"));
        ensure!(
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && !matches!(
                    stem.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                )
                && !device.is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n)),
            "invalid filename component"
        );
    }
    ensure!(
        !name.is_empty()
            && !name.contains(['\\', ':'])
            && !name.chars().any(char::is_control)
            && !name.contains(['\u{061c}', '\u{200e}', '\u{200f}'])
            && !name.contains(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
            && Path::new(name)
                .components()
                .all(|p| matches!(p, Component::Normal(_))),
        "invalid output path"
    );
    Ok(name)
}

impl Job {
    pub fn new(mut options: Options, urls: Vec<String>) -> Result<Self> {
        options.validate()?;
        options.urls.clear();
        let sources = urls
            .iter()
            .map(|s| {
                let url = Url::parse(s)?;
                valid_url(&url)?;
                Ok(url)
            })
            .collect::<Result<Vec<_>>>()?;
        let first = sources.first().context("no download URI")?;
        let file = first
            .path()
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("index.html");
        let decoded = percent_decode_str(file).decode_utf8_lossy();
        let name = match &options.out {
            Some(name) => clean_name(name)?,
            None => {
                ensure!(!decoded.contains('/'), "invalid URI filename");
                clean_name(&decoded)?
            }
        };
        let path = options.dir.join(name);
        let whole = options.checksum.as_deref().map(Hash::parse).transpose()?;
        Ok(Self {
            options,
            sources,
            path,
            size: None,
            integrity: Integrity {
                whole,
                pieces: None,
            },
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn reader(path: &Path) -> Result<Box<dyn BufRead>> {
    if path == Path::new("-") {
        Ok(Box::new(BufReader::new(io::stdin())))
    } else {
        Ok(Box::new(BufReader::new(File::open(path)?)))
    }
}

fn expand(s: &str, depth: usize, out: &mut Vec<String>) -> Result<()> {
    ensure!(
        depth <= 16 && out.len() < 10000,
        "too many parameterized URIs"
    );
    let Some(start) = s.find(['{', '[']) else {
        out.push(s.to_owned());
        return Ok(());
    };
    let group = s.as_bytes()[start] == b'{';
    let rest = &s[start + 1..];
    let end = rest
        .find(if group { '}' } else { ']' })
        .context("unterminated URI parameter")?;
    let body = &rest[..end];
    let mut add = |item: &str| {
        expand(
            &format!("{}{}{}", &s[..start], item, &rest[end + 1..]),
            depth + 1,
            out,
        )
    };
    if group {
        for item in body.split(',') {
            add(item)?;
        }
    } else if body.contains(':') && !body.contains('-') {
        // IPv6 literal
        let mut suffixes = Vec::new();
        expand(&rest[end + 1..], depth + 1, &mut suffixes)?;
        for suffix in suffixes {
            ensure!(out.len() < 10000, "too many URIs");
            out.push(format!("{}[{body}]{suffix}", &s[..start]));
        }
    } else {
        let (range, step) = body.split_once(':').unwrap_or((body, "1"));
        let step: usize = step.parse()?;
        ensure!(step > 0, "zero step");
        let (lo, hi) = range.split_once('-').context("expected a URI range")?;
        if lo.len() == 1
            && hi.len() == 1
            && lo.as_bytes()[0].is_ascii_alphabetic()
            && hi.as_bytes()[0].is_ascii_alphabetic()
        {
            ensure!(lo <= hi, "reversed range");
            for ch in (lo.as_bytes()[0]..=hi.as_bytes()[0]).step_by(step) {
                add(&(ch as char).to_string())?;
            }
        } else {
            let width = if lo.starts_with('0') { lo.len() } else { 0 };
            let (lo, hi): (u64, u64) = (lo.parse()?, hi.parse()?);
            ensure!(lo <= hi, "reversed range");
            for i in (lo..=hi).step_by(step) {
                add(&format!("{i:0width$}"))?;
            }
        }
    }
    Ok(())
}

fn group(opts: &Options, urls: &[String], out: &mut Vec<Job>) -> Result<()> {
    let mut mirrors = Vec::new();
    for url in urls {
        if opts.parameterized_uri {
            expand(url, 0, &mut mirrors)?;
        } else {
            mirrors.push(url.clone());
        }
    }
    if opts.force_sequential {
        for url in mirrors {
            out.push(Job::new(opts.clone(), vec![url])?);
        }
    } else if !mirrors.is_empty() {
        out.push(Job::new(opts.clone(), mirrors)?);
    }
    Ok(())
}

pub fn jobs(opts: &Options) -> Result<Vec<Job>> {
    opts.validate()?;
    let mut out = Vec::new();
    let mut defaults = opts.clone();
    defaults.urls.clear();
    group(&defaults, &opts.urls, &mut out)?;
    if let Some(path) = &opts.input_file {
        let mut local = defaults.clone();
        let mut urls = Vec::new();
        for line in reader(path)?.lines() {
            let line = line?;
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                ensure!(!urls.is_empty(), "input option without URI");
                let (k, v) = line
                    .trim()
                    .split_once('=')
                    .context("expected option=value")?;
                local.set(k.trim(), v.trim())?;
            } else {
                group(&local, &urls, &mut out)?;
                local = defaults.clone();
                urls = line.trim().split('\t').map(str::to_owned).collect();
            }
        }
        group(&local, &urls, &mut out)?;
    }
    if let Some(path) = &opts.metalink_file {
        let xml = if let Some(url) = path
            .to_str()
            .and_then(|p| Url::parse(p).ok())
            .filter(|url| valid_url(url).is_ok())
        {
            let mut data = Vec::new();
            let mut easy = crate::network::Client::new()?;
            let req = Request {
                opts,
                url: &url,
                head: false,
                span: None,
                total: None,
                etag: None,
                limit: opts.max_download_limit,
            };
            req.perform(
                &mut easy,
                || false,
                |part| {
                    ensure!(
                        data.len() + part.len() <= 16 * 1024 * 1024,
                        "Metalink too large"
                    );
                    data.extend_from_slice(part);
                    Ok(())
                },
            )?;
            defaults
                .metalink_base_uri
                .get_or_insert_with(|| url.to_string());
            String::from_utf8(data)?
        } else {
            let mut text = String::new();
            reader(path)?
                .take(16 * 1024 * 1024 + 1)
                .read_to_string(&mut text)?;
            text
        };
        out.extend(metalink(&defaults, &xml).map_err(|e| failure(20, e.to_string()))?);
    }
    Ok(out)
}

fn selected(selection: &str, i: usize) -> Result<bool> {
    for s in selection.split(',') {
        let (lo, hi) = s.split_once('-').unwrap_or((s, s));
        if (lo.parse::<usize>()?..=hi.parse::<usize>()?).contains(&i) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn metalink(opts: &Options, xml: &str) -> Result<Vec<Job>> {
    ensure!(xml.len() <= 16 * 1024 * 1024, "Metalink too large");
    let doc = roxmltree::Document::parse(xml)?;
    ensure!(
        doc.root_element().has_tag_name("metalink"),
        "expected Metalink"
    );
    let base = opts
        .metalink_base_uri
        .as_deref()
        .map(Url::parse)
        .transpose()?;
    let mut out = Vec::new();
    for (index, file) in doc
        .descendants()
        .filter(|n| n.has_tag_name("file"))
        .enumerate()
    {
        if let Some(s) = &opts.select_file {
            if !selected(s, index + 1)? {
                continue;
            }
        }
        let mut local = opts.clone();
        local.out =
            Some(clean_name(file.attribute("name").context("missing file name")?)?.to_owned());
        let mut mirrors = Vec::new();
        let mut size = None;
        let mut whole: Option<Hash> = None;
        let mut pieces: Option<(u64, Vec<Hash>)> = None;
        for node in file.descendants().filter(|n| n.is_element()) {
            let text = node.text().unwrap_or("").trim();
            let alg = node.attribute("type").unwrap_or("");
            match node.tag_name().name() {
                "url" => {
                    let u = match &base {
                        Some(b) => b.join(text),
                        None => Url::parse(text),
                    };
                    let Ok(u) = u else { continue };
                    if valid_url(&u).is_err() {
                        continue;
                    }
                    let priority = node
                        .attribute("priority")
                        .and_then(|n| n.parse::<u32>().ok())
                        .unwrap_or_else(|| {
                            u32::MAX
                                - node
                                    .attribute("preference")
                                    .and_then(|n| n.parse().ok())
                                    .unwrap_or(0)
                        });
                    mirrors.push((priority, u.to_string()));
                }
                "size" => size = Some(text.parse()?),
                "hash" if !node.parent().is_some_and(|p| p.has_tag_name("pieces")) => {
                    if let Ok(hash) = Hash::parse(&format!("{alg}={text}")) {
                        if whole.as_ref().map_or(0, |h| h.expected.len()) < hash.expected.len() {
                            whole = Some(hash);
                        }
                    }
                }
                "pieces" => {
                    let width = node
                        .attribute("length")
                        .context("missing piece length")?
                        .parse::<u64>()?;
                    ensure!(width > 0, "zero piece length");
                    let mut hashes = Vec::new();
                    for n in node.children().filter(|n| n.has_tag_name("hash")) {
                        if let Some(i) = n.attribute("piece") {
                            ensure!(i.parse::<usize>()? == hashes.len(), "out of order pieces");
                        }
                        hashes.push(Hash::parse(&format!("{alg}={}", n.text().unwrap_or("")))?);
                    }
                    ensure!(!hashes.is_empty(), "empty piece list");
                    if pieces.as_ref().map_or(0, |(_, p)| p[0].expected.len())
                        < hashes[0].expected.len()
                    {
                        pieces = Some((width, hashes));
                    }
                }
                _ => {}
            }
        }
        mirrors.sort_by_key(|p| p.0);
        if opts.metalink_enable_unique_protocol {
            if let Some((_, first)) = mirrors.first() {
                let protocol = Url::parse(first)?.scheme().to_owned();
                mirrors.retain(|(_, s)| s.split_once(':').is_some_and(|(p, _)| p == protocol));
            }
        }
        let mut job = Job::new(local, mirrors.into_iter().map(|p| p.1).collect())?;
        job.size = size;
        job.integrity.whole = job.integrity.whole.or(whole);
        job.integrity.pieces = pieces;
        out.push(job);
    }
    if out.is_empty() {
        bail!("no selected Metalink files");
    }
    Ok(out)
}
