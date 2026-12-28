use crate::failure;
use anyhow::{bail, ensure, Result};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use std::{
    fs::File,
    io::{BufReader, Read, Seek},
};

#[derive(Clone)]
pub(crate) struct Hash {
    pub algorithm: String,
    pub expected: Vec<u8>,
}

impl Hash {
    pub fn parse(text: &str) -> Result<Self> {
        let Some((algorithm, digest)) = text.split_once('=') else {
            bail!("checksum must be ALGORITHM=HEX");
        };
        let algorithm = algorithm.to_ascii_lowercase().replace('-', "");
        let len = match algorithm.as_str() {
            "md5" => 16,
            "sha1" => 20,
            "sha224" => 28,
            "sha256" => 32,
            "sha384" => 48,
            "sha512" => 64,
            _ => bail!("unsupported checksum algorithm"),
        };
        let expected = hex::decode(digest.trim())?;
        ensure!(
            expected.len() == len,
            "incorrect {algorithm} checksum length"
        );
        Ok(Self {
            algorithm,
            expected,
        })
    }

    pub fn matches(&self, reader: &mut impl Read, cancelled: &impl Fn() -> bool) -> Result<bool> {
        use sha2::digest::DynDigest;
        let mut h: Box<dyn DynDigest> = match self.algorithm.as_str() {
            "md5" => Box::new(md5::Md5::new()),
            "sha1" => Box::new(sha1::Sha1::new()),
            "sha224" => Box::new(Sha224::new()),
            "sha256" => Box::new(Sha256::new()),
            "sha384" => Box::new(Sha384::new()),
            "sha512" => Box::new(Sha512::new()),
            _ => bail!("unknown checksum algorithm"),
        };
        let mut buf = [0u8; 65536];
        loop {
            if cancelled() {
                return Err(failure(7, "interrupted"));
            }
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(h.finalize().as_ref() == self.expected.as_slice())
    }
}

#[derive(Clone, Default)]
pub(crate) struct Integrity {
    pub whole: Option<Hash>,
    pub pieces: Option<(u64, Vec<Hash>)>,
}

impl Integrity {
    pub fn verify(&self, mut data: &File, cancelled: impl Fn() -> bool) -> Result<()> {
        if let Some((width, hashes)) = &self.pieces {
            data.rewind()?;
            let mut file = BufReader::new(data);
            let n = file.get_ref().metadata()?.len().div_ceil(*width);
            ensure!(n == hashes.len() as u64, "invalid Metalink piece count");
            for (i, hash) in hashes.iter().enumerate() {
                if !hash.matches(&mut file.by_ref().take(*width), &cancelled)? {
                    return Err(failure(32, format!("checksum failed for piece {i}")));
                }
            }
        }
        if let Some(hash) = &self.whole {
            data.rewind()?;
            if !hash.matches(&mut data, &cancelled)? {
                return Err(failure(32, format!("{} checksum failed", hash.algorithm)));
            }
        }
        Ok(())
    }
}
