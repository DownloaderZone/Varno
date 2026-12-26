//! Download engine for aria2c. No dependency on the legacy C++ implementation.
#![forbid(unsafe_code)]
mod control;
mod download;
mod hash;
mod input;
mod manager;
mod network;
mod options;
pub mod rpc;

pub use input::{jobs, Job};
pub use manager::{Manager, State};
pub use options::Options;

use anyhow::Error;
use std::fmt;

#[derive(Debug)]
struct Failure(u8, String);

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.1)
    }
}

impl std::error::Error for Failure {}

fn failure(code: u8, msg: impl Into<String>) -> Error {
    Error::new(Failure(code, msg.into()))
}

pub fn exit_code(error: &Error) -> u8 {
    if let Some(f) = error.downcast_ref::<Failure>() {
        return f.0;
    }
    if let Some(e) = error.downcast_ref::<reqwest::Error>() {
        return if e.is_timeout() { 2 } else { 6 };
    }
    if error.is::<std::io::Error>() {
        17
    } else {
        1
    }
}
