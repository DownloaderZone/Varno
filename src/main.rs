#![forbid(unsafe_code)]
use anyhow::{ensure, Result};
use aria2::{exit_code, jobs, rpc, Manager, Options};
use std::process::ExitCode;

fn run() -> Result<u8> {
    let mut opts = Options::load()?;
    let secret = opts
        .rpc_secret
        .take()
        .or_else(|| std::env::var("ARIA2_RPC_SECRET").ok());
    if opts.enable_rpc {
        ensure!(
            secret.as_ref().is_some_and(|s| !s.is_empty()),
            "set ARIA2_RPC_SECRET or --rpc-secret to enable RPC"
        );
    }
    #[cfg(unix)]
    if opts.daemon {
        daemonize::Daemonize::new()
            .working_directory(std::env::current_dir()?)
            .start()?;
        opts.quiet = true;
    }
    let queue = jobs(&opts)?;
    ensure!(
        opts.enable_rpc || !queue.is_empty(),
        "no URI supplied; see aria2c --help"
    );
    let manager = Manager::new(opts.clone());
    for job in queue {
        manager.add(job)?;
    }
    let stop = manager.clone();
    ctrlc::set_handler(move || stop.shutdown())?;
    if opts.enable_rpc {
        rpc::serve(manager, opts.rpc_listen_port, secret.unwrap_or_default())
    } else {
        manager.run(false)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("aria2c: {err:#}");
            ExitCode::from(exit_code(&err))
        }
    }
}
