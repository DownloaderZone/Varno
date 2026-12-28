use anyhow::{ensure, Result};
use std::process::ExitCode;
use varno::{exit_code, jobs, rpc, Manager, Options};

#[cfg(unix)]
fn detach() -> Result<bool> {
    use std::io::Read;
    use std::process::{Command, Stdio};

    const CHILD: &str = "VARNO_DAEMON_CHILD";
    if std::env::var_os(CHILD).is_some() {
        rustix::process::setsid()?;
        return Ok(false);
    }
    // Re-exec before starting threads. The child signals readiness only after
    // validating the queue and binding the RPC socket, if requested.
    let mut child = Command::new(std::env::current_exe()?)
        .args(std::env::args_os().skip(1))
        .env(CHILD, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut ready = [0];
    let result = child.stdout.take().unwrap().read_exact(&mut ready);
    if result.is_err() || ready != [1] {
        let _ = child.kill();
        let status = child.wait()?;
        anyhow::bail!("daemon startup failed ({status}); run in foreground for details");
    }
    Ok(true)
}

fn run() -> Result<u8> {
    let mut opts = Options::load()?;
    let secret = std::env::var("VARNO_RPC_SECRET")
        .ok()
        .or_else(|| std::env::var("ARIA2_RPC_SECRET").ok())
        .or_else(|| opts.rpc_secret.take());
    opts.rpc_secret = None;
    if opts.enable_rpc {
        ensure!(
            secret.as_ref().is_some_and(|s| !s.is_empty()),
            "set VARNO_RPC_SECRET to enable RPC"
        );
    }
    #[cfg(unix)]
    if opts.daemon {
        if detach()? {
            return Ok(0);
        }
        opts.quiet = true;
    }
    let queue = jobs(&opts)?;
    ensure!(
        opts.enable_rpc || !queue.is_empty(),
        "no URI supplied; see varno --help"
    );
    let manager = Manager::new(opts.clone());
    for job in queue {
        manager.add(job)?;
    }
    let stop = manager.clone();
    ctrlc::set_handler(move || stop.shutdown())?;
    let listener = opts
        .enable_rpc
        .then(|| std::net::TcpListener::bind(("127.0.0.1", opts.rpc_listen_port)))
        .transpose()?;
    #[cfg(unix)]
    if opts.daemon {
        use std::io::Write;
        let mut output = std::io::stdout().lock();
        output.write_all(&[1])?;
        output.flush()?;
    }
    if let Some(listener) = listener {
        rpc::serve_bound(manager, listener, secret.unwrap_or_default())
    } else {
        manager.run(false)
    }
}

pub fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("varno: {err:#}");
            ExitCode::from(exit_code(&err))
        }
    }
}
