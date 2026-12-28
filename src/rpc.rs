//! Loopback RPC endpoint. Both transports use the same authenticated dispatcher.
use crate::{input::metalink, manager::Entry, Job, Manager, Options, State};
use anyhow::{bail, ensure, Context, Result};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, State as AppState,
    },
    http::header::CONTENT_TYPE,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

mod xml;

const MAX_CALLS: usize = 256;
static SOCKETS: Semaphore = Semaphore::const_new(32);
static REQUESTS: Semaphore = Semaphore::const_new(8);

const METHODS: &[&str] = &[
    "aria2.addUri",
    "aria2.addMetalink",
    "aria2.tellStatus",
    "aria2.tellActive",
    "aria2.tellWaiting",
    "aria2.tellStopped",
    "aria2.pause",
    "aria2.forcePause",
    "aria2.unpause",
    "aria2.remove",
    "aria2.forceRemove",
    "aria2.pauseAll",
    "aria2.forcePauseAll",
    "aria2.unpauseAll",
    "aria2.getFiles",
    "aria2.getUris",
    "aria2.getGlobalStat",
    "aria2.getVersion",
    "aria2.saveSession",
    "aria2.shutdown",
    "aria2.changePosition",
    "aria2.getOption",
    "aria2.getGlobalOption",
    "aria2.getSessionInfo",
    "aria2.changeGlobalOption",
    "aria2.changeOption",
    "aria2.changeUri",
    "aria2.getServers",
    "aria2.purgeDownloadResult",
    "aria2.removeDownloadResult",
    "aria2.forceShutdown",
    "system.listMethods",
    "system.listNotifications",
    "system.multicall",
];
const NOTIFICATIONS: &[&str] = &[
    "aria2.onDownloadStart",
    "aria2.onDownloadComplete",
    "aria2.onDownloadError",
    "aria2.onDownloadPause",
    "aria2.onDownloadStop",
];

#[derive(Clone)]
struct Server {
    manager: Manager,
    token: [u8; 32],
    defaults: Arc<Mutex<Options>>,
    session_id: Arc<str>,
}

fn display_uri(url: &url::Url) -> String {
    let mut u = url.clone();
    let _ = u.set_username("");
    let _ = u.set_password(None);
    u.to_string()
}

fn uris(entry: &Entry) -> Value {
    let connections = entry.connections.lock();
    Value::Array(
        entry
            .job
            .sources
            .iter()
            .map(|url| {
                let used = connections.iter().any(|c| c.uri == *url);
                json!({"uri": display_uri(url), "status":if used { "used" } else { "waiting" }})
            })
            .collect(),
    )
}

fn status(entry: &Entry, keys: Option<&Value>) -> Value {
    let s = entry.status.lock();
    let total = entry.total.load(Relaxed).to_string();
    let done = entry.completed.load(Relaxed).to_string();
    let count = entry.connections.lock().len();
    let mut value = json!({
        "gid":entry.id, "status":s.state.name(), "totalLength":total,
        "completedLength":done, "downloadSpeed":entry.speed(&s).to_string(),
        "uploadSpeed":"0", "uploadLength":"0",
        "connections":count.to_string(),
        "errorCode":s.code.to_string(), "errorMessage":s.message,
        "dir":entry.job.options.dir, "files":[{"index":"1","path":s.path,
            "length":total,"completedLength":done,"selected":"true","uris":uris(entry)}]
    });
    if let Some(keys) = keys
        .and_then(Value::as_array)
        .filter(|keys| !keys.is_empty())
    {
        if let Some(obj) = value.as_object_mut() {
            obj.retain(|name, _| keys.iter().any(|k| k.as_str() == Some(name.as_str())));
        }
    }
    value
}

fn option_values(o: &Options) -> Value {
    json!({
        "dir":o.dir, "out":o.out.as_deref().unwrap_or(""), "continue":o.resume.to_string(),
        "max-concurrent-downloads":o.max_concurrent_downloads.to_string(),
        "split":o.split.to_string(), "max-connection-per-server":o.max_connection_per_server.to_string(),
        "min-split-size":o.min_split_size.to_string(), "piece-length":o.piece_length.to_string(),
        "max-download-limit":o.max_download_limit.to_string(),
        "max-overall-download-limit":o.max_overall_download_limit.to_string(),
        "max-tries":o.max_tries.to_string(), "retry-wait":o.retry_wait.to_string(),
        "file-allocation":o.file_allocation,"user-agent":o.user_agent,
        "check-integrity":o.check_integrity.to_string(),"allow-overwrite":o.allow_overwrite.to_string(),
        "auto-file-renaming":o.auto_file_renaming.to_string(),"timeout":o.timeout.to_string()
    })
}

fn overrides(mut opts: Options, options: Option<&Value>) -> Result<Options> {
    if let Some(map) = options {
        for (key, v) in map.as_object().context("expected options object")? {
            if key == "header" && v.is_array() {
                for h in v.as_array().unwrap() {
                    opts.set(key, h.as_str().context("invalid header")?)?;
                }
            } else {
                opts.set(key, v.as_str().context("expected string option")?)?;
            }
        }
    }
    opts.validate()?;
    Ok(opts)
}

impl Server {
    fn authorized(&self, token: Option<&str>) -> bool {
        token.is_some_and(|s| bool::from(self.token.ct_eq(&Sha256::digest(s))))
    }

    fn dispatch(&self, method: &str, params: &[Value], nested: bool) -> Result<Value> {
        let manager = &self.manager;
        if method == "system.multicall" {
            ensure!(!nested, "nested multicall");
            let calls = params
                .first()
                .and_then(Value::as_array)
                .context("expected method list")?;
            ensure!(calls.len() <= MAX_CALLS, "too many calls");
            let mut replies = Vec::new();
            for c in calls {
                let result = self.dispatch(
                    c["methodName"].as_str().unwrap_or(""),
                    c["params"].as_array().map_or(&[], Vec::as_slice),
                    true,
                );
                replies.push(match result {
                    Ok(v) => json!([v]),
                    Err(e) => json!({"faultCode":1,"faultString":e.to_string()}),
                });
            }
            return Ok(Value::Array(replies));
        }
        ensure!(
            self.authorized(params.first().and_then(Value::as_str)),
            "Unauthorized"
        );
        let args = &params[1..];
        let text = |i: usize| {
            args.get(i)
                .and_then(Value::as_str)
                .context("missing string parameter")
        };
        match method {
            "system.listMethods" => Ok(json!(METHODS)),
            "system.listNotifications" => Ok(json!(NOTIFICATIONS)),
            "aria2.getVersion" => Ok(json!({"version":env!("CARGO_PKG_VERSION"),
                "enabledFeatures":["HTTPS","Metalink","XML-RPC","WebSocket"]})),
            "aria2.addUri" => {
                let urls = args
                    .first()
                    .and_then(Value::as_array)
                    .context("expected URI list")?
                    .iter()
                    .map(|v| Ok(v.as_str().context("invalid URI")?.to_owned()))
                    .collect::<Result<Vec<_>>>()?;
                let job = Job::new(overrides(self.defaults.lock().clone(), args.get(1))?, urls)?;
                let position = args
                    .get(2)
                    .map(|v| v.as_u64().context("invalid queue position"))
                    .transpose()?;
                Ok(json!(manager.enqueue(job, position.map(|n| n as usize))?))
            }
            "aria2.addMetalink" => {
                let xml = String::from_utf8(STANDARD.decode(text(0)?)?)?;
                let jobs = metalink(&overrides(self.defaults.lock().clone(), args.get(1))?, &xml)?;
                let position = args
                    .get(2)
                    .map(|v| v.as_u64().context("invalid queue position"))
                    .transpose()?;
                let ids = manager.enqueue_many(jobs, position.map(|n| n as usize))?;
                Ok(json!(ids))
            }
            "aria2.tellStatus" | "aria2.getFiles" | "aria2.getUris" => {
                let e = manager.find(text(0)?)?;
                Ok(match method {
                    "aria2.getFiles" => status(&e, None)["files"].take(),
                    "aria2.getUris" => uris(&e),
                    _ => status(&e, args.get(1)),
                })
            }
            "aria2.tellActive" | "aria2.tellWaiting" | "aria2.tellStopped" => {
                let mut entries = match method {
                    "aria2.tellWaiting" => manager.waiting(),
                    "aria2.tellStopped" => manager.history(),
                    _ => manager
                        .entries()
                        .into_iter()
                        .filter(|e| e.status.lock().state == State::Active)
                        .collect(),
                };
                let (skip, take, keys) = if method == "aria2.tellActive" {
                    (0, entries.len(), args.first())
                } else {
                    let offset = args
                        .first()
                        .and_then(Value::as_i64)
                        .context("expected offset")?;
                    let count = args
                        .get(1)
                        .and_then(Value::as_u64)
                        .context("expected count")?;
                    if offset < 0 {
                        entries.reverse();
                    }
                    (
                        (if offset < 0 {
                            offset.unsigned_abs() - 1
                        } else {
                            offset as u64
                        }) as usize,
                        count as usize,
                        args.get(2),
                    )
                };
                Ok(Value::Array(
                    entries
                        .iter()
                        .skip(skip)
                        .take(take)
                        .map(|e| status(e, keys))
                        .collect(),
                ))
            }
            "aria2.getGlobalStat" => {
                let (mut active, mut waiting, mut stopped, mut speed) = (0, 0, 0, 0u64);
                for entry in manager.entries() {
                    let s = entry.status.lock();
                    match s.state {
                        State::Active => {
                            active += 1;
                            speed += entry.speed(&s);
                        }
                        State::Waiting | State::Paused => waiting += 1,
                        _ => stopped += 1,
                    }
                }
                Ok(json!({"downloadSpeed":speed.to_string(),"uploadSpeed":"0",
                    "numActive":active.to_string(),"numWaiting":waiting.to_string(),
                    "numStopped":stopped.to_string(),"numStoppedTotal":manager.stopped().to_string()}))
            }
            "aria2.getSessionInfo" => Ok(json!({"sessionId":self.session_id.as_ref()})),
            "aria2.getGlobalOption" => Ok(option_values(&self.defaults.lock())),
            "aria2.getOption" => Ok(option_values(&manager.find(text(0)?)?.job.options)),
            "aria2.changeGlobalOption" => {
                let mut defaults = self.defaults.lock();
                let mut changes = args
                    .first()
                    .and_then(Value::as_object)
                    .context("missing options")?
                    .clone();
                let mut next = defaults.clone();
                if let Some(v) = changes.remove("max-concurrent-downloads") {
                    next.max_concurrent_downloads =
                        v.as_str().context("expected string")?.parse()?;
                }
                if let Some(v) = changes.remove("max-overall-download-limit") {
                    next.max_overall_download_limit =
                        crate::options::bytes(v.as_str().context("expected string")?)
                            .map_err(anyhow::Error::msg)?;
                }
                next = overrides(next, Some(&Value::Object(changes)))?;
                manager.limits(&next);
                *defaults = next;
                Ok(json!("OK"))
            }
            "aria2.changeOption" => {
                let entry = manager.find(text(0)?)?;
                let opts = overrides(entry.job.options.clone(), args.get(1))?;
                let mut job = Job::new(
                    opts,
                    entry.job.sources.iter().map(ToString::to_string).collect(),
                )?;
                job.size = entry.job.size;
                job.integrity.pieces = entry.job.integrity.pieces.clone();
                if job.integrity.whole.is_none() {
                    job.integrity.whole = entry.job.integrity.whole.clone();
                }
                manager.replace(&entry, job)?;
                Ok(json!("OK"))
            }
            "aria2.changeUri" => {
                let entry = manager.find(text(0)?)?;
                ensure!(
                    args.get(1).and_then(Value::as_u64) == Some(1),
                    "expected file index 1"
                );
                let mut job = entry.job.clone();
                let mut removed = 0;
                for value in args
                    .get(2)
                    .and_then(Value::as_array)
                    .context("missing removal list")?
                {
                    let u = url::Url::parse(value.as_str().context("invalid URI")?)?;
                    if let Some(i) = job.sources.iter().position(|old| *old == u) {
                        job.sources.remove(i);
                        removed += 1;
                    }
                }
                let at = args
                    .get(4)
                    .and_then(Value::as_u64)
                    .map_or(job.sources.len(), |n| n as usize)
                    .min(job.sources.len());
                let add = args
                    .get(3)
                    .and_then(Value::as_array)
                    .context("missing addition list")?;
                for (i, v) in add.iter().enumerate() {
                    let u = url::Url::parse(v.as_str().context("invalid URI")?)?;
                    crate::input::valid_url(&u)?;
                    job.sources.insert(at + i, u);
                }
                ensure!(!job.sources.is_empty(), "at least one URI is required");
                manager.replace(&entry, job)?;
                Ok(json!([removed, add.len()]))
            }
            "aria2.changePosition" => {
                let offset = args
                    .get(1)
                    .and_then(Value::as_i64)
                    .context("expected position")?;
                Ok(json!(manager.reposition(text(0)?, offset, text(2)?)?))
            }
            "aria2.getServers" => {
                let entry = manager.find(text(0)?)?;
                let mut servers = Vec::new();
                for c in entry.connections.lock().iter() {
                    let speed = (c.bytes.load(Relaxed) as f64
                        / c.started.elapsed().as_secs_f64().max(0.001))
                        as u64;
                    let uri = display_uri(&c.uri);
                    servers.push(
                        json!({"uri":uri,"currentUri":uri,"downloadSpeed":speed.to_string()}),
                    );
                }
                Ok(json!([{"index":"1","servers":servers}]))
            }
            "aria2.purgeDownloadResult" => {
                manager.clear_results(None)?;
                Ok(json!("OK"))
            }
            "aria2.removeDownloadResult" => {
                manager.clear_results(Some(text(0)?))?;
                Ok(json!("OK"))
            }
            "aria2.pause" | "aria2.forcePause" | "aria2.unpause" | "aria2.remove"
            | "aria2.forceRemove" => {
                let gid = text(0)?;
                let target = match method {
                    "aria2.unpause" => State::Waiting,
                    "aria2.remove" | "aria2.forceRemove" => State::Removed,
                    _ => State::Paused,
                };
                manager.change(gid, target)?;
                Ok(json!(gid))
            }
            "aria2.pauseAll" | "aria2.forcePauseAll" | "aria2.unpauseAll" => {
                let state = if method == "aria2.unpauseAll" {
                    State::Waiting
                } else {
                    State::Paused
                };
                for entry in manager.entries() {
                    let _ = manager.change(&entry.id, state);
                }
                Ok(json!("OK"))
            }
            "aria2.saveSession" => {
                manager.save(
                    manager
                        .opts()
                        .save_session
                        .as_deref()
                        .context("no save-session configured")?,
                )?;
                Ok(json!("OK"))
            }
            "aria2.shutdown" | "aria2.forceShutdown" => {
                manager.shutdown();
                Ok(json!("OK"))
            }
            _ => bail!("unknown method"),
        }
    }

    fn json(&self, input: Value) -> Value {
        let one = |request: &Value| {
            let id = &request["id"];
            let method = request["method"].as_str().unwrap_or("");
            let params = request["params"].as_array().map_or(&[][..], Vec::as_slice);
            match self.dispatch(method, params, false) {
                Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                Err(e) => {
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":1,"message":e.to_string()}})
                }
            }
        };
        match input {
            Value::Array(requests) => {
                let mut remaining = MAX_CALLS;
                for r in &requests {
                    let cost = if r["method"] == "system.multicall" {
                        r["params"][0].as_array().map_or(1, |a| a.len().max(1))
                    } else {
                        1
                    };
                    if cost > remaining {
                        return json!({"jsonrpc":"2.0","id":null,"error":{"code":1,"message":"too many calls"}});
                    }
                    remaining -= cost;
                }
                Value::Array(requests.iter().map(one).collect())
            }
            v => one(&v),
        }
    }
}

use axum::http::StatusCode;

async fn json_rpc(AppState(s): AppState<Server>, Json(v): Json<Value>) -> impl IntoResponse {
    let Ok(permit) = REQUESTS.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Json(s.json(v)).into_response()
    })
    .await
    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn xml_rpc(AppState(s): AppState<Server>, body: String) -> impl IntoResponse {
    let Ok(permit) = REQUESTS.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        (
            [(CONTENT_TYPE, "text/xml; charset=utf-8")],
            xml::call(&s, &body),
        )
            .into_response()
    })
    .await
    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn websocket(AppState(s): AppState<Server>, ws: WebSocketUpgrade) -> impl IntoResponse {
    let Ok(permit) = SOCKETS.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    ws.max_message_size(4 * 1024 * 1024)
        .max_frame_size(4 * 1024 * 1024)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            messages(s, socket).await;
        })
}

async fn messages(server: Server, mut socket: WebSocket) {
    let mut events: Option<tokio::sync::broadcast::Receiver<(&str, String)>> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if server.manager.stopping()
            || (events.is_none() && tokio::time::Instant::now() >= deadline)
        {
            break;
        }
        let response = tokio::select! {
            message = socket.recv() => match message {
                Some(Ok(Message::Text(t))) => {
                    let value = serde_json::from_str::<Value>(&t).unwrap_or(Value::Null);
                    if events.is_none() && server.authorized(value["params"][0].as_str()) {
                        events = Some(server.manager.events());
                    }
                    let Ok(permit) = REQUESTS.try_acquire() else { break };
                    let s = server.clone();
                    let Ok(reply) = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        s.json(value)
                    }).await else { break };
                    reply
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => continue,
            },
            event = async { events.as_mut().unwrap().recv().await }, if events.is_some() => match event {
                Ok((method,gid)) => json!({"jsonrpc":"2.0","method":method,"params":[{"gid":gid}]}),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            },
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                if server.manager.stopping() { break; }
                continue
            }
        };
        let send = socket.send(Message::Text(response.to_string().into()));
        let sent = tokio::time::timeout(Duration::from_secs(10), send).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
}

pub fn serve(manager: Manager, port: u16, secret: String) -> Result<u8> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
    serve_bound(manager, listener, secret)
}

async fn listen(listener: tokio::net::TcpListener, app: Router, manager: &Manager) -> Result<()> {
    use hyper::server::conn::http1;
    use hyper_util::rt::{TokioIo, TokioTimer};
    use hyper_util::service::TowerToHyperService;
    use tokio::time::{interval, timeout};

    let slots = Arc::new(Semaphore::new(64));
    let mut tasks = tokio::task::JoinSet::new();
    let mut tick = interval(Duration::from_millis(100));
    while !manager.stopping() {
        tokio::select! {
            _ = tick.tick() => continue,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
            incoming = listener.accept() => {
                let (stream, _) = incoming?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let service = TowerToHyperService::new(app.clone());
                tasks.spawn(async move {
                    let _permit = permit;
                    let connection = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5))
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades();
                    // The upgrade hands WebSockets to their own bounded pool.
                    let _ = timeout(Duration::from_secs(30), connection).await;
                });
            }
        }
    }
    // Allow the shutdown response to flush without waiting for idle clients.
    let _ = timeout(Duration::from_secs(1), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

/// Serve a pre-bound loopback socket, allowing startup failures to reach the caller.
pub fn serve_bound(
    manager: Manager,
    listener: std::net::TcpListener,
    secret: String,
) -> Result<u8> {
    ensure!(listener.local_addr()?.ip().is_loopback(), "loopback only");
    listener.set_nonblocking(true)?;
    ensure!(!secret.is_empty(), "RPC requires a secret");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let mut random = [0; 20];
        getrandom::fill(&mut random)?;
        let app = Router::new()
            .route("/jsonrpc", get(websocket).post(json_rpc))
            .route("/rpc", post(xml_rpc))
            .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
            .with_state(Server {
                manager: manager.clone(),
                token: Sha256::digest(format!("token:{secret}")).into(),
                defaults: Arc::new(Mutex::new(manager.opts().clone())),
                session_id: hex::encode(random).into(),
            });
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let engine = manager.clone();
        let runner = tokio::task::spawn_blocking(move || engine.run(true));
        let result = listen(listener, app, &manager).await;
        manager.shutdown();
        result?;
        runner.await?
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn server() -> Server {
        let options = Options::try_parse_from(["aria2c", "--no-conf"]).unwrap();
        Server {
            manager: Manager::new(options.clone()),
            token: Sha256::digest("token:fixture").into(),
            defaults: Arc::new(Mutex::new(options)),
            session_id: "fixture".into(),
        }
    }

    #[test]
    fn queue_admission_is_atomic() {
        let mut s = server();
        let mut opts = s.defaults.lock().clone();
        opts.max_pending_downloads = 2;
        s.manager = Manager::new(opts.clone());
        let job = Job::new(opts, vec!["https://example.org/x".into()]).unwrap();
        s.manager.add(job.clone()).unwrap();
        let batch = vec![job.clone(), job.clone()];
        assert!(s.manager.enqueue_many(batch, None).is_err());
        assert_eq!(s.manager.waiting().len(), 1);
        s.manager.add(job.clone()).unwrap();
        assert!(s.manager.add(job).is_err());
        assert_eq!(s.manager.waiting().len(), 2);
    }

    #[test]
    fn reject_oversized_batch_before_dispatch() {
        let s = server();
        let add =
            json!({"method":"aria2.addUri","params":["token:fixture",["https://example.org/x"]]});
        let many = vec![json!({}); MAX_CALLS];
        let batch = json!([add, {"method":"system.multicall","params":[many]}]);
        assert!(s.json(batch)["error"].is_object());
        assert!(s.manager.entries().is_empty());
    }

    #[test]
    fn authenticate_before_queueing() {
        let s = server();
        let bad = json!({"id":3,"method":"aria2.addUri","params":["token:wrong",["https://example.org/x"]]});
        assert!(s.json(bad)["error"].is_object());
        assert!(s.manager.entries().is_empty());
        let batch = json!([
            {"id":4,"method":"aria2.addUri","params":["token:fixture",["https://example.org/x"]]},
            {"id":5,"method":"aria2.tellWaiting","params":["token:fixture",0,5,["gid","status"]]}
        ]);
        let result = s.json(batch);
        let gid = result[0]["result"].as_str().unwrap();
        assert_eq!(result[1]["result"], json!([{"gid":gid,"status":"waiting"}]));
        s.manager.change(gid, State::Paused).unwrap();
        assert_eq!(s.manager.status(gid).unwrap().0, State::Paused);
        s.manager.change(gid, State::Waiting).unwrap();
        assert_eq!(s.manager.waiting().len(), 1);
        s.manager.change(gid, State::Removed).unwrap();
        assert!(s.manager.waiting().is_empty());
        assert_eq!(s.manager.history().len(), 1);
    }

    #[test]
    fn xml_shares_the_dispatcher() {
        let s = server();
        let body = "<methodCall><methodName>aria2.getVersion</methodName><params>\
                    <param><value><string>token:fixture</string></value></param>\
                    </params></methodCall>";
        assert!(xml::call(&s, body).contains(env!("CARGO_PKG_VERSION")));
        assert!(xml::call(&s, &body.replace("fixture", "bad")).contains("<fault>"));
    }
}
