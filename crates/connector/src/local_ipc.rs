//! Local IPC between a running `ccc` instance (GUI or `ccc run`) and local
//! MCP clients (`ccc local mcp` / `ccc local call`), plus `--standalone`
//! in-process execution.
//!
//! - Unix: owner-only Unix domain socket (`<CCC_DIR>/local.sock`, mode 0600)
//!   plus a per-startup random auth token in `<CCC_DIR>/local.token` (0600).
//! - Windows: local-only named pipe (`\\.\pipe\ccc-local-<hash>`) with
//!   `reject_remote_clients(true)` plus the same auth token in
//!   `<CCC_DIR>\local.token` (protected by user `%APPDATA%` ACLs).

use crate::runtime::Runtime;
use crate::store;
use anyhow::{anyhow, Result};
#[cfg(unix)]
use anyhow::{bail, Context};
use ccc_mcp::{Backend, BoxFuture};
use ccc_proto::{self as proto, IpcReq, IpcResp, Listed, OpOk, Session};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

#[derive(Debug, Serialize, Deserialize)]
struct AuthReq {
    token: String,
    req: IpcReq,
}

fn token_path_in(dir: &Path) -> PathBuf {
    dir.join("local.token")
}

#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    socket_path_in(&store::dir())
}

#[cfg(unix)]
fn socket_path_in(dir: &Path) -> PathBuf {
    dir.join("local.sock")
}

#[cfg(windows)]
pub fn pipe_name() -> String {
    pipe_name_in(&store::dir())
}

#[cfg(windows)]
fn pipe_name_in(dir: &Path) -> String {
    let norm = dir.to_string_lossy().to_ascii_lowercase();
    let hash = hex::encode(Sha256::digest(norm.as_bytes()));
    format!(r"\\.\pipe\ccc-local-{}", &hash[..16])
}

/// Human-readable description of the local IPC endpoint (for CLI `ccc local`).
pub fn endpoint_display() -> String {
    #[cfg(unix)]
    {
        socket_path().display().to_string()
    }
    #[cfg(windows)]
    {
        pipe_name()
    }
}

/// Executable path formatted for a shell command (quoted if it contains spaces).
pub fn exe_for_cmd() -> String {
    let p = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "ccc".into());
    if p.contains(' ') { format!("\"{p}\"") } else { p }
}

/// Copyable command to register `ccc local mcp` in Claude Code.
pub fn claude_add_cmd() -> String {
    format!("claude mcp add remote --scope user -- {} local mcp", exe_for_cmd())
}

/// Scope local session/call IDs into a namespace disjoint from remote hub IDs.
pub fn scope_id(id: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(b"local:");
    h.update(id.to_le_bytes());
    u64::from_le_bytes(h.finalize()[..8].try_into().unwrap()) | 1
}

fn new_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn write_token(path: &Path, token: &str) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("token.tmp");
    std::fs::write(&tmp, token)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn not_running_err(detail: impl std::fmt::Display) -> anyhow::Error {
    anyhow!(
        "CC-connector is not running or local agent access is off ({detail}). \
         Open CC-connector (or run `ccc run`) and enable Local agent, or pass --standalone."
    )
}

/// Dispatch one authenticated `IpcReq` against `rt`.
async fn dispatch(rt: &Arc<Runtime>, req: IpcReq, scope: bool) -> IpcResp {
    match req {
        IpcReq::Machines => {
            let mut list: Vec<Listed> = rt
                .local_machines()
                .into_iter()
                .map(|info| Listed { name: info.alias.clone(), via: String::new(), info })
                .collect();
            list.sort_by(|a, b| a.name.cmp(&b.name));
            IpcResp::Machines(list)
        }
        IpcReq::Op { machine, op, tool, call, session } => {
            let (call, session) = if scope {
                (scope_id(call), Session { id: scope_id(session.id), label: session.label })
            } else {
                (call, session)
            };
            IpcResp::Result(rt.handle_local(&machine, op, tool, call, &session).await)
        }
        IpcReq::EndSession { id } => {
            rt.end_session(if scope { scope_id(id) } else { id });
            IpcResp::Result(Ok(OpOk::Done { n: 0 }))
        }
        IpcReq::Token(_) => IpcResp::Token(Err("token management is only supported by ccc-hub".into())),
    }
}

async fn serve_stream<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, rt: Arc<Runtime>, expected_token: Arc<String>) {
    let Ok(frame) = proto::read_frame::<_, AuthReq>(&mut s).await else { return };
    if !ct_eq(frame.token.as_bytes(), expected_token.as_bytes()) {
        let resp = IpcResp::Result(Err("unauthorized local IPC client".into()));
        let _ = proto::write_frame(&mut s, &resp).await;
        return;
    }
    let resp = dispatch(&rt, frame.req, true).await;
    let _ = proto::write_frame(&mut s, &resp).await;
}

/// Removes local IPC files created by this server instance when dropped.
struct Cleanup {
    token: PathBuf,
    #[cfg(unix)]
    sock: PathBuf,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.token);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// Bound local IPC server, ready to accept connections until `stop` becomes `true`.
pub struct LocalServer {
    token: Arc<String>,
    _cleanup: Cleanup,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(windows)]
    pipe: String,
    #[cfg(windows)]
    first: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl LocalServer {
    pub async fn bind() -> Result<Self> {
        Self::bind_in(&store::dir()).await
    }

    async fn bind_in(dir: &Path) -> Result<Self> {
        let tok_path = token_path_in(dir);
        let token = new_token();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sock = socket_path_in(dir);
            if let Some(d) = sock.parent() {
                std::fs::create_dir_all(d)?;
            }
            if sock.exists() {
                let alive = tokio::time::timeout(Duration::from_millis(500), tokio::net::UnixStream::connect(&sock))
                    .await
                    .is_ok_and(|r| r.is_ok());
                if alive {
                    bail!("another CC-connector instance is already serving local agents");
                }
                let _ = std::fs::remove_file(&sock);
            }
            let listener = tokio::net::UnixListener::bind(&sock).with_context(|| format!("bind {}", sock.display()))?;
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
            write_token(&tok_path, &token)?;
            Ok(Self { token: Arc::new(token), _cleanup: Cleanup { token: tok_path, sock }, listener })
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            let pipe = pipe_name_in(dir);
            let first = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&pipe)
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied => {
                        anyhow!("another CC-connector instance is already serving local agents")
                    }
                    _ => anyhow!("create named pipe {pipe}: {e}"),
                })?;
            write_token(&tok_path, &token)?;
            Ok(Self { token: Arc::new(token), _cleanup: Cleanup { token: tok_path }, pipe, first })
        }
    }

    pub async fn serve(self, rt: Arc<Runtime>, mut stop: watch::Receiver<bool>) {
        let _cleanup = self._cleanup;
        let token = self.token;

        #[cfg(unix)]
        {
            let listener = self.listener;
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((s, _)) = res else { continue };
                        let rt = rt.clone();
                        let token = token.clone();
                        tokio::spawn(async move { serve_stream(s, rt, token).await });
                    }
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                }
            }
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            let pipe = self.pipe;
            let mut server = self.first;
            loop {
                tokio::select! {
                    res = server.connect() => {
                        if let Err(e) = res {
                            rt.push_log(format!("local: accept error: {e}"));
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    }
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                        continue;
                    }
                }
                let connected = server;
                server = match ServerOptions::new().reject_remote_clients(true).create(&pipe) {
                    Ok(s) => s,
                    Err(e) => {
                        rt.push_log(format!("local: pipe listen error: {e}"));
                        let rt2 = rt.clone();
                        let tok2 = token.clone();
                        tokio::spawn(async move { serve_stream(connected, rt2, tok2).await });
                        break;
                    }
                };
                let rt = rt.clone();
                let token = token.clone();
                tokio::spawn(async move { serve_stream(connected, rt, token).await });
            }
        }
    }
}

/// Client backend that talks to a running `ccc` instance over local IPC.
#[derive(Default)]
pub struct LocalIpcBackend {
    dir: Option<PathBuf>,
}

impl LocalIpcBackend {
    #[cfg(test)]
    fn in_dir(dir: PathBuf) -> Self {
        Self { dir: Some(dir) }
    }

    async fn send_inner(&self, req: &IpcReq) -> Result<IpcResp> {
        let dir = self.dir.clone().unwrap_or_else(store::dir);
        let tok_path = token_path_in(&dir);
        let token = std::fs::read_to_string(&tok_path).map_err(|e| not_running_err(e))?.trim().to_string();
        if token.is_empty() {
            return Err(not_running_err("empty auth token"));
        }
        let frame = AuthReq { token, req: req.clone() };

        #[cfg(unix)]
        {
            let sock = socket_path_in(&dir);
            let mut s = tokio::net::UnixStream::connect(&sock).await.map_err(|e| not_running_err(e))?;
            proto::write_frame(&mut s, &frame).await?;
            proto::read_frame(&mut s).await
        }

        #[cfg(windows)]
        {
            use std::time::Instant;
            use tokio::net::windows::named_pipe::ClientOptions;
            let pipe = pipe_name_in(&dir);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut s = loop {
                match ClientOptions::new().open(&pipe) {
                    Ok(s) => break s,
                    // ERROR_PIPE_BUSY (231): another client just connected; retry briefly
                    Err(e) if e.raw_os_error() == Some(231) && Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(e) => return Err(not_running_err(e)),
                }
            };
            proto::write_frame(&mut s, &frame).await?;
            proto::read_frame(&mut s).await
        }
    }
}

impl Backend for LocalIpcBackend {
    fn send<'a>(&'a self, req: &'a IpcReq) -> BoxFuture<'a, Result<IpcResp>> {
        Box::pin(self.send_inner(req))
    }
}

/// Check if a local `ccc` instance is currently listening and accepting requests.
pub async fn is_live() -> bool {
    LocalIpcBackend::default().send_inner(&IpcReq::Machines).await.is_ok()
}

/// Direct in-process backend for `--standalone` headless use (no GUI / daemon).
pub struct StandaloneBackend {
    rt: Arc<Runtime>,
}

impl StandaloneBackend {
    pub fn new(rt: Arc<Runtime>) -> Self {
        Self { rt }
    }
}

impl Backend for StandaloneBackend {
    fn send<'a>(&'a self, req: &'a IpcReq) -> BoxFuture<'a, Result<IpcResp>> {
        let req = req.clone();
        Box::pin(async move {
            if matches!(req, IpcReq::Machines) {
                self.rt.probe_pending_ssh(Duration::from_secs(10)).await;
            }
            let resp = dispatch(&self.rt, req.clone(), false).await;
            if matches!(req, IpcReq::EndSession { .. }) {
                self.rt.save_stats();
            }
            Ok(resp)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{Answer, Decision};
    use crate::store::{Access, Config, Connection, Kind, Perms};
    use ccc_mcp::Options;
    use serde_json::json;
    use std::sync::atomic::Ordering;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ccc-local-ipc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Ephemeral loopback listener that accepts and immediately drops, so SSH
    /// target connection attempts fail cleanly in milliseconds on all OSes.
    async fn dummy_ssh_port() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                drop(s);
            }
        });
        (port, task)
    }

    #[tokio::test]
    async fn ipc_roundtrip_ssh_only_auth_pause_approval_and_session_end() {
        let ipc_dir = temp_dir("rt-ipc");
        let (port, dummy) = dummy_ssh_port().await;

        let local_conn = Connection { name: "laptop".into(), kind: Kind::Local, description: "this pc".into(), ..Default::default() };
        let mut ssh_conn = Connection {
            name: "robot".into(),
            kind: Kind::Ssh,
            host: "127.0.0.1".into(),
            port,
            user: "u".into(),
            description: "ssh test target".into(),
            ..Default::default()
        };
        ssh_conn.perms = Perms::read_only(Access::Ask);
        ssh_conn.perms.read = Access::Deny;
        let cfg = Config { name: "pc".into(), local_agent: true, hub_enabled: false, connections: vec![local_conn, ssh_conn], ..Default::default() };

        let rt = Runtime::new(false);
        rt.load_test_config(cfg.clone());
        rt.interactive.store(true, Ordering::Relaxed);
        let server = LocalServer::bind_in(&ipc_dir).await.unwrap();

        // A second bind against the same dir must fail without overwriting token
        let err = LocalServer::bind_in(&ipc_dir).await.err().unwrap().to_string();
        assert!(err.contains("already serving"), "{err}");

        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(server.serve(rt.clone(), stop_rx));

        let backend = LocalIpcBackend::in_dir(ipc_dir.clone());
        let sess = Session { id: 42, label: "test-local".into() };

        // Remote hub still sees BOTH "laptop" and "robot", and can call "laptop"
        let hub_names: Vec<String> = rt.machines().into_iter().map(|m| m.alias).collect();
        assert!(hub_names.contains(&"laptop".into()) && hub_names.contains(&"robot".into()), "{hub_names:?}");
        let hub_res = rt
            .handle(
                "laptop",
                proto::Op::Exec { cmd: "echo hub_ok".into(), cwd: None, timeout: 10, sudo: false },
                proto::Tool::Exec,
                1,
                &Session { id: 99, label: "remote".into() },
            )
            .await;
        assert!(hub_res.is_ok(), "{hub_res:?}");

        // 1. Local IPC machines listing shows ONLY SSH targets (no "laptop", no `via`)
        let r = ccc_mcp::call(&backend, &sess, "machines", &json!({}), Options::local()).await.unwrap();
        let ccc_mcp::Reply::Text(t) = r else { panic!("expected text") };
        assert!(t.contains("robot") && t.contains("ssh test target"), "{t}");
        assert!(!t.contains("laptop"), "Kind::Local must not be exposed locally: {t}");
        assert!(!t.contains(" via "), "{t}");

        // 2. Direct local agent calls targeting Kind::Local are refused
        let e = ccc_mcp::call(&backend, &sess, "exec", &json!({"machine":"laptop","cmd":"echo nope"}), Options::local())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("not available"), "{e}");

        // 3. Denied tool on SSH target is refused before touching SSH
        let e = ccc_mcp::call(&backend, &sess, "read", &json!({"machine":"robot","path":"/etc/hostname"}), Options::local())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("does not allow `read`"), "{e}");

        // 4. Approval flow + session grant reuse + EndSession revocation on SSH target
        let rt_ans = rt.clone();
        let approver = tokio::spawn(async move {
            loop {
                let ids: Vec<u64> = rt_ans.approvals.lock().unwrap().iter().map(|a| a.id).collect();
                if let Some(id) = ids.first().copied() {
                    rt_ans.answer(id, Answer { decision: Decision::Session, folder: 0, write: false, remember: false });
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        // Approved, then hits our dummy SSH port and fails cleanly at SSH connect (not approval refusal)
        let e = ccc_mcp::call(&backend, &sess, "exec", &json!({"machine":"robot","cmd":"echo ok_local"}), Options::local())
            .await
            .err()
            .unwrap()
            .to_string();
        approver.await.unwrap();
        assert!(!e.contains("refused") && !e.contains("not approve"), "{e}");
        assert_eq!(rt.sessions().iter().filter(|s| s.label == "test-local").count(), 1);

        // Second exec reuses session grant without prompting again (no approver running)
        let e = ccc_mcp::call(&backend, &sess, "exec", &json!({"machine":"robot","cmd":"echo second"}), Options::local())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!e.contains("refused") && !e.contains("not approve"), "{e}");
        assert!(rt.approvals.lock().unwrap().is_empty());

        // EndSession drops the local session grant (leaving remote hub session untouched)
        backend.send(&IpcReq::EndSession { id: sess.id }).await.unwrap();
        assert_eq!(rt.sessions().iter().filter(|s| s.label == "test-local").count(), 0);
        assert_eq!(rt.sessions().iter().filter(|s| s.label == "remote").count(), 1);

        // 5. Pause hides machines and refuses ops
        let mut paused_cfg = cfg;
        paused_cfg.paused = true;
        rt.load_test_config(paused_cfg);
        let r = ccc_mcp::call(&backend, &sess, "machines", &json!({}), Options::local()).await.unwrap();
        assert!(matches!(r, ccc_mcp::Reply::Text(s) if s == Options::local().empty_machines));
        let e = ccc_mcp::call(&backend, &sess, "exec", &json!({"machine":"robot","cmd":"echo hi"}), Options::local())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("paused"), "{e}");

        // 6. Wrong token is rejected
        #[cfg(unix)]
        {
            let mut s = tokio::net::UnixStream::connect(socket_path_in(&ipc_dir)).await.unwrap();
            proto::write_frame(&mut s, &AuthReq { token: "wrong".into(), req: IpcReq::Machines }).await.unwrap();
            let resp: IpcResp = proto::read_frame(&mut s).await.unwrap();
            assert!(matches!(resp, IpcResp::Result(Err(e)) if e.contains("unauthorized")));
        }
        #[cfg(windows)]
        {
            let mut s = tokio::net::windows::named_pipe::ClientOptions::new().open(pipe_name_in(&ipc_dir)).unwrap();
            proto::write_frame(&mut s, &AuthReq { token: "wrong".into(), req: IpcReq::Machines }).await.unwrap();
            let resp: IpcResp = proto::read_frame(&mut s).await.unwrap();
            assert!(matches!(resp, IpcResp::Result(Err(e)) if e.contains("unauthorized")));
        }

        // 7. Clean shutdown removes token/socket
        let _ = stop_tx.send(true);
        task.await.unwrap();
        dummy.abort();
        assert!(!token_path_in(&ipc_dir).exists());
        #[cfg(unix)]
        assert!(!socket_path_in(&ipc_dir).exists());

        // Calling after stop gives a clear message
        let e = ccc_mcp::call(&backend, &sess, "machines", &json!({}), Options::local()).await.err().unwrap().to_string();
        assert!(e.contains("not running"), "{e}");

        let _ = std::fs::remove_dir_all(&ipc_dir);
    }

    #[tokio::test]
    async fn standalone_backend_is_ssh_only_without_ipc_server() {
        let ipc_dir = temp_dir("standalone");
        let (port, dummy) = dummy_ssh_port().await;
        let local_conn = Connection { name: "laptop".into(), kind: Kind::Local, ..Default::default() };
        let ssh_conn = Connection { name: "robot".into(), kind: Kind::Ssh, host: "127.0.0.1".into(), port, user: "u".into(), ..Default::default() };
        let cfg = Config { name: "pc".into(), local_agent: false, hub_enabled: false, connections: vec![local_conn, ssh_conn], ..Default::default() };

        let rt = Runtime::new(false);
        rt.load_test_config(cfg);
        let backend = StandaloneBackend::new(rt.clone());
        let sess = Session { id: 7, label: "standalone".into() };

        let r = ccc_mcp::call(&backend, &sess, "machines", &json!({}), Options::local()).await.unwrap();
        let ccc_mcp::Reply::Text(t) = r else { panic!("expected text") };
        assert!(t.contains("robot"), "{t}");
        assert!(!t.contains("laptop"), "Kind::Local must not be exposed in standalone mode: {t}");

        let e = ccc_mcp::call(&backend, &sess, "exec", &json!({"machine":"laptop","cmd":"echo nope"}), Options::local())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("not available"), "{e}");

        // Verify token op returns clean error
        let resp = backend.send(&IpcReq::Token(ccc_proto::TokenReq::List)).await.unwrap();
        assert!(matches!(resp, IpcResp::Token(Err(_))));

        // Ensure no local IPC files were created by standalone mode
        dummy.abort();
        assert!(!token_path_in(&ipc_dir).exists());
        let _ = std::fs::remove_dir_all(&ipc_dir);
    }
}
