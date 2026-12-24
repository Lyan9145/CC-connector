//! Hub MCP stdio server and local Unix-socket IPC transport.

use anyhow::{anyhow, Result};
use ccc_mcp::{Backend, BoxFuture, Options};
use ccc_proto::{self as proto, IpcReq, IpcResp, Session};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::UnixStream;

pub use ccc_mcp::{new_session, Reply};

struct UnixBackend(PathBuf);

impl Backend for UnixBackend {
    fn send<'a>(&'a self, req: &'a IpcReq) -> BoxFuture<'a, Result<IpcResp>> {
        Box::pin(ipc(&self.0, req))
    }
}

pub async fn ipc(sock: &Path, req: &IpcReq) -> Result<IpcResp> {
    let mut s = UnixStream::connect(sock)
        .await
        .map_err(|e| anyhow!("hub daemon not reachable at {} ({e}); start it with `ccc-hub serve`", sock.display()))?;
    proto::write_frame(&mut s, req).await?;
    proto::read_frame(&mut s).await
}

pub async fn run(sock: PathBuf) -> Result<()> {
    ccc_mcp::run(Arc::new(UnixBackend(sock)), Options::hub()).await
}

pub async fn call(sock: &Path, session: &Session, name: &str, a: &Value) -> Result<Reply> {
    ccc_mcp::call(&UnixBackend(sock.to_path_buf()), session, name, a, Options::hub()).await
}
