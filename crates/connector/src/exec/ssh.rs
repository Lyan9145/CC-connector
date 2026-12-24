//! SSH targets (robot, other LAN hosts) via russh, with a pooled connection
//! and trust-on-first-use host key checking.

use super::{display_buf, CapBuf, RawOut, Run, DATA_MAX};
use crate::store::{Auth, Connection, Secrets};
use anyhow::{anyhow, bail, Result};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg};
use russh::{client, ChannelMsg, Disconnect};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Returned when SSH authentication fails (wrong password, rejected key,
/// wrong passphrase, or unreadable/missing key). Automatic reconnection must
/// stop on this error so servers with fail2ban do not ban the client.
#[derive(Debug, Clone)]
pub struct AuthError {
    pub message: String,
}

impl AuthError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self { message: msg.into() }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AuthError {}

/// True when `e` (or any error in its chain) is an SSH [`AuthError`].
pub fn is_auth_error(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| cause.is::<AuthError>())
}

/// OpenSSH default key filenames in standard preference order.
const DEFAULT_KEY_NAMES: &[&str] = &[
    "id_ed25519",
    "id_ecdsa",
    "id_rsa",
    "id_ed25519_sk",
    "id_ecdsa_sk",
    "id_dsa",
];

/// Files in `~/.ssh` that are never user private keys.
const IGNORED_NAMES: &[&str] = &[
    "config",
    "known_hosts",
    "known_hosts.old",
    "authorized_keys",
    "authorized_keys2",
    "environment",
    "rc",
];

/// True if `path` is a small regular file whose header looks like an OpenSSH
/// or PEM private key.
fn is_private_key_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else { return false };
    if !meta.is_file() || meta.len() == 0 || meta.len() > 64 * 1024 {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let mut buf = [0u8; 256];
    let Ok(n) = f.read(&mut buf) else { return false };
    let head = String::from_utf8_lossy(&buf[..n]);
    head.contains("-----BEGIN ") && head.contains("PRIVATE KEY-----")
}

/// Format a key path for display/storage (`~/.ssh/...` when under `home`).
fn format_key_path(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() {
            return "~".into();
        }
        return format!("~/{rel_str}");
    }
    path.to_string_lossy().to_string()
}

/// Extract existing private key paths referenced by `IdentityFile` lines in an
/// OpenSSH config file.
fn identity_files_from_config(config_path: &Path, home: &Path) -> Vec<PathBuf> {
    let Ok(text) = std::fs::read_to_string(config_path) else { return vec![] };
    let mut out = vec![];
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((kw, rest)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else { continue };
        if !kw.eq_ignore_ascii_case("IdentityFile") {
            continue;
        }
        let raw = rest.trim().trim_start_matches('=').trim().trim_matches('"').trim_matches('\'');
        if raw.is_empty() || raw.contains('%') {
            continue;
        }
        let expanded = if raw == "~" {
            home.to_path_buf()
        } else if let Some(r) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
            home.join(r)
        } else {
            PathBuf::from(raw)
        };
        if is_private_key_file(&expanded) {
            out.push(expanded);
        }
    }
    out
}

/// Discover private key files available for the current user (`~/.ssh` and any
/// `IdentityFile` entries in `~/.ssh/config`). Default OpenSSH keys appear
/// first in preference order, followed by other keys alphabetically.
pub fn discover_keys() -> Vec<String> {
    let home = crate::exec::local::home();
    discover_keys_in(&home.join(".ssh"), &home)
}

fn discover_keys_in(ssh_dir: &Path, home: &Path) -> Vec<String> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut defaults: Vec<(usize, String)> = vec![];
    let mut others: Vec<String> = vec![];

    let mut add = |p: PathBuf| {
        let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if !seen.insert(canon) {
            return;
        }
        let shown = format_key_path(&p, home);
        let in_ssh = p.parent().is_some_and(|dir| dir == ssh_dir);
        let default_rank = if in_ssh {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|name| DEFAULT_KEY_NAMES.iter().position(|d| *d == name))
        } else {
            None
        };
        match default_rank {
            Some(rank) => defaults.push((rank, shown)),
            None => others.push(shown),
        }
    };

    if let Ok(entries) = std::fs::read_dir(ssh_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".pub")
                || lower.ends_with(".ppk")
                || lower.ends_with(".old")
                || lower.ends_with(".bak")
                || lower.starts_with("ssh_host_")
                || IGNORED_NAMES.contains(&lower.as_str())
            {
                continue;
            }
            if is_private_key_file(&p) {
                add(p);
            }
        }
    }

    for p in identity_files_from_config(&ssh_dir.join("config"), home) {
        add(p);
    }

    defaults.sort_by_key(|(rank, _)| *rank);
    others.sort();
    defaults.into_iter().map(|(_, s)| s).chain(others).collect()
}

pub struct Client {
    expected: String,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let fp = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        *self.seen.lock().unwrap() = Some(fp.clone());
        Ok(self.expected.is_empty() || self.expected == fp)
    }
}

/// Called with (connection name, fingerprint) when a host key is first trusted.
pub type KeyCallback = Box<dyn Fn(&str, &str) + Send + Sync>;

enum PreparedAuth {
    Password(String),
    Key(Arc<russh::keys::PrivateKey>),
}

pub struct SshTarget {
    pub conn: Connection,
    pub secrets: Secrets,
    handle: tokio::sync::Mutex<Option<Arc<client::Handle<Client>>>>,
    /// Set after an authentication failure so we stop reconnecting until the
    /// owner fixes credentials or explicitly clicks retry.
    auth_failed: Mutex<Option<String>>,
    /// Called with the fingerprint when a host key is trusted for the first time.
    on_new_key: KeyCallback,
}

impl SshTarget {
    pub fn new(conn: Connection, secrets: Secrets, on_new_key: KeyCallback) -> Self {
        Self { conn, secrets, handle: Default::default(), auth_failed: Default::default(), on_new_key }
    }

    pub async fn is_connected(&self) -> bool {
        self.handle.lock().await.as_ref().is_some_and(|h| !h.is_closed())
    }

    /// True if authentication previously failed and automatic retries are paused.
    pub fn is_auth_failed(&self) -> bool {
        self.auth_failed.lock().unwrap().is_some()
    }

    /// Last authentication failure message, if automatic retries are paused.
    pub fn auth_failure(&self) -> Option<String> {
        self.auth_failed.lock().unwrap().clone()
    }

    /// Allow a fresh authentication attempt (after the user edits credentials
    /// or explicitly requests a manual retry).
    pub fn clear_auth_failed(&self) {
        *self.auth_failed.lock().unwrap() = None;
    }

    pub async fn disconnect(&self) {
        if let Some(h) = self.handle.lock().await.take() {
            let _ = h.disconnect(Disconnect::ByApplication, "", "en").await;
        }
    }

    async fn get(&self) -> Result<Arc<client::Handle<Client>>> {
        let mut g = self.handle.lock().await;
        if let Some(h) = g.as_ref() {
            if !h.is_closed() {
                return Ok(h.clone());
            }
        }
        if let Some(msg) = self.auth_failed.lock().unwrap().clone() {
            return Err(AuthError::new(msg).into());
        }
        let res = tokio::time::timeout(Duration::from_secs(20), self.connect())
            .await
            .map_err(|_| anyhow!("connect timed out"))
            .and_then(|r| r);
        match res {
            Ok(h) => {
                let h = Arc::new(h);
                *g = Some(h.clone());
                Ok(h)
            }
            Err(e) => {
                if let Some(ae) = e.downcast_ref::<AuthError>() {
                    *self.auth_failed.lock().unwrap() = Some(ae.message.clone());
                }
                Err(e)
            }
        }
    }

    /// Prepare credentials locally before opening a TCP/SSH connection so
    /// missing passwords or wrong key passphrases never trigger preauth
    /// disconnects on the server.
    fn prepare_auth(&self) -> Result<PreparedAuth> {
        let c = &self.conn;
        match c.auth {
            Auth::Password => {
                let pw = self
                    .secrets
                    .password
                    .clone()
                    .ok_or_else(|| AuthError::new("no password saved for this connection"))?;
                Ok(PreparedAuth::Password(pw))
            }
            Auth::Key => {
                if c.key_path.trim().is_empty() {
                    return Err(AuthError::new("no private key file configured").into());
                }
                let path = crate::exec::local::expand(&c.key_path);
                let key = russh::keys::load_secret_key(&path, self.secrets.passphrase.as_deref())
                    .map_err(|e| AuthError::new(format!("load key {}: {e}", c.key_path)))?;
                Ok(PreparedAuth::Key(Arc::new(key)))
            }
        }
    }

    /// Connect and authenticate. Returns the host key fingerprint seen.
    async fn connect(&self) -> Result<client::Handle<Client>> {
        let c = &self.conn;
        if c.host.is_empty() || c.user.is_empty() {
            bail!("host and user must be set");
        }
        let prepared = self.prepare_auth()?;
        let cfg = Arc::new(client::Config {
            inactivity_timeout: None,
            keepalive_interval: Some(Duration::from_secs(20)),
            keepalive_max: 3,
            nodelay: true,
            ..Default::default()
        });
        let seen = Arc::new(Mutex::new(None));
        let handler = Client { expected: c.host_key.clone(), seen: seen.clone() };
        let res = if c.iface.is_empty() {
            client::connect(cfg, (c.host.as_str(), c.port), handler).await
        } else {
            let stream = crate::netif::connect(&c.host, c.port, &c.iface).await?;
            client::connect_stream(cfg, stream, handler).await
        };
        let fp = seen.lock().unwrap().clone();
        let mut h = match res {
            Ok(h) => h,
            Err(e) => {
                if let Some(fp) = &fp {
                    if !c.host_key.is_empty() && *fp != c.host_key {
                        bail!(
                            "HOST KEY MISMATCH: trusted {}, server presented {fp}. If the machine was \
                             reinstalled, use 'forget host key' in the connector",
                            c.host_key
                        );
                    }
                }
                return Err(anyhow!("connect failed: {e}"));
            }
        };
        let auth_res = match prepared {
            PreparedAuth::Password(pw) => h.authenticate_password(&c.user, pw).await,
            PreparedAuth::Key(key) => {
                let hash = h.best_supported_rsa_hash().await?.flatten();
                h.authenticate_publickey(&c.user, PrivateKeyWithHashAlg::new(key, hash)).await
            }
        };
        match auth_res {
            Ok(r) if r.success() => {}
            Ok(_) => {
                let _ = h.disconnect(Disconnect::ByApplication, "", "en").await;
                let msg = match c.auth {
                    Auth::Password => "authentication failed (wrong username or password)",
                    Auth::Key => "authentication failed (server rejected the private key)",
                };
                return Err(AuthError::new(msg).into());
            }
            Err(russh::Error::Disconnect) => {
                return Err(AuthError::new("authentication failed (server disconnected during authentication)").into());
            }
            Err(e) => {
                let text = e.to_string();
                let lower = text.to_ascii_lowercase();
                if lower.contains("disconnect") || lower.contains("auth") || lower.contains("permission denied") {
                    return Err(AuthError::new(format!("authentication failed ({text})")).into());
                }
                return Err(e.into());
            }
        }
        if c.host_key.is_empty() {
            if let Some(fp) = fp {
                (self.on_new_key)(&c.name, &fp);
            }
        }
        Ok(h)
    }

    /// Run a POSIX script (always through bash, independent of login shell).
    pub async fn run(&self, r: Run<'_>) -> Result<RawOut> {
        let h = self.get().await?;
        let mut ch = match h.channel_open_session().await {
            Ok(ch) => ch,
            Err(_) => {
                // stale connection: reconnect once
                *self.handle.lock().await = None;
                self.get().await?.channel_open_session().await?
            }
        };
        let cmd = format!("bash -c {}", ccc_proto::shq(r.script));
        ch.exec(true, cmd.as_bytes()).await?;
        if let Some(data) = r.stdin {
            ch.data(&data[..]).await?;
        }
        ch.eof().await?;
        let mut out = if r.display { display_buf() } else { CapBuf::new(DATA_MAX, 0) };
        let mut err = CapBuf::new(256 << 10, 0);
        let mut code = None;
        let mut killed = false;
        let deadline = tokio::time::sleep(r.timeout);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                msg = ch.wait() => match msg {
                    Some(ChannelMsg::Data { data }) => out.push(&data),
                    Some(ChannelMsg::ExtendedData { data, .. }) => err.push(&data),
                    Some(ChannelMsg::ExitStatus { exit_status }) => code = Some(exit_status as i32),
                    Some(ChannelMsg::ExitSignal { .. }) => code = code.or(Some(-1)),
                    Some(_) => {}
                    None => break,
                },
                _ = &mut deadline => {
                    // keep partial output; closing the channel hangs up the remote command
                    killed = true;
                    let _ = ch.close().await;
                    code = None;
                    break;
                }
            }
        }
        anyhow::ensure!(r.display || !out.overflowed(), "output exceeds {} MB", DATA_MAX >> 20);
        Ok(RawOut { code, stdout: out.finish(), stderr: err.finish(), killed })
    }

    /// Detect OS on the remote side.
    pub async fn probe(&self) -> Result<String> {
        let o = self
            .run(Run {
                script: "uname -s; (. /etc/os-release 2>/dev/null && echo \"$PRETTY_NAME\")",
                stdin: None,
                timeout: Duration::from_secs(15),
                display: true,
            })
            .await?;
        let s = String::from_utf8_lossy(&o.stdout);
        let mut it = s.lines();
        let kernel = it.next().unwrap_or("").trim().to_lowercase();
        if kernel.is_empty() {
            bail!("unexpected probe output (non-POSIX host?)");
        }
        Ok(match it.next().map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => format!("{kernel} ({p})"),
            None => kernel,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----\n";
    const FAKE_RSA: &str = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n";

    #[test]
    fn discover_keys_orders_defaults_and_filters_non_keys() {
        let tmp = std::env::temp_dir().join(format!("ccc-ssh-keys-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ssh = tmp.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        let extra_dir = tmp.join("keys");
        std::fs::create_dir_all(&extra_dir).unwrap();

        std::fs::write(ssh.join("id_rsa"), FAKE_RSA).unwrap();
        std::fs::write(ssh.join("id_rsa.pub"), "ssh-rsa AAAA... user@host\n").unwrap();
        std::fs::write(ssh.join("id_ed25519"), FAKE_KEY).unwrap();
        std::fs::write(ssh.join("id_ed25519.pub"), "ssh-ed25519 AAAA... user@host\n").unwrap();
        std::fs::write(ssh.join("work_key"), FAKE_KEY).unwrap();
        std::fs::write(ssh.join("alpha_key"), FAKE_KEY).unwrap();
        std::fs::write(ssh.join("ssh_host_ed25519_key"), FAKE_KEY).unwrap();
        std::fs::write(ssh.join("known_hosts"), "github.com ssh-ed25519 AAAA\n").unwrap();
        std::fs::write(ssh.join("random.txt"), "not a key\n").unwrap();
        std::fs::write(extra_dir.join("server.pem"), FAKE_RSA).unwrap();
        std::fs::write(
            ssh.join("config"),
            "Host prod\n  IdentityFile ~/keys/server.pem\n  IdentityFile ~/.ssh/id_ed25519\n",
        )
        .unwrap();

        let keys = discover_keys_in(&ssh, &tmp);
        assert_eq!(
            keys,
            vec![
                "~/.ssh/id_ed25519",
                "~/.ssh/id_rsa",
                "~/.ssh/alpha_key",
                "~/.ssh/work_key",
                "~/keys/server.pem",
            ]
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn missing_password_marks_auth_failed_without_connecting() {
        let conn = Connection {
            name: "srv".into(),
            host: "127.0.0.1".into(),
            port: 1,
            user: "ubuntu".into(),
            auth: Auth::Password,
            ..Default::default()
        };
        let t = SshTarget::new(conn, Secrets::default(), Box::new(|_, _| {}));
        assert!(!t.is_auth_failed());
        let err = t.probe().await.unwrap_err();
        assert!(is_auth_error(&err), "{err:#}");
        assert!(t.is_auth_failed());
        t.clear_auth_failed();
        assert!(!t.is_auth_failed());
    }
}
