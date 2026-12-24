#[cfg(feature = "gui")]
mod analytics;
mod exec;
mod filters;
#[cfg(feature = "gui")]
mod gui;
#[cfg(feature = "gui")]
mod i18n;
mod local_ipc;
mod mcp;
mod ops;
mod paths;
mod netif;
mod pin;
mod proxy;
mod redact;
mod runtime;
mod stats;
mod store;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use store::{Access, Auth, Connection, FilterAction, FolderAccess, Kind, Perm};

/// CC-connector: lets Claude Code (locally on this PC or on a server) work on
/// SSH hosts and this machine without exposing credentials. Run without arguments
/// to open the GUI.
#[derive(Parser)]
#[command(name = "ccc", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Open the GUI (default).
    Gui,
    /// Run headless (no GUI), logging activity to stderr.
    Run,
    /// Show or set hub settings.
    Hub {
        /// Pairing code from `ccc-hub token new/pair` (sets URL, token, certificate).
        #[arg(long)]
        pair: Option<String>,
        /// Hub URL, e.g. wss://server.example.com/ccc
        #[arg(long)]
        url: Option<String>,
        /// Prompt for the hub token (from `ccc-hub token new`).
        #[arg(long)]
        token: bool,
        /// Read the hub token from stdin instead of prompting.
        #[arg(long)]
        token_stdin: bool,
        /// Name of this connector as shown to the hub.
        #[arg(long)]
        name: Option<String>,
        /// Reach the hub through a proxy: http://host:port, socks5://host:port,
        /// `system` (the OS proxy settings) or `off`.
        #[arg(long)]
        proxy: Option<String>,
        /// User name for the proxy (empty = none); prompts for its password.
        #[arg(long)]
        proxy_user: Option<String>,
        /// Network adapter for the hub link (see `ccc adapters`), or `auto`.
        #[arg(long, value_name = "NAME")]
        adapter: Option<String>,
        /// Enable connecting to the configured remote hub.
        #[arg(long, conflicts_with = "off")]
        on: bool,
        /// Disable connecting to the remote hub (keeps saved pairing/token).
        #[arg(long)]
        off: bool,
    },
    /// Local agent access (standalone, no dedicated server needed).
    Local {
        #[command(subcommand)]
        cmd: Option<LocalCmd>,
    },
    /// Add a connection.
    Add {
        name: String,
        #[command(flatten)]
        o: ConnArgs,
    },
    /// Change a connection.
    Edit {
        name: String,
        /// Rename the connection.
        #[arg(long)]
        rename: Option<String>,
        #[command(flatten)]
        o: ConnArgs,
    },
    /// Remove a connection and its saved secrets.
    Rm { name: String },
    /// List connections.
    List,
    /// Show one connection in full (permissions, notes).
    Show { name: String },
    /// Test a connection (trusts the host key on first use).
    Test { name: String },
    /// Forget the trusted host key of a connection.
    ForgetHostkey { name: String },
    /// Pause/resume: while paused the agent sees no machines.
    Pause {
        #[arg(long)]
        off: bool,
    },
    /// Print a systemd user unit for `ccc run`.
    PrintSystemd,
    /// List network adapters (names for --adapter).
    Adapters,
    /// Security filters: list them, change what they do, or test a command.
    Security {
        #[command(subcommand)]
        cmd: Option<SecCmd>,
    },
    /// MCP servers on this computer, for the agent's `mcp` tool.
    Mcp {
        #[command(subcommand)]
        cmd: Option<McpCmd>,
    },
    /// Open the GUI with generated statistics on the Activity tab (design preview).
    #[command(hide = true)]
    Preview,
}

#[derive(Subcommand)]
enum LocalCmd {
    /// Show local agent status and MCP registration command.
    Status,
    /// Enable local agent access in config.toml.
    On,
    /// Disable local agent access in config.toml.
    Off,
    /// MCP stdio server for local agents (`claude mcp add remote --scope user -- ccc local mcp`).
    Mcp {
        /// Run directly in-process without needing the GUI or `ccc run` (headless; Ask tools are refused).
        #[arg(long)]
        standalone: bool,
    },
    /// Call a tool directly against the local connector, e.g. `ccc local call machines`.
    Call {
        tool: String,
        #[arg(default_value = "{}")]
        args: String,
        /// Run directly in-process without needing the GUI or `ccc run`.
        #[arg(long)]
        standalone: bool,
    },
}

#[derive(Subcommand)]
enum McpCmd {
    /// List the MCP servers (of one connection, or all).
    List { machine: Option<String> },
    /// Add or replace an MCP server on a "This computer" connection, e.g.
    /// `ccc mcp add laptop blender -- uvx blender-mcp` or
    /// `ccc mcp add laptop web --url http://127.0.0.1:8000/mcp`.
    Add {
        machine: String,
        name: String,
        /// Connect to a server listening on this URL instead of starting a program.
        #[arg(long)]
        url: Option<String>,
        /// Environment variable for the program (repeatable); kept in the keyring.
        #[arg(long = "env", value_name = "KEY=VALUE")]
        env: Vec<String>,
        /// HTTP header for --url servers (repeatable); kept in the keyring.
        #[arg(long = "header", value_name = "NAME: VALUE")]
        header: Vec<String>,
        /// allow, ask (each call needs your approval) or deny.
        #[arg(long, default_value = "ask")]
        access: String,
        /// Folder the program starts in (default: the connection's, else home).
        #[arg(long)]
        cwd: Option<String>,
        /// Default seconds a tool call may take (1-3600).
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// The program and its arguments, after `--`.
        #[arg(last = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Change an MCP server's access or timeout, or turn it on or off.
    Set {
        machine: String,
        name: String,
        /// allow, ask or deny.
        #[arg(long)]
        access: Option<String>,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long)]
        disable: bool,
    },
    /// Remove an MCP server (and its saved variables / headers).
    Rm { machine: String, name: String },
    /// Start an MCP server once and list its tools.
    Test { machine: String, name: String },
}

#[derive(Subcommand)]
enum SecCmd {
    /// List the filters and what each does.
    List,
    /// Set what a filter does: off, warn, ask or block (built-in id or custom name).
    Set { filter: String, action: String },
    /// Turn all filters on or off.
    Enable {
        #[arg(long)]
        off: bool,
    },
    /// Add your own filter (a regular expression).
    Add {
        name: String,
        pattern: String,
        /// What to match: cmd, read, write, content (comma-separated).
        #[arg(long, default_value = "cmd")]
        on: String,
        /// off, warn, ask or block.
        #[arg(long, default_value = "ask")]
        action: String,
    },
    /// Remove one of your own filters.
    Rm { name: String },
    /// Show which filters a command would trigger.
    Test {
        text: String,
        /// Treat the text as: cmd, read, write or content.
        #[arg(long, default_value = "cmd")]
        on: String,
    },
}

#[derive(Args, Default)]
struct ConnArgs {
    /// This machine itself (no SSH).
    #[arg(long)]
    local: bool,
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    user: Option<String>,
    /// Use this private key file instead of password login.
    #[arg(long)]
    key: Option<String>,
    /// Use password login (switches auth back from key).
    #[arg(long)]
    password_auth: bool,
    /// Prompt for the password (SSH login and/or sudo).
    #[arg(long)]
    password: bool,
    /// Read the password from stdin.
    #[arg(long)]
    password_stdin: bool,
    /// Prompt for the private key passphrase.
    #[arg(long)]
    passphrase: bool,
    /// Remove the saved password.
    #[arg(long)]
    clear_password: bool,
    /// Notes for the agent (may be multi-line; shown with the machine list).
    #[arg(long)]
    desc: Option<String>,
    /// Read the notes for the agent from a file.
    #[arg(long, value_name = "FILE")]
    desc_file: Option<String>,
    /// Default working directory.
    #[arg(long)]
    cwd: Option<String>,
    /// Shell lines prepended to every command (e.g. source a ROS setup).
    #[arg(long)]
    init: Option<String>,
    /// Permission preset: full, ask (ask before changes), ask-all, read-only.
    #[arg(long, value_name = "PRESET")]
    access: Option<String>,
    /// Allow these without asking, e.g. --allow read,pull  (tools: exec read
    /// write edit push pull job sudo, or "all"). Applied after --access.
    #[arg(long, value_name = "TOOLS")]
    allow: Vec<String>,
    /// Ask the owner (in the GUI) before each use of these.
    #[arg(long, value_name = "TOOLS")]
    ask: Vec<String>,
    /// Never allow these.
    #[arg(long, value_name = "TOOLS")]
    deny: Vec<String>,
    /// Folder rule for the file tools, LEVEL=PATH (repeatable). Levels: full,
    /// read-ask (read; ask once per session to write), read, ask (ask once per
    /// session), deny. `none=PATH` removes the rule for PATH.
    #[arg(long, value_name = "LEVEL=PATH")]
    folder: Vec<String>,
    /// Access outside the listed folders (same levels; full = no folder limits).
    #[arg(long, value_name = "LEVEL")]
    elsewhere: Option<String>,
    /// Network adapter to reach the host through (see `ccc adapters`), or
    /// `auto` to let the system choose.
    #[arg(long, value_name = "NAME")]
    adapter: Option<String>,
    /// Same as --allow sudo.
    #[arg(long)]
    sudo: bool,
    /// Same as --deny sudo.
    #[arg(long)]
    no_sudo: bool,
    #[arg(long)]
    enable: bool,
    #[arg(long)]
    disable: bool,
}

fn read_stdin_line() -> Result<String> {
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

fn perm_list(s: &str) -> Result<Vec<Perm>> {
    if s.trim() == "all" {
        return Ok(Perm::ALL.to_vec());
    }
    s.split([',', ' '])
        .filter(|x| !x.is_empty())
        .map(|x| Perm::parse(x).with_context(|| format!("unknown tool '{x}' (exec read write edit push pull job sudo)")))
        .collect()
}

/// `--adapter NAME|auto`: the stored adapter name ("" = automatic).
fn adapter_arg(a: &str) -> Result<String> {
    let a = a.trim();
    if a.is_empty() || a.eq_ignore_ascii_case("auto") || a.eq_ignore_ascii_case("automatic") {
        return Ok(String::new());
    }
    if !netif::list().iter().any(|x| x.name == a) {
        eprintln!("warning: no network adapter named '{a}' right now (see `ccc adapters`); saved anyway");
    }
    Ok(a.to_string())
}

fn apply(c: &mut Connection, o: &ConnArgs) -> Result<()> {
    if o.local {
        c.kind = Kind::Local;
    }
    if let Some(v) = &o.host {
        c.kind = Kind::Ssh;
        c.host = v.clone();
    }
    if let Some(v) = o.port {
        c.port = v;
    }
    if let Some(v) = &o.user {
        c.user = v.clone();
    }
    if let Some(v) = &o.key {
        c.auth = Auth::Key;
        c.key_path = v.clone();
    }
    if o.password_auth {
        c.auth = Auth::Password;
    }
    if let Some(v) = &o.desc {
        c.description = v.replace("\\n", "\n");
    }
    if let Some(f) = &o.desc_file {
        c.description = std::fs::read_to_string(f).with_context(|| format!("read {f}"))?.trim_end().to_string();
    }
    if let Some(v) = &o.cwd {
        c.cwd = v.clone();
    }
    if let Some(v) = &o.init {
        c.init = v.clone();
    }
    if let Some(p) = &o.access {
        let Some((_, _, perms)) = store::PRESETS.iter().find(|(k, _, _)| k == p) else {
            bail!("unknown preset '{p}' (full, ask, ask-all, read-only)");
        };
        c.perms = *perms;
    }
    for (list, level) in [(&o.allow, Access::Allow), (&o.ask, Access::Ask), (&o.deny, Access::Deny)] {
        for l in list {
            for p in perm_list(l)? {
                c.perms.set(p, level);
            }
        }
    }
    for f in &o.folder {
        let Some((lvl, path)) = f.split_once('=') else { bail!("--folder takes LEVEL=PATH, e.g. full=~/project") };
        let path = path.trim().to_string();
        if path.is_empty() {
            bail!("--folder: empty path");
        }
        c.folders.retain(|r| r.path != path);
        if lvl != "none" {
            let access = FolderAccess::parse(lvl).with_context(|| format!("unknown folder level '{lvl}' (full, read-ask, read, ask, deny, none)"))?;
            c.folders.push(store::FolderRule { path, access });
        }
    }
    if let Some(l) = &o.elsewhere {
        c.elsewhere = FolderAccess::parse(l).with_context(|| format!("unknown folder level '{l}' (full, read-ask, read, ask, deny)"))?;
    }
    if let Some(a) = &o.adapter {
        c.iface = adapter_arg(a)?;
    }
    if o.sudo {
        c.perms.sudo = Access::Allow;
    }
    if o.no_sudo {
        c.perms.sudo = Access::Deny;
    }
    if o.enable {
        c.enabled = true;
    }
    if o.disable {
        c.enabled = false;
    }
    if c.kind == Kind::Ssh && (c.host.is_empty() || c.user.is_empty()) {
        bail!("SSH connections need --host and --user (or use --local)");
    }
    Ok(())
}

fn save_secrets(name: &str, o: &ConnArgs) -> Result<()> {
    if o.clear_password {
        store::del_secret(&store::pw_key(name))?;
    }
    let pw = if o.password_stdin {
        Some(read_stdin_line()?)
    } else if o.password {
        Some(rpassword::prompt_password(format!("password for {name}: "))?)
    } else {
        None
    };
    if let Some(p) = pw {
        store::set_secret(&store::pw_key(name), &p)?;
    }
    if o.passphrase {
        let p = rpassword::prompt_password(format!("key passphrase for {name}: "))?;
        store::set_secret(&store::pp_key(name), &p)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Cmd::Gui) {
        Cmd::Gui => {
            #[cfg(feature = "gui")]
            {
                gui::run()
            }
            #[cfg(not(feature = "gui"))]
            bail!("built without GUI; use `ccc run`")
        }
        Cmd::Preview => {
            #[cfg(feature = "gui")]
            {
                gui::run_with(true)
            }
            #[cfg(not(feature = "gui"))]
            bail!("built without GUI")
        }
        Cmd::Run => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async {
                let r = runtime::Runtime::new(true);
                for l in r.log.lock().unwrap().iter() {
                    eprintln!("{l}");
                }
                eprintln!("config: {}", store::config_path().display());
                r.start();
                tokio::signal::ctrl_c().await?;
                r.shutdown().await;
                Ok(())
            })
        }
        Cmd::Local { cmd } => local_cmd(cmd.unwrap_or(LocalCmd::Status)),
        Cmd::Hub { pair, url, token, token_stdin, name, proxy, proxy_user, adapter, on, off } => {
            let paired = pair.is_some();
            if let Some(code) = pair {
                let p = store::apply_pairing(&code)?;
                println!("paired with {}{}", p.url, if p.cert.is_some() { " (pinned self-signed certificate)" } else { "" });
            }
            let mut c = store::load()?;
            let set_url = url.is_some();
            if let Some(u) = url {
                if !(u.starts_with("ws://") || u.starts_with("wss://")) {
                    bail!("hub URL must start with wss:// (or ws:// for testing)");
                }
                if u != c.hub_url {
                    c.hub_cert.clear();
                }
                c.hub_url = u;
            }
            if on || ((paired || set_url) && !off) {
                c.hub_enabled = true;
            }
            if off {
                c.hub_enabled = false;
            }
            if let Some(n) = name {
                store::validate_name(&n)?;
                c.name = n;
            }
            let tok = if token_stdin {
                Some(read_stdin_line()?)
            } else if token {
                Some(rpassword::prompt_password("hub token: ")?)
            } else {
                None
            };
            if let Some(t) = tok {
                store::set_secret(store::HUB_TOKEN, t.trim())?;
            }
            if let Some(p) = proxy {
                match p.trim() {
                    "off" | "none" | "" => c.proxy.mode = store::ProxyMode::Off,
                    "system" => c.proxy.mode = store::ProxyMode::System,
                    u => {
                        let r = proxy::parse(u)?;
                        c.proxy.mode = store::ProxyMode::Manual;
                        c.proxy.url = u.to_string();
                        if !r.user.is_empty() && proxy_user.is_none() {
                            c.proxy.user = r.user;
                        }
                    }
                }
            }
            if let Some(a) = adapter {
                c.hub_iface = adapter_arg(&a)?;
            }
            if let Some(u) = proxy_user {
                c.proxy.user = u.trim().to_string();
                if c.proxy.user.is_empty() {
                    store::del_secret(store::PROXY_PW)?;
                } else {
                    let pw = rpassword::prompt_password("proxy password (empty = none): ")?;
                    if pw.is_empty() {
                        store::del_secret(store::PROXY_PW)?;
                    } else {
                        store::set_secret(store::PROXY_PW, &pw)?;
                    }
                }
            }
            store::save(&c)?;
            println!("name:        {}", c.name);
            println!("remote hub:  {}", if c.hub_enabled { "on" } else { "off" });
            println!("local agent: {}", if c.local_agent { "on" } else { "off" });
            println!("url:         {}", if c.hub_url.is_empty() { "(not set)" } else { &c.hub_url });
            println!("token:       {}", if store::get_secret(store::HUB_TOKEN)?.is_some() { "saved" } else { "(not set)" });
            if !c.hub_cert.is_empty() {
                println!("cert:        {} (pinned)", c.hub_cert);
            }
            match c.proxy.mode {
                store::ProxyMode::Off => println!("proxy:       off"),
                store::ProxyMode::System => println!("proxy:       system ({})", proxy::describe_system()),
                store::ProxyMode::Manual => println!("proxy:       {}", c.proxy.url),
            }
            if !c.proxy.user.is_empty() {
                println!("proxy user:  {}", c.proxy.user);
            }
            println!("adapter:     {}", if c.hub_iface.is_empty() { "automatic" } else { &c.hub_iface });
            println!("config:      {}", store::config_path().display());
            Ok(())
        }
        Cmd::Add { name, o } => {
            store::validate_name(&name)?;
            let mut c = store::load()?;
            if c.get(&name).is_some() {
                bail!("connection '{name}' exists; use `ccc edit`");
            }
            let mut conn = Connection { name: name.clone(), ..Default::default() };
            apply(&mut conn, &o)?;
            save_secrets(&name, &o)?;
            if conn.kind == Kind::Ssh && conn.auth == Auth::Password && store::get_secret(&store::pw_key(&name))?.is_none() {
                eprintln!("note: no password saved; add one with `ccc edit {name} --password`");
            }
            c.connections.push(conn);
            store::save(&c)?;
            println!("added '{name}'. Try `ccc test {name}`");
            Ok(())
        }
        Cmd::Edit { name, rename, o } => {
            let mut c = store::load()?;
            let conn = c.get_mut(&name).with_context(|| format!("no connection '{name}'"))?;
            let old_endpoint = (conn.host.clone(), conn.port);
            apply(conn, &o)?;
            conn.validate_mcp()?;
            if (conn.host.clone(), conn.port) != old_endpoint {
                conn.host_key.clear();
            }
            let mut final_name = name.clone();
            if let Some(n) = rename {
                store::validate_name(&n)?;
                conn.name = n.clone();
                final_name = n;
            }
            if final_name != name {
                if c.connections.iter().filter(|x| x.name == final_name).count() > 1 {
                    bail!("connection '{final_name}' exists");
                }
                let mcp = c.get(&final_name).map(|x| x.mcp.clone()).unwrap_or_default();
                store::rename_secrets(&name, &final_name, &mcp)?;
            }
            save_secrets(&final_name, &o)?;
            store::save(&c)?;
            println!("updated '{final_name}'");
            Ok(())
        }
        Cmd::Rm { name } => {
            let mut c = store::load()?;
            let gone = c.get(&name).cloned().with_context(|| format!("no connection '{name}'"))?;
            c.connections.retain(|x| x.name != name);
            store::delete_conn_secrets(&gone)?;
            store::save(&c)?;
            println!("removed '{name}'");
            Ok(())
        }
        Cmd::List => {
            let c = store::load()?;
            let target = match (c.hub_enabled && !c.hub_url.is_empty(), c.local_agent) {
                (true, true) => format!("{} + local", c.hub_url),
                (true, false) => c.hub_url.clone(),
                (false, true) => "local".into(),
                (false, false) => "(not configured)".into(),
            };
            println!("connector '{}' -> {target}{}", c.name, if c.paused { "  [PAUSED]" } else { "" });
            for x in &c.connections {
                let pw = store::get_secret(&store::pw_key(&x.name)).ok().flatten().is_some();
                let what = match x.kind {
                    Kind::Local => "local".to_string(),
                    Kind::Ssh => format!(
                        "ssh {}@{}:{} ({})",
                        x.user,
                        x.host,
                        x.port,
                        match x.auth {
                            Auth::Password => "password".to_string(),
                            Auth::Key => format!("key {}", x.key_path),
                        }
                    ),
                };
                let first = x.description.lines().next().unwrap_or("");
                let more = if x.description.lines().count() > 1 { " …" } else { "" };
                println!(
                    "{:12} {:8} {}{}  access: {}{}",
                    x.name,
                    if x.enabled { "enabled" } else { "disabled" },
                    what,
                    if pw { "  pw:saved" } else { "" },
                    x.perms.summary(),
                    if first.is_empty() { String::new() } else { format!("  \"{first}{more}\"") }
                );
            }
            Ok(())
        }
        Cmd::Show { name } => {
            let c = store::load()?;
            let x = c.get(&name).with_context(|| format!("no connection '{name}'"))?;
            println!("name:     {}{}", x.name, if x.enabled { "" } else { "  (disabled: hidden from the agent)" });
            match x.kind {
                Kind::Local => println!("type:     this computer"),
                Kind::Ssh => println!("type:     ssh {}@{}:{}", x.user, x.host, x.port),
            }
            if x.kind == Kind::Ssh {
                println!("adapter:  {}", if x.iface.is_empty() { "automatic" } else { &x.iface });
            }
            if !x.cwd.is_empty() {
                println!("cwd:      {}", x.cwd);
            }
            if !x.init.is_empty() {
                println!("init:     {}", x.init.replace('\n', "\n          "));
            }
            println!("access:   {}", x.perms.summary());
            for p in Perm::ALL {
                println!("  {:6} {}", p.name(), format!("{:?}", x.perms.get(p)).to_lowercase());
            }
            if x.has_folder_limits() {
                println!("folders (file tools):");
                for f in &x.folders {
                    println!("  {:22} {}", f.access.label(), f.path);
                }
                println!("  {:22} everywhere else", x.elsewhere.label());
            } else {
                println!("folders:  no limits");
            }
            if !x.mcp.is_empty() {
                println!("MCP servers:");
                for m in &x.mcp {
                    println!("  {}", mcp_line(m));
                }
            }
            println!("notes for the agent:");
            if x.description.is_empty() {
                println!("  (none)");
            }
            for l in x.description.lines() {
                println!("  {l}");
            }
            Ok(())
        }
        Cmd::Test { name } => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let rt = tokio::runtime::Runtime::new()?;
            let r = rt.block_on(runtime::test_connection(&name))?;
            println!("{r}");
            Ok(())
        }
        Cmd::ForgetHostkey { name } => {
            let mut c = store::load()?;
            c.get_mut(&name).with_context(|| format!("no connection '{name}'"))?.host_key.clear();
            store::save(&c)?;
            println!("forgot host key of '{name}'; the next connection trusts the new key");
            Ok(())
        }
        Cmd::Pause { off } => {
            let mut c = store::load()?;
            c.paused = !off;
            store::save(&c)?;
            println!("{}", if c.paused { "paused" } else { "resumed" });
            Ok(())
        }
        Cmd::Security { cmd } => security_cmd(cmd.unwrap_or(SecCmd::List)),
        Cmd::Mcp { cmd } => mcp_cmd(cmd.unwrap_or(McpCmd::List { machine: None })),
        Cmd::Adapters => {
            let all = netif::list();
            if all.is_empty() {
                println!("no network adapters found");
            }
            for a in all {
                println!("{:28} {}", a.name, if a.up { "connected" } else { "not connected" });
                for ip in a.v4.iter().map(|x| x.to_string()).chain(a.v6.iter().map(|x| x.to_string())) {
                    println!("    {ip}");
                }
                if !a.desc.is_empty() && a.desc != a.name {
                    println!("    ({})", a.desc);
                }
            }
            Ok(())
        }
        Cmd::PrintSystemd => {
            let exe = std::env::current_exe()?;
            println!(
                "# save as ~/.config/systemd/user/ccc.service, then:\n#   systemctl --user daemon-reload && systemctl --user enable --now ccc\n\
                 #   loginctl enable-linger $USER   # keep running when logged out\n\
[Unit]\nDescription=CC-connector\nAfter=network-online.target\n\n\
[Service]\nExecStart={} run\nRestart=always\nRestartSec=5\n\n\
[Install]\nWantedBy=default.target",
                exe.display()
            );
            Ok(())
        }
    }
}

fn local_cmd(cmd: LocalCmd) -> Result<()> {
    match cmd {
        LocalCmd::Status => {
            let c = store::load()?;
            let rt = tokio::runtime::Runtime::new()?;
            let live = rt.block_on(local_ipc::is_live());
            let ssh: Vec<&str> = c.connections.iter().filter(|x| x.enabled && x.kind == Kind::Ssh).map(|x| x.name.as_str()).collect();
            println!("local agent: {} ({})", if c.local_agent { "on" } else { "off" }, if live { "running" } else { "not running" });
            println!("ssh targets: {}", if ssh.is_empty() { "(none enabled)".into() } else { ssh.join(", ") });
            println!("endpoint:    {}", local_ipc::endpoint_display());
            println!("claude code: {}", local_ipc::claude_add_cmd());
            println!("standalone:  {} local mcp --standalone", local_ipc::exe_for_cmd());
            Ok(())
        }
        LocalCmd::On => {
            let mut c = store::load()?;
            c.local_agent = true;
            store::save(&c)?;
            println!("local agent access enabled (exposes enabled SSH targets only)");
            println!("register with Claude Code:\n  {}", local_ipc::claude_add_cmd());
            Ok(())
        }
        LocalCmd::Off => {
            let mut c = store::load()?;
            c.local_agent = false;
            store::save(&c)?;
            println!("local agent access disabled");
            Ok(())
        }
        LocalCmd::Mcp { standalone } => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                if standalone {
                    let runtime = runtime::Runtime::new(false);
                    runtime.start_standalone();
                    let backend: std::sync::Arc<dyn ccc_mcp::Backend> = std::sync::Arc::new(local_ipc::StandaloneBackend::new(runtime.clone()));
                    let res = ccc_mcp::run(backend, ccc_mcp::Options::local()).await;
                    runtime.shutdown().await;
                    res
                } else {
                    let backend: std::sync::Arc<dyn ccc_mcp::Backend> = std::sync::Arc::new(local_ipc::LocalIpcBackend::default());
                    ccc_mcp::run(backend, ccc_mcp::Options::local()).await
                }
            })
        }
        LocalCmd::Call { tool, args, standalone } => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let a: serde_json::Value = serde_json::from_str(&args)?;
            let session = ccc_mcp::new_session("ccc local call");
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let (reply, runtime) = if standalone {
                    let runtime = runtime::Runtime::new(false);
                    runtime.start_standalone();
                    let backend = local_ipc::StandaloneBackend::new(runtime.clone());
                    let r = ccc_mcp::call(&backend, &session, &tool, &a, ccc_mcp::Options::local()).await;
                    (r, Some(runtime))
                } else {
                    let r = ccc_mcp::call(&local_ipc::LocalIpcBackend::default(), &session, &tool, &a, ccc_mcp::Options::local()).await;
                    (r, None)
                };
                if let Some(r) = runtime {
                    r.shutdown().await;
                }
                match reply {
                    Ok(ccc_mcp::Reply::Text(t)) => {
                        println!("{t}");
                        Ok(())
                    }
                    Ok(ccc_mcp::Reply::Image { mime, data, note }) => {
                        let ext = mime.rsplit('/').next().unwrap_or("bin");
                        let p = std::env::temp_dir().join(format!("ccc-call-image.{ext}"));
                        std::fs::write(&p, &data)?;
                        println!("{note}\n[image {mime}, {} bytes, saved to {}]", data.len(), p.display());
                        Ok(())
                    }
                    Ok(ccc_mcp::Reply::Content { items, is_error }) => {
                        for it in &items {
                            match it.get("text").and_then(serde_json::Value::as_str) {
                                Some(t) => println!("{t}"),
                                None => println!("[{} {}]", it["type"].as_str().unwrap_or("?"), it["mimeType"].as_str().unwrap_or("")),
                            }
                        }
                        if is_error {
                            std::process::exit(1)
                        }
                        Ok(())
                    }
                    Err(e) => {
                        println!("error: {e:#}");
                        std::process::exit(1)
                    }
                }
            })
        }
    }
}

fn security_cmd(cmd: SecCmd) -> Result<()> {
    let mut c = store::load()?;
    let parse_action = |a: &str| FilterAction::parse(a).with_context(|| format!("unknown action '{a}' (off, warn, ask, block)"));
    let parse_on = |on: &str| -> Result<Vec<String>> {
        on.split(',')
            .map(|x| {
                let x = x.trim();
                filters::Scope::parse(x).map(|s| s.key().to_string()).with_context(|| format!("unknown target '{x}' (cmd, read, write, content)"))
            })
            .collect()
    };
    match cmd {
        SecCmd::List => {
            println!("security filters are {}", if c.security.enabled { "ON" } else { "OFF (ccc security enable)" });
            for b in filters::BUILTIN {
                let a = c.security.builtin.get(b.id).copied().unwrap_or(b.default);
                let on: Vec<&str> = b.on.iter().map(|s| s.key()).collect();
                println!("  {:6} {:18} {}  [{}]", a.key(), b.id, b.name, on.join(","));
            }
            for r in &c.security.custom {
                println!("  {:6} {:18} {}  [{}]  /{}/", r.action.key(), "(custom)", r.name, r.on.join(","), r.pattern);
            }
            Ok(())
        }
        SecCmd::Set { filter, action } => {
            let a = parse_action(&action)?;
            if let Some(b) = filters::BUILTIN.iter().find(|b| b.id == filter) {
                if a == b.default {
                    c.security.builtin.remove(b.id);
                } else {
                    c.security.builtin.insert(b.id.into(), a);
                }
            } else if let Some(r) = c.security.custom.iter_mut().find(|r| r.name == filter) {
                r.action = a;
            } else {
                bail!("no filter '{filter}' (see `ccc security list`)");
            }
            store::save(&c)?;
            println!("{filter}: {}", a.label());
            Ok(())
        }
        SecCmd::Enable { off } => {
            c.security.enabled = !off;
            store::save(&c)?;
            println!("security filters {}", if off { "off" } else { "on" });
            Ok(())
        }
        SecCmd::Add { name, pattern, on, action } => {
            filters::compile(&pattern).map_err(|e| anyhow::anyhow!("bad pattern: {e}"))?;
            let rule = store::FilterRule { name: name.clone(), pattern, on: parse_on(&on)?, action: parse_action(&action)? };
            c.security.custom.retain(|r| r.name != name);
            c.security.custom.push(rule);
            store::save(&c)?;
            println!("added filter '{name}'");
            Ok(())
        }
        SecCmd::Rm { name } => {
            let n = c.security.custom.len();
            c.security.custom.retain(|r| r.name != name);
            if n == c.security.custom.len() {
                bail!("no custom filter '{name}'");
            }
            store::save(&c)?;
            println!("removed filter '{name}'");
            Ok(())
        }
        SecCmd::Test { text, on } => {
            let scope = filters::Scope::parse(&on).with_context(|| format!("unknown target '{on}'"))?;
            let (fl, errs) = filters::build(&c.security);
            for e in errs {
                eprintln!("warning: {e}");
            }
            let hits = filters::check(&fl, &[(scope, text)]);
            if hits.is_empty() {
                println!("no filter matches");
            }
            for h in hits {
                println!("{:6} {}  (matched `{}`)", h.action.key(), h.name, h.matched);
            }
            Ok(())
        }
    }
}

/// One line about an MCP server for `ccc mcp list` / `ccc show`.
fn mcp_line(m: &store::McpServer) -> String {
    format!(
        "{:14} {:5} {}{}  ({}, timeout {}s)",
        m.name,
        m.access.key(),
        m.target(),
        if m.enabled { "" } else { "  [off]" },
        match m.transport {
            store::McpTransport::Stdio => "program",
            store::McpTransport::Http => "url",
        },
        m.timeout
    )
}

/// Join command-line words back into one line our splitter reads the same.
fn join_command(words: &[String]) -> String {
    words
        .iter()
        .map(|w| if w.is_empty() || w.contains(char::is_whitespace) || w.contains('\'') { format!("\"{w}\"") } else if w.contains('"') { format!("'{w}'") } else { w.clone() })
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_access(s: &str) -> Result<Access> {
    Access::parse(s).with_context(|| format!("unknown access '{s}' (allow, ask or deny)"))
}

fn mcp_cmd(cmd: McpCmd) -> Result<()> {
    let mut c = store::load()?;
    match cmd {
        McpCmd::List { machine } => {
            let mut any = false;
            for x in c.connections.iter().filter(|x| machine.as_ref().is_none_or(|m| *m == x.name)) {
                for m in &x.mcp {
                    any = true;
                    println!("{:12} {}", x.name, mcp_line(m));
                }
            }
            if !any {
                println!("no MCP servers. Add one with e.g. `ccc mcp add <this computer's connection> blender -- uvx blender-mcp`");
            }
            Ok(())
        }
        McpCmd::Add { machine, name, url, env, header, access, cwd, timeout, command } => {
            let conn = c.get_mut(&machine).with_context(|| format!("no connection '{machine}'"))?;
            let m = store::McpServer {
                name: name.clone(),
                transport: if url.is_some() { store::McpTransport::Http } else { store::McpTransport::Stdio },
                command: join_command(&command),
                url: url.clone().unwrap_or_default(),
                cwd: cwd.unwrap_or_default(),
                access: parse_access(&access)?,
                timeout,
                ..Default::default()
            };
            if url.is_some() && !command.is_empty() {
                bail!("give either --url or a command after `--`, not both");
            }
            if url.is_none() && !header.is_empty() {
                bail!("--header is for --url servers; programs get --env");
            }
            if url.is_some() && !env.is_empty() {
                bail!("--env is for programs; --url servers get --header");
            }
            let (lines, sep) = if url.is_some() { (&header, ':') } else { (&env, '=') };
            let secret = lines.join("\n");
            store::parse_pairs(&secret, sep)?;
            let replaced = conn.mcp.iter().any(|x| x.name == name);
            conn.mcp.retain(|x| x.name != name);
            conn.mcp.push(m);
            conn.validate_mcp()?;
            let key = store::mcp_key(&machine, &name);
            if secret.is_empty() {
                store::del_secret(&key)?;
            } else {
                store::set_secret(&key, &secret)?;
            }
            store::save(&c)?;
            println!("{} MCP server '{name}' on '{machine}'. Try `ccc mcp test {machine} {name}`", if replaced { "replaced" } else { "added" });
            Ok(())
        }
        McpCmd::Set { machine, name, access, timeout, enable, disable } => {
            let conn = c.get_mut(&machine).with_context(|| format!("no connection '{machine}'"))?;
            let m = conn.mcp.iter_mut().find(|x| x.name == name).with_context(|| format!("no MCP server '{name}' on '{machine}'"))?;
            if let Some(a) = access {
                m.access = parse_access(&a)?;
            }
            if let Some(t) = timeout {
                m.timeout = t;
            }
            if enable || disable {
                m.enabled = enable;
            }
            let line = mcp_line(m);
            conn.validate_mcp()?;
            store::save(&c)?;
            println!("{machine}: {line}");
            Ok(())
        }
        McpCmd::Rm { machine, name } => {
            let conn = c.get_mut(&machine).with_context(|| format!("no connection '{machine}'"))?;
            let n = conn.mcp.len();
            conn.mcp.retain(|x| x.name != name);
            if n == conn.mcp.len() {
                bail!("no MCP server '{name}' on '{machine}'");
            }
            store::del_secret(&store::mcp_key(&machine, &name))?;
            store::save(&c)?;
            println!("removed MCP server '{name}' from '{machine}'");
            Ok(())
        }
        McpCmd::Test { machine, name } => {
            let conn = c.get(&machine).with_context(|| format!("no connection '{machine}'"))?;
            let m = conn.mcp_server(&name).with_context(|| format!("no MCP server '{name}' on '{machine}'"))?;
            println!("starting {} …", m.target());
            let _ = rustls::crypto::ring::default_provider().install_default();
            let st = tokio::runtime::Runtime::new()?.block_on(mcp::probe(conn, m))?;
            if st.status != "running" {
                for l in &st.stderr {
                    eprintln!("  | {l}");
                }
                bail!("{}", st.status.strip_prefix("error: ").unwrap_or(&st.status));
            }
            println!("ok: {}{} tool{}", if st.server.is_empty() { String::new() } else { format!("{}, ", st.server) }, st.tools.len(), if st.tools.len() == 1 { "" } else { "s" });
            for t in &st.tools {
                println!("  {:24} {}", t.name, t.description.lines().next().unwrap_or(""));
            }
            Ok(())
        }
    }
}
