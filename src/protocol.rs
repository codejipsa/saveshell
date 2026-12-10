// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

//! Wire format between the client and the daemon.
//!
//! Every frame is `[type: u8][len: u32 LE][payload: len bytes]`.
//! Control payloads are JSON; terminal data is raw bytes.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// A password: the buffer is overwritten with zeros when dropped.
pub type Secret = Zeroizing<String>;

/// Client -> daemon: first frame of a connection, JSON `Request`.
pub const T_REQUEST: u8 = 1;
/// Client -> daemon: keyboard input bytes.
pub const T_INPUT: u8 = 2;
/// Client -> daemon: JSON `Size`.
pub const T_RESIZE: u8 = 3;
/// Daemon -> client: terminal output bytes.
pub const T_OUTPUT: u8 = 10;
/// Daemon -> client: JSON `Reply`.
pub const T_REPLY: u8 = 11;
/// Daemon -> client: the shell process has exited.
pub const T_EXIT: u8 = 12;
/// Daemon -> client: return to the session list; the session keeps running.
pub const T_DETACH: u8 = 13;
/// Client to daemon on an attached connection: empty asks for the session's
/// favorite commands, a JSON list replaces them. The daemon answers with T_FAVORITES.
pub const T_FAVORITES_SET: u8 = 4;
pub const T_FAVORITES_GET: u8 = 5;
/// Daemon to client: the session's favorite commands as a JSON list.
pub const T_FAVORITES: u8 = 14;

/// A command kept in a session's favorites panel; loaded into the prompt, never run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Favorite {
    pub command: String,
    #[serde(default)]
    pub note: String,
}

// 2026-12-09: upper bound keeps a misbehaving peer from forcing a huge allocation
const MAX_FRAME: u32 = 16 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    New {
        name: Option<String>,
        shell: String,
        args: Vec<String>,
        cwd: String,
        env: Vec<(String, String)>,
        size: Size,
        /// Telnet, SSH or serial session instead of a shell.
        #[serde(default)]
        connect: Option<Connect>,
    },
    Attach {
        target: String,
        size: Size,
        #[serde(default)]
        password: Option<Secret>,
    },
    List,
    Kill {
        target: String,
        #[serde(default)]
        password: Option<Secret>,
    },
    Rename {
        target: String,
        name: String,
        #[serde(default)]
        password: Option<Secret>,
    },
    /// Sets or changes the session password; `password` is the current one when locked.
    Lock {
        target: String,
        password: Option<Secret>,
        new: Secret,
    },
    Unlock {
        target: String,
        password: Option<Secret>,
    },
    /// Only checks the password; `Ok` when it matches or the session is not locked.
    Check {
        target: String,
        password: Option<Secret>,
    },
    /// Changes the address of a telnet, SSH or serial session.
    Edit {
        target: String,
        connection: String,
        #[serde(default)]
        password: Option<Secret>,
    },
    /// Current address of a connection session, asked by its own `savesh connect`
    /// process; `token` is the one the daemon gave that process.
    Target {
        id: u32,
        token: String,
        /// A new address to keep, typed on the session's own screen.
        #[serde(default)]
        set: Option<String>,
    },
    /// Sends every client attached to the session back to its session list.
    Detach {
        target: String,
    },
    Shutdown,
    /// Asks which protocol the running daemon speaks; a daemon older than this
    /// request drops the connection instead of answering.
    Version,
}

/// Raised whenever a request or a reply changes in a way an older daemon or
/// client would not understand.
pub const PROTOCOL: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connect {
    /// "ssh", "telnet" or "serial".
    pub kind: String,
    pub target: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Size {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Reply {
    Attached { id: u32, name: String },
    Sessions { items: Vec<SessionInfo> },
    Ok { message: String },
    Error { message: String },
    /// The session is locked: no password was given (`wrong` false) or it did not match.
    Locked { id: u32, name: String, wrong: bool },
    Version { protocol: u32, version: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: u32,
    pub name: String,
    pub shell: String,
    /// Empty for a locked session.
    pub cwd: String,
    pub created_unix: u64,
    pub clients: usize,
    #[serde(default)]
    pub locked: bool,
    /// Not running: kept in its save file, started again when opened.
    #[serde(default)]
    pub stopped: bool,
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, t: u8, payload: &[u8]) -> Result<()> {
    let mut head = [0u8; 5];
    head[0] = t;
    head[1..].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    w.write_all(&head).await?;
    w.write_all(payload).await?;
    w.flush().await?;
    Ok(())
}

pub async fn write_json<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, t: u8, v: &T) -> Result<()> {
    // 2026-12-10: requests can carry a password, so the encoded frame is wiped after sending
    let buf = Zeroizing::new(serde_json::to_vec(v)?);
    write_frame(w, t, &buf).await
}

/// Returns `None` on a clean end of stream.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 5];
    match r.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]);
    if len > MAX_FRAME {
        bail!("frame too large: {len} bytes");
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    Ok(Some((head[0], payload)))
}

/// Per-user pipe name. Only characters safe for a pipe name are kept.
pub fn pipe_name() -> String {
    // 2026-12-09: SAVESHELL_PIPE selects a separate daemon, for tests that must not
    // touch the sessions of the running one
    let user: String = std::env::var("SAVESHELL_PIPE")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "user".into())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    format!(r"\\.\pipe\saveshell-{user}")
}
