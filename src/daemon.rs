// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

//! Background process that owns every shell.
//!
//! Shells run under a ConPTY created by the daemon, so closing a terminal
//! window only drops the client connection; the shell keeps running and a
//! later `savesh attach` reconnects to it. Every session is also written to a
//! save file (see `store`), so after a reboot it is listed as saved and comes
//! back with its folder, screen and command history when opened.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};

/// 2026-12-10: a panic in one request handler poisons the mutexes it held; every
/// later lock then panicked too and the daemon stopped answering. The data behind
/// these locks stays usable, so a poisoned lock is taken over instead.
trait LockAny<T> {
    fn lock_any(&self) -> MutexGuard<'_, T>;
}

impl<T> LockAny<T> for Mutex<T> {
    fn lock_any(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::broadcast;

use crate::protocol::*;
use crate::store;
use crate::winsec::PipeSecurity;

// 2026-12-09: scrollback kept in the emulator for redraw on attach
const SCROLLBACK_LINES: usize = 5000;
// 2026-12-10: commands kept per session for history restore
const HISTORY_LINES: usize = 1000;
// 2026-12-10: Windows ends console programs with this code on logoff and shutdown
const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;
const SAVE_INTERVAL: Duration = Duration::from_secs(10);

static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

#[derive(Clone)]
enum Event {
    Output(Arc<Vec<u8>>),
    Exit,
    Detach,
}

struct Session {
    id: u32,
    name: Mutex<String>,
    shell: String,
    args: Vec<String>,
    created_unix: u64,
    /// Current folder, reported by the shell with every prompt.
    cwd: Mutex<String>,
    /// Terminal emulator mirroring the screen, used to redraw on attach.
    parser: Mutex<vt100::Parser>,
    tx: broadcast::Sender<Event>,
    input: mpsc::Sender<Vec<u8>>,
    master: Mutex<Option<Box<dyn MasterPty + Send>>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    clients: AtomicUsize,
    kind: ShellKind,
    /// True from the moment the shell prints a prompt until a command is submitted.
    at_prompt: AtomicBool,
    /// True once anything has been typed at the current prompt.
    typed: AtomicBool,
    /// Argon2 PHC hash of the session password; `None` when the session is not locked.
    lock: Mutex<Option<String>>,
    /// Save-file key of a locked session and its salt.
    key: Mutex<Option<(store::Key, String)>>,
    /// Commands run in the session, oldest first.
    history: Mutex<Vec<String>>,
    /// Something changed since the last save.
    dirty: AtomicBool,
    /// Ended with `end`: the save file goes too.
    ended_by_user: AtomicBool,
    exit_code: AtomicU32,
    /// "ssh", "telnet" or "serial" for a connection session.
    connect: Option<String>,
    /// Address of a connection session; editable from the session list.
    target: Mutex<Option<String>>,
    favorites: Mutex<Vec<Favorite>>,
    /// Shared only with the session's own `savesh connect` process.
    token: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellKind {
    PowerShell,
    Cmd,
    Other,
}

impl ShellKind {
    fn detect(shell: &str) -> Self {
        let stem = std::path::Path::new(shell)
            .file_stem()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        match stem.as_str() {
            "pwsh" | "powershell" => Self::PowerShell,
            "cmd" => Self::Cmd,
            _ => Self::Other,
        }
    }
}

impl Session {
    /// Applies drag-and-drop auto cd, then tracks whether the prompt is still empty.
    fn translate_input(&self, data: Vec<u8>) -> Vec<u8> {
        if self.at_prompt.load(Ordering::Relaxed) && !self.typed.load(Ordering::Relaxed) {
            if let Some(cmd) = dropped_path_to_cd(&data, self.kind) {
                self.at_prompt.store(false, Ordering::Relaxed);
                return cmd;
            }
        }
        if data.contains(&b'\r') {
            self.at_prompt.store(false, Ordering::Relaxed);
        } else {
            self.typed.store(true, Ordering::Relaxed);
        }
        data
    }

    fn prompt_shown(&self, cwd: Option<String>) {
        self.at_prompt.store(true, Ordering::Relaxed);
        self.typed.store(false, Ordering::Relaxed);
        if let Some(cwd) = cwd {
            *self.cwd.lock_any() = cwd;
        }
    }

    fn add_history(&self, line: String) {
        let mut h = self.history.lock_any();
        h.push(line);
        let extra = h.len().saturating_sub(HISTORY_LINES);
        h.drain(..extra);
    }

    fn resize(&self, size: Size) {
        let size = clamp(size);
        if let Some(m) = self.master.lock_any().as_ref() {
            let _ = m.resize(PtySize {
                rows: size.rows,
                cols: size.cols,
                pixel_width: 0,
                pixel_height: 0,
            });
        }
        self.parser.lock_any().set_size(size.rows, size.cols);
    }

    fn name(&self) -> String {
        self.name.lock_any().clone()
    }

    fn cwd(&self) -> String {
        self.cwd.lock_any().clone()
    }

    fn locked(&self) -> bool {
        self.lock.lock_any().is_some()
    }

    /// Folder of a shell session, address of a connection session.
    fn place(&self) -> String {
        match &self.connect {
            Some(_) => self.target.lock_any().clone().unwrap_or_default(),
            None => self.cwd(),
        }
    }

    fn info(&self) -> SessionInfo {
        let locked = self.locked();
        SessionInfo {
            id: self.id,
            name: self.name(),
            shell: self.connect.clone().unwrap_or_else(|| self.shell.clone()),
            cwd: if locked { String::new() } else { self.place() },
            created_unix: self.created_unix,
            clients: self.clients.load(Ordering::Relaxed),
            locked,
            stopped: false,
        }
    }

    fn header(&self) -> store::Header {
        let lock_hash = self.lock.lock_any().clone();
        let key_salt = self.key.lock_any().as_ref().map(|(_, s)| s.clone());
        store::Header {
            version: 1,
            id: self.id,
            name: self.name(),
            shell: self.shell.clone(),
            args: self.args.clone(),
            created_unix: self.created_unix,
            saved_unix: now_unix(),
            cwd: if lock_hash.is_some() { None } else { Some(self.place()) },
            lock_hash,
            key_salt,
            connect: self.connect.clone(),
        }
    }

    /// Writes the save file.
    fn save(&self) -> Result<()> {
        let screen = snapshot(&mut self.parser.lock_any());
        let target = self.target.lock_any().clone();
        let favorites = self.favorites.lock_any().clone();
        let payload = store::Payload::new(self.cwd(), &screen, self.history.lock_any().clone(), target, favorites);
        let header = self.header();
        let key = self.key.lock_any();
        let key = if header.lock_hash.is_some() { key.as_ref().map(|(k, _)| k) } else { None };
        if header.lock_hash.is_some() && key.is_none() {
            bail!("session {} is locked but has no save key", self.id);
        }
        store::save(&header, &payload, key)
    }

    /// `None` when the caller may act on the session, otherwise the `Locked` reply to send.
    async fn check_password(&self, password: &Option<Secret>) -> Option<Reply> {
        let hash = self.lock.lock_any().clone();
        check_password(hash, self.id, self.name(), password).await
    }
}

/// `None` when `hash` is `None` (not locked) or the password matches it.
async fn check_password(hash: Option<String>, id: u32, name: String, password: &Option<Secret>) -> Option<Reply> {
    let hash = hash?;
    let Some(pw) = password else {
        return Some(Reply::Locked { id, name, wrong: false });
    };
    let pw = pw.clone();
    let ok = tokio::task::spawn_blocking(move || verify_password(&pw, &hash)).await.unwrap_or(false);
    if ok {
        return None;
    }
    // 2026-12-10: a fixed delay after a wrong password slows down guessing
    tokio::time::sleep(Duration::from_secs(1)).await;
    Some(Reply::Locked { id, name, wrong: true })
}

fn hash_password(pw: &str) -> Result<String> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    let salt = SaltString::generate(&mut OsRng);
    argon2::Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("cannot hash password: {e}"))
}

fn verify_password(pw: &str, hash: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    PasswordHash::new(hash)
        .map(|h| argon2::Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

#[derive(Default)]
struct State {
    sessions: Mutex<HashMap<u32, Arc<Session>>>,
    /// Sessions that are not running, read from their save files.
    saved: Mutex<HashMap<u32, store::Header>>,
    next_id: AtomicU32,
}

fn matches(id: u32, name: &str, target: &str) -> bool {
    target.parse::<u32>().ok() == Some(id) || name == target
}

impl State {
    fn find(&self, target: &str) -> Option<Arc<Session>> {
        let map = self.sessions.lock_any();
        if let Ok(id) = target.parse::<u32>() {
            if let Some(s) = map.get(&id) {
                return Some(s.clone());
            }
        }
        map.values().find(|s| s.name() == target).cloned()
    }

    fn find_saved(&self, target: &str) -> Option<store::Header> {
        let map = self.saved.lock_any();
        if let Ok(id) = target.parse::<u32>() {
            if let Some(h) = map.get(&id) {
                return Some(h.clone());
            }
        }
        map.values().find(|h| matches(h.id, &h.name, target)).cloned()
    }

    /// Validates a user-given session name. `except` is the session being renamed.
    fn check_name(&self, raw: &str, except: Option<u32>) -> Result<String> {
        let name = raw.trim().to_string();
        if name.is_empty() {
            bail!("session name cannot be empty");
        }
        if name.chars().count() > 40 {
            bail!("session name is too long (40 characters max)");
        }
        if name.chars().any(|c| c.is_control()) {
            bail!("session name cannot contain control characters");
        }
        // 2026-12-09: a numeric name would be ambiguous with session ids in attach/end
        if name.chars().all(|c| c.is_ascii_digit()) {
            bail!("session name cannot be only digits");
        }
        let live = self.sessions.lock_any().values().any(|s| Some(s.id) != except && s.name() == name);
        let saved = self.saved.lock_any().values().any(|h| Some(h.id) != except && h.name == name);
        if live || saved {
            bail!("a session named '{name}' already exists");
        }
        Ok(name)
    }

    fn list(&self) -> Vec<SessionInfo> {
        let mut v: Vec<_> = self.sessions.lock_any().values().map(|s| s.info()).collect();
        v.extend(self.saved.lock_any().values().map(|h| SessionInfo {
            id: h.id,
            name: h.name.clone(),
            shell: h.connect.clone().unwrap_or_else(|| h.shell.clone()),
            cwd: h.cwd.clone().unwrap_or_default(),
            created_unix: h.created_unix,
            clients: 0,
            locked: h.lock_hash.is_some(),
            stopped: true,
        }));
        v.sort_by_key(|s| s.id);
        v
    }

    fn live(&self) -> Vec<Arc<Session>> {
        self.sessions.lock_any().values().cloned().collect()
    }
}

fn clamp(size: Size) -> Size {
    Size {
        cols: size.cols.clamp(10, 1000),
        rows: size.rows.clamp(2, 500),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 2026-12-10: the daemon joins a job that is killed when its last handle closes;
/// the handle is held until the process ends, so shells, conhosts and connection
/// processes of every session end with the daemon however it ends, even when it
/// is killed. Windows 8 and later allow nested jobs, so this also works when the
/// daemon could not break away from the job of the window that started it.
fn kill_children_on_exit() {
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            store::log("cannot create the job object");
            return;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) != 0
            && AssignProcessToJobObject(job, GetCurrentProcess()) != 0;
        if !ok {
            store::log("cannot join the job object; session processes may outlive the daemon");
        }
    }
}

pub async fn run() -> Result<()> {
    let name = pipe_name();
    let mut security = PipeSecurity::current_user_only()?;

    // 2026-12-09: first_pipe_instance makes a second daemon fail here instead of
    // silently sharing the pipe name
    let mut server = create_pipe(&name, &mut security, true)
        .context("another savesh daemon is already running")?;

    kill_children_on_exit();
    // 2026-12-10: The client reads this to stop a daemon that no longer answers.
    let _ = store::write_daemon_pid(std::process::id());
    std::panic::set_hook(Box::new(|info| store::log(&format!("panic: {info}"))));

    let saved: HashMap<u32, store::Header> = store::load_all().into_iter().map(|h| (h.id, h)).collect();
    let next = saved.keys().max().map_or(1, |m| m + 1);
    let state = Arc::new(State {
        saved: Mutex::new(saved),
        next_id: AtomicU32::new(next),
        ..Default::default()
    });

    {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SAVE_INTERVAL).await;
                for s in state.live() {
                    if s.dirty.swap(false, Ordering::Relaxed) {
                        let _ = tokio::task::spawn_blocking(move || s.save()).await;
                    }
                }
            }
        });
    }

    loop {
        server.connect().await?;
        let conn = server;
        server = create_pipe(&name, &mut security, false)?;
        let state = state.clone();
        tokio::spawn(async move {
            let _ = handle(conn, state).await;
        });
    }
}

fn create_pipe(name: &str, sec: &mut PipeSecurity, first: bool) -> Result<NamedPipeServer> {
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first).reject_remote_clients(true);
    // 2026-12-10: SAFETY: the security attributes live in `sec` for the whole daemon lifetime.
    let server = unsafe { opts.create_with_security_attributes_raw(name, sec.as_ptr())? };
    Ok(server)
}

fn no_session(target: &str) -> Reply {
    Reply::Error { message: format!("no session '{target}'") }
}

async fn handle(conn: NamedPipeServer, state: Arc<State>) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(conn);
    let Some((t, payload)) = read_frame(&mut rd).await? else {
        return Ok(());
    };
    if t != T_REQUEST {
        bail!("expected a request frame");
    }
    let payload = zeroize::Zeroizing::new(payload);
    let req: Request = serde_json::from_slice(&payload)?;
    drop(payload);

    match req {
        Request::Version => {
            let reply = Reply::Version { protocol: PROTOCOL, version: env!("CARGO_PKG_VERSION").to_string() };
            write_json(&mut wr, T_REPLY, &reply).await?;
        }
        Request::List => {
            write_json(&mut wr, T_REPLY, &Reply::Sessions { items: state.list() }).await?;
        }
        Request::Kill { target, password } => {
            let reply = if let Some(s) = state.find(&target) {
                match s.check_password(&password).await {
                    Some(r) => r,
                    None => {
                        s.ended_by_user.store(true, Ordering::Relaxed);
                        let _ = s.killer.lock_any().kill();
                        Reply::Ok { message: format!("ended session {} ({})", s.id, s.name()) }
                    }
                }
            } else if let Some(h) = state.find_saved(&target) {
                match check_password(h.lock_hash.clone(), h.id, h.name.clone(), &password).await {
                    Some(r) => r,
                    None => {
                        state.saved.lock_any().remove(&h.id);
                        store::remove(h.id);
                        Reply::Ok { message: format!("ended session {} ({})", h.id, h.name) }
                    }
                }
            } else {
                no_session(&target)
            };
            write_json(&mut wr, T_REPLY, &reply).await?;
        }
        Request::Lock { target, password, new } => {
            let reply = match state.find(&target) {
                None if state.find_saved(&target).is_some() => Reply::Error {
                    message: "the session is not running; open it first, then change the lock".into(),
                },
                None => no_session(&target),
                Some(s) => match s.check_password(&password).await {
                    Some(r) => r,
                    None if new.is_empty() => Reply::Error { message: "password cannot be empty".into() },
                    None => {
                        let salt = store::new_salt();
                        let (hash, key) = tokio::task::spawn_blocking({
                            let salt = salt.clone();
                            move || -> Result<_> { Ok((hash_password(&new)?, store::derive_key(&new, &salt)?)) }
                        })
                        .await??;
                        let changed = {
                            *s.key.lock_any() = Some((key, salt));
                            s.lock.lock_any().replace(hash).is_some()
                        };
                        let saved = save_now(&s).await;
                        let what = if changed { "password changed" } else { "locked" };
                        match saved {
                            Ok(()) => Reply::Ok { message: format!("session {} ({}) {what}", s.id, s.name()) },
                            Err(e) => Reply::Error { message: format!("session {} {what}, but saving failed: {e:#}", s.id) },
                        }
                    }
                },
            };
            write_json(&mut wr, T_REPLY, &reply).await?;
        }
        Request::Unlock { target, password } => {
            let reply = match state.find(&target) {
                None if state.find_saved(&target).is_some() => Reply::Error {
                    message: "the session is not running; open it first, then remove the lock".into(),
                },
                None => no_session(&target),
                Some(s) if !s.locked() => Reply::Error { message: format!("session {} is not locked", s.id) },
                Some(s) => match s.check_password(&password).await {
                    Some(r) => r,
                    None => {
                        s.lock.lock_any().take();
                        s.key.lock_any().take();
                        let _ = save_now(&s).await;
                        Reply::Ok { message: format!("session {} ({}) unlocked", s.id, s.name()) }
                    }
                },
            };
            write_json(&mut wr, T_REPLY, &reply).await?;
        }
        Request::Check { target, password } => {
            let reply = if let Some(s) = state.find(&target) {
                s.check_password(&password).await
            } else if let Some(h) = state.find_saved(&target) {
                check_password(h.lock_hash.clone(), h.id, h.name.clone(), &password).await
            } else {
                Some(no_session(&target))
            };
            write_json(&mut wr, T_REPLY, &reply.unwrap_or(Reply::Ok { message: String::new() })).await?;
        }
        Request::Edit { target, connection, password } => {
            let reply = edit_target(&state, &target, &connection, password).await;
            write_json(&mut wr, T_REPLY, &reply).await?;
        }
        Request::Target { id, token, set } => {
            let sess = state.sessions.lock_any().get(&id).cloned();
            let reply = match sess {
                Some(s) if !s.token.is_empty() && s.token == token => match set {
                    None => Reply::Ok { message: s.target.lock_any().clone().unwrap_or_default() },
                    Some(raw) => {
                        let kind = s.connect.clone().unwrap_or_default();
                        match crate::connect::parse(&kind, &raw) {
                            Ok(t) => {
                                let t = t.display(&kind);
                                *s.target.lock_any() = Some(t.clone());
                                let _ = save_now(&s).await;
                                Reply::Ok { message: t }
                            }
                            Err(e) => Reply::Error { message: format!("{e:#}") },
                        }
                    }
                },
                _ => Reply::Error { message: "not allowed".into() },
            };
            write_json(&mut wr, T_REPLY, &reply).await?;
        }
        Request::Detach { target } => {
            let reply = match state.find(&target) {
                None => no_session(&target),
                Some(s) => {
                    let _ = s.tx.send(Event::Detach);
                    Reply::Ok { message: String::new() }
                }
            };
            write_json(&mut wr, T_REPLY, &reply).await?;
        }
        Request::Rename { target, name, password } => {
            let reply = if let Some(s) = state.find(&target) {
                match s.check_password(&password).await {
                    Some(r) => r,
                    None => match state.check_name(&name, Some(s.id)) {
                        Err(e) => Reply::Error { message: format!("{e:#}") },
                        Ok(name) => {
                            let old = std::mem::replace(&mut *s.name.lock_any(), name.clone());
                            s.dirty.store(true, Ordering::Relaxed);
                            // 2026-12-10: Update the window title of every attached client.
                            let title = format!("\x1b]0;savesh: {name}\x07").into_bytes();
                            let _ = s.tx.send(Event::Output(Arc::new(title)));
                            Reply::Ok { message: format!("session {} renamed: {old} -> {name}", s.id) }
                        }
                    },
                }
            } else if let Some(mut h) = state.find_saved(&target) {
                match check_password(h.lock_hash.clone(), h.id, h.name.clone(), &password).await {
                    Some(r) => r,
                    None => match state.check_name(&name, Some(h.id)) {
                        Err(e) => Reply::Error { message: format!("{e:#}") },
                        Ok(name) => {
                            let old = std::mem::replace(&mut h.name, name.clone());
                            match store::update_header(&h) {
                                Ok(()) => {
                                    state.saved.lock_any().insert(h.id, h.clone());
                                    Reply::Ok { message: format!("session {} renamed: {old} -> {name}", h.id) }
                                }
                                Err(e) => Reply::Error { message: format!("{e:#}") },
                            }
                        }
                    },
                }
            } else {
                no_session(&target)
            };
            write_json(&mut wr, T_REPLY, &reply).await?;
        }
        Request::Shutdown => {
            // 2026-12-10: every session is saved first, so shutdown never loses a
            // session; locked ones stay locked in their save files
            SHUTTING_DOWN.store(true, Ordering::Relaxed);
            let all = state.live();
            let mut failed = Vec::new();
            for s in &all {
                if let Err(e) = save_now(s).await {
                    failed.push(format!("{} ({}): {e:#}", s.id, s.name()));
                }
            }
            if !failed.is_empty() {
                SHUTTING_DOWN.store(false, Ordering::Relaxed);
                let message = format!("could not save: {}; nothing was stopped", failed.join(", "));
                write_json(&mut wr, T_REPLY, &Reply::Error { message }).await?;
                return Ok(());
            }
            for s in &all {
                let _ = s.killer.lock_any().kill();
            }
            let message = format!("daemon stopped, {} session(s) saved", all.len());
            write_json(&mut wr, T_REPLY, &Reply::Ok { message }).await?;
            std::process::exit(0);
        }
        Request::New { name, shell, args, cwd, env, size, connect } => {
            let spawned = state
                .check_name_opt(name)
                .and_then(|name| spawn_session(&state, Spawn { name, shell, args, cwd, env, size, connect, restore: None }));
            match spawned {
                Ok(sess) => attach(sess, size, rd, wr).await?,
                Err(e) => write_json(&mut wr, T_REPLY, &Reply::Error { message: format!("{e:#}") }).await?,
            }
        }
        Request::Attach { target, size, password } => {
            if let Some(sess) = state.find(&target) {
                match sess.check_password(&password).await {
                    Some(r) => write_json(&mut wr, T_REPLY, &r).await?,
                    None => attach(sess, size, rd, wr).await?,
                }
            } else if let Some(h) = state.find_saved(&target) {
                match check_password(h.lock_hash.clone(), h.id, h.name.clone(), &password).await {
                    Some(r) => write_json(&mut wr, T_REPLY, &r).await?,
                    None => match restore(&state, h, password, size).await {
                        Ok(sess) => attach(sess, size, rd, wr).await?,
                        Err(e) => write_json(&mut wr, T_REPLY, &Reply::Error { message: format!("{e:#}") }).await?,
                    },
                }
            } else {
                write_json(&mut wr, T_REPLY, &no_session(&target)).await?;
            }
        }
    }
    Ok(())
}

impl State {
    fn check_name_opt(&self, name: Option<String>) -> Result<Option<String>> {
        name.map(|n| self.check_name(&n, None)).transpose()
    }
}

/// Changes the address of a connection session, running or saved.
async fn edit_target(state: &Arc<State>, target: &str, connection: &str, password: Option<Secret>) -> Reply {
    if let Some(s) = state.find(target) {
        let Some(kind) = s.connect.clone() else {
            return Reply::Error { message: "only telnet, ssh and serial sessions have an address".into() };
        };
        if let Some(r) = s.check_password(&password).await {
            return r;
        }
        let t = match crate::connect::parse(&kind, connection) {
            Ok(t) => t.display(&kind),
            Err(e) => return Reply::Error { message: format!("{e:#}") },
        };
        *s.target.lock_any() = Some(t.clone());
        let _ = save_now(&s).await;
        return Reply::Ok { message: format!("session {} address: {t} (used from the next connect)", s.id) };
    }
    let Some(h) = state.find_saved(target) else { return no_session(target) };
    let Some(kind) = h.connect.clone() else {
        return Reply::Error { message: "only telnet, ssh and serial sessions have an address".into() };
    };
    if let Some(r) = check_password(h.lock_hash.clone(), h.id, h.name.clone(), &password).await {
        return r;
    }
    let t = match crate::connect::parse(&kind, connection) {
        Ok(t) => t.display(&kind),
        Err(e) => return Reply::Error { message: format!("{e:#}") },
    };
    let result: Result<store::Header> = async {
        let key = match (&h.key_salt, &password, &h.lock_hash) {
            (Some(salt), Some(pw), Some(_)) => {
                let (pw, salt) = (pw.clone(), salt.clone());
                Some(tokio::task::spawn_blocking(move || store::derive_key(&pw, &salt)).await??)
            }
            _ => None,
        };
        let mut payload = store::open(h.id, key.as_ref())?;
        payload.target = Some(t.clone());
        let mut h = h.clone();
        if h.lock_hash.is_none() {
            h.cwd = Some(t.clone());
        }
        store::save(&h, &payload, key.as_ref())?;
        Ok(h)
    }
    .await;
    match result {
        Ok(h) => {
            let id = h.id;
            state.saved.lock_any().insert(id, h);
            Reply::Ok { message: format!("session {id} address: {t}") }
        }
        Err(e) => Reply::Error { message: format!("{e:#}") },
    }
}

async fn save_now(s: &Arc<Session>) -> Result<()> {
    let s = s.clone();
    s.dirty.store(false, Ordering::Relaxed);
    tokio::task::spawn_blocking(move || s.save()).await?
}

/// Starts the shell of a saved session again, with its folder, screen and history.
async fn restore(state: &Arc<State>, h: store::Header, password: Option<Secret>, size: Size) -> Result<Arc<Session>> {
    let key = match (&h.lock_hash, &h.key_salt, &password) {
        (Some(_), Some(salt), Some(pw)) => {
            let (pw, salt) = (pw.clone(), salt.clone());
            let k = tokio::task::spawn_blocking(move || store::derive_key(&pw, &salt)).await??;
            Some((k, h.key_salt.clone().unwrap_or_default()))
        }
        (Some(_), _, _) => bail!("the saved session is locked"),
        _ => None,
    };
    let payload = {
        let k = key.as_ref().map(|(k, _)| k.clone());
        let id = h.id;
        tokio::task::spawn_blocking(move || store::open(id, k.as_ref())).await??
    };
    // 2026-12-10: removed from the saved list before spawning, so a second
    // client opening the same session at the same time gets an error, not a twin
    if state.saved.lock_any().remove(&h.id).is_none() {
        bail!("session {} is already being opened", h.id);
    }
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\".into());
    let cwd = if std::path::Path::new(&payload.cwd).is_dir() { payload.cwd.clone() } else { home };
    let env: Vec<(String, String)> = std::env::vars().filter(|(k, _)| !k.starts_with("SAVESHELL_")).collect();
    let spawned = spawn_session(
        state,
        Spawn {
            name: Some(h.name.clone()),
            shell: h.shell.clone(),
            args: h.args.clone(),
            cwd,
            env,
            size,
            connect: h.connect.clone().map(|kind| Connect { kind, target: payload.target.clone().unwrap_or_default() }),
            restore: Some(Restore { header: h.clone(), payload, key }),
        },
    );
    if spawned.is_err() {
        state.saved.lock_any().insert(h.id, h);
    }
    spawned
}

struct Restore {
    header: store::Header,
    payload: store::Payload,
    key: Option<(store::Key, String)>,
}

struct Spawn {
    name: Option<String>,
    shell: String,
    args: Vec<String>,
    cwd: String,
    env: Vec<(String, String)>,
    size: Size,
    connect: Option<Connect>,
    restore: Option<Restore>,
}

fn spawn_session(state: &Arc<State>, sp: Spawn) -> Result<Arc<Session>> {
    let Spawn { name, mut shell, mut args, cwd, env, size, connect, restore } = sp;
    let size = clamp(size);
    // 2026-12-10: A connection session runs `savesh connect <kind>` in place of a shell.
    let connect = match connect {
        Some(c) => {
            let t = crate::connect::parse(&c.kind, &c.target)?;
            shell = std::env::current_exe()?.to_string_lossy().into_owned();
            args = vec!["connect".into(), c.kind.clone()];
            Some((c.kind.clone(), t.display(&c.kind)))
        }
        None => None,
    };
    let id = match &restore {
        Some(r) => r.header.id,
        None => state.next_id.fetch_add(1, Ordering::Relaxed),
    };
    let name = name.unwrap_or_else(|| match &connect {
        Some((kind, target)) => format!("{kind} {target}"),
        None => default_name(&cwd, id),
    });
    let token = if connect.is_some() { store::new_salt() } else { String::new() };

    let pair = native_pty_system()
        .openpty(PtySize { rows: size.rows, cols: size.cols, pixel_width: 0, pixel_height: 0 })
        .map_err(|e| anyhow!("cannot open pseudo console: {e}"))?;

    let kind = if connect.is_some() { ShellKind::Other } else { ShellKind::detect(&shell) };
    let mut cmd = CommandBuilder::new(&shell);
    cmd.args(&args);
    cmd.cwd(&cwd);
    cmd.env_clear();
    for (k, v) in &env {
        cmd.env(k, v);
    }
    cmd.env("SAVESHELL_SESSION", id.to_string());
    if let Some((_, target)) = &connect {
        cmd.env("SAVESHELL_TARGET", target);
        cmd.env("SAVESHELL_TOKEN", &token);
    }
    if let Some(r) = &restore {
        if let Some(h) = history_env(&r.payload.history) {
            cmd.env("SAVESHELL_HISTORY", h);
        }
    }
    add_shell_integration(&mut cmd, kind, &env);

    let mut child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| anyhow!("cannot start '{shell}': {e}"))?;
    drop(pair.slave);

    let mut reader = pair.master.try_clone_reader().map_err(|e| anyhow!("{e}"))?;
    let mut writer = pair.master.take_writer().map_err(|e| anyhow!("{e}"))?;
    let killer = child.clone_killer();
    let (tx, _) = broadcast::channel(1024);
    let (input_tx, input_rx) = mpsc::channel::<Vec<u8>>();

    let mut parser = vt100::Parser::new(size.rows, size.cols, SCROLLBACK_LINES);
    let (created_unix, lock, key, history, favorites) = match restore {
        Some(r) => {
            parser.process(&r.payload.screen_bytes());
            let note = format!(
                "\x1b[0m\r\n\x1b[2m-- restored by SaveShell, saved {} --\x1b[0m\r\n",
                saved_ago(r.header.saved_unix)
            );
            parser.process(note.as_bytes());
            // 2026-12-10: Scroll the restored lines into the scrollback; the new shell starts
            // on an empty screen below them.
            let used = parser.screen().cursor_position().0 + 1;
            parser.process(format!("\x1b[{used}S\x1b[H").as_bytes());
            (r.header.created_unix, r.header.lock_hash, r.key, r.payload.history, r.payload.favorites)
        }
        None => (now_unix(), None, None, Vec::new(), Vec::new()),
    };

    let sess = Arc::new(Session {
        id,
        name: Mutex::new(name),
        shell,
        args,
        created_unix,
        cwd: Mutex::new(cwd),
        parser: Mutex::new(parser),
        tx,
        input: input_tx,
        master: Mutex::new(Some(pair.master)),
        killer: Mutex::new(killer),
        clients: AtomicUsize::new(0),
        kind,
        at_prompt: AtomicBool::new(false),
        typed: AtomicBool::new(false),
        lock: Mutex::new(lock),
        key: Mutex::new(key),
        history: Mutex::new(history),
        dirty: AtomicBool::new(true),
        ended_by_user: AtomicBool::new(false),
        exit_code: AtomicU32::new(0),
        connect: connect.as_ref().map(|(k, _)| k.clone()),
        target: Mutex::new(connect.map(|(_, t)| t)),
        favorites: Mutex::new(favorites),
        token,
    });
    state.sessions.lock_any().insert(id, sess.clone());

    // 2026-12-10: Input: one writer thread per session keeps pipe writes off the async runtime.
    std::thread::spawn(move || {
        while let Ok(buf) = input_rx.recv() {
            if writer.write_all(&buf).and_then(|_| writer.flush()).is_err() {
                break;
            }
        }
    });

    // 2026-12-10: Output: feed the emulator and fan out to attached clients under one lock,
    // so a client that attaches between two chunks never misses or repeats data.
    {
        let sess = sess.clone();
        let state = state.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            let mut pending = Vec::new();
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut p = sess.parser.lock_any();
                        p.process(&buf[..n]);
                        let (data, marks) = take_marks(&mut pending, &buf[..n]);
                        for m in marks {
                            match m {
                                Mark::Prompt(cwd) => sess.prompt_shown(cwd),
                                Mark::History(line) => sess.add_history(line),
                            }
                        }
                        let (data, queries) = strip_cursor_queries(&data);
                        if queries > 0 {
                            let (row, col) = p.screen().cursor_position();
                            let answer = format!("\x1b[{};{}R", row + 1, col + 1);
                            for _ in 0..queries {
                                let _ = sess.input.send(answer.as_bytes().to_vec());
                            }
                        }
                        sess.dirty.store(true, Ordering::Relaxed);
                        if !data.is_empty() {
                            let _ = sess.tx.send(Event::Output(Arc::new(data)));
                        }
                    }
                }
            }
            let _ = sess.tx.send(Event::Exit);
            state.sessions.lock_any().remove(&sess.id);
            session_ended(&state, &sess);
        });
    }

    // 2026-12-09: ConPTY keeps the output pipe open after the shell exits until the
    // pseudo console is closed, so the reader only sees EOF once the master is dropped
    {
        let sess = sess.clone();
        std::thread::spawn(move || {
            if let Ok(status) = child.wait() {
                sess.exit_code.store(status.exit_code(), Ordering::Relaxed);
            }
            sess.master.lock_any().take();
        });
    }

    Ok(sess)
}

/// Decides what happens to the save file once the shell has exited.
fn session_ended(state: &Arc<State>, sess: &Arc<Session>) {
    if SHUTTING_DOWN.load(Ordering::Relaxed) {
        return;
    }
    if sess.ended_by_user.load(Ordering::Relaxed) {
        store::remove(sess.id);
        return;
    }
    // 2026-12-10: a locked session is never deleted without its password, even when
    // its shell is closed from outside; it stays in the list as a saved session.
    // The same applies to any session closed by logoff or shutdown.
    let code = sess.exit_code.load(Ordering::Relaxed);
    if sess.locked() || code == STATUS_CONTROL_C_EXIT {
        if sess.save().is_ok() {
            state.saved.lock_any().insert(sess.id, sess.header());
        }
        return;
    }
    // 2026-12-10: An unlocked shell that exited by itself (`exit`) ends the session. The delay
    // keeps the file when the whole machine is going down and the daemon with it.
    let id = sess.id;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        if !SHUTTING_DOWN.load(Ordering::Relaxed) {
            store::remove(id);
        }
    });
}

/// Saved history for the restored shell: each line base64, joined by commas,
/// newest lines kept when the variable would grow too large.
fn history_env(history: &[String]) -> Option<String> {
    // 2026-12-10: a single environment variable holds at most 32767 characters
    const MAX: usize = 30_000;
    let mut parts: Vec<String> = Vec::new();
    let mut len = 0;
    for line in history.iter().rev() {
        let enc = B64.encode(line.as_bytes());
        if len + enc.len() + 1 > MAX {
            break;
        }
        len += enc.len() + 1;
        parts.push(enc);
    }
    if parts.is_empty() {
        return None;
    }
    parts.reverse();
    Some(parts.join(","))
}

fn saved_ago(unix: u64) -> String {
    let ago = now_unix().saturating_sub(unix) / 60;
    match ago {
        0 => "just now".into(),
        1..=59 => format!("{ago} min ago"),
        60..=1439 => format!("{} h ago", ago / 60),
        _ => format!("{} days ago", ago / 1440),
    }
}

// 2026-12-09: ConPTY sends a cursor position query (ESC [ 6 n) at start-up and
// stalls until it is answered. The daemon answers from its own emulator so a
// session with no client attached still runs, and the query is removed from the
// client stream so an attached terminal does not send a second answer.
const CURSOR_QUERY: &[u8] = b"\x1b[6n";

fn strip_cursor_queries(data: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(data.len());
    let mut count = 0;
    let mut i = 0;
    while i < data.len() {
        if data[i..].starts_with(CURSOR_QUERY) {
            count += 1;
            i += CURSOR_QUERY.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    (out, count)
}

// 2026-12-09: prompt mark is OSC 133;A (the "prompt start" mark of the FinalTerm
// shell-integration convention). It tells the daemon the shell is idle at a prompt.
// 2026-12-10: SaveShell adds ";cwd=<folder>" to it, and its own OSC 6973;h;<base64>
// carries each command for the session history.
const PROMPT_MARK: &[u8] = b"\x1b]133;A";
const HISTORY_MARK: &[u8] = b"\x1b]6973;h;";

enum Mark {
    Prompt(Option<String>),
    History(String),
}

/// Makes the shell report prompts, its folder and its commands, and keeps
/// PowerShell history out of the per-account history file.
fn add_shell_integration(cmd: &mut CommandBuilder, kind: ShellKind, env: &[(String, String)]) {
    match kind {
        ShellKind::PowerShell => {
            // 2026-12-10: Runs after the user profile, so a custom prompt is wrapped, not replaced.
            // 2026-12-10: HistorySaveStyle SaveNothing keeps commands out of the per-account
            // ConsoleHost_history.txt, which every other session of the account reads at start;
            // history lives in the shell and in the session save file instead. Each session
            // starts with only its own history. A command typed with a leading space is
            // not recorded.
            let script = r#"
$global:__saveshPrompt = $function:prompt
function global:prompt {
    [string][char]27 + ']133;A;cwd=' + $executionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath + [char]7 + (& $global:__saveshPrompt)
}
if (Get-Command Set-PSReadLineOption -ErrorAction SilentlyContinue) {
    Set-PSReadLineOption -HistorySaveStyle SaveNothing
    $global:__saveshHistory = $env:SAVESHELL_HISTORY
    # PSReadLine is only ready once it waits for input, so history is loaded on the first idle event.
    $null = Register-EngineEvent -SourceIdentifier PowerShell.OnIdle -MaxTriggerCount 1 -Action {
        [Microsoft.PowerShell.PSConsoleReadLine]::ClearHistory()
        if ($global:__saveshHistory) {
            foreach ($h in $global:__saveshHistory.Split(',')) {
                [Microsoft.PowerShell.PSConsoleReadLine]::AddToHistory([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($h)))
            }
        }
        Remove-Variable __saveshHistory -Scope Global
        Set-PSReadLineOption -AddToHistoryHandler {
            param($line)
            if (-not $line.StartsWith(' ')) {
                [Console]::Write([string][char]27 + ']6973;h;' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($line)) + [char]7)
            }
            $true
        }
    }
}
Remove-Item Env:SAVESHELL_HISTORY -ErrorAction SilentlyContinue
"#;
            // 2026-12-10: a long -EncodedCommand argument showed up as typed text at the
            // first prompt, so the script travels in an environment variable and the
            // command line carries only a short loader that runs and removes it
            cmd.env("SAVESHELL_INIT", script);
            cmd.arg("-NoExit");
            cmd.arg("-EncodedCommand");
            cmd.arg(encode_ps_command(
                "$__s = $env:SAVESHELL_INIT; Remove-Item Env:SAVESHELL_INIT; . ([scriptblock]::Create($__s)); Remove-Variable __s",
            ));
        }
        ShellKind::Cmd => {
            let current = env
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("PROMPT"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("$P$G");
            cmd.env("PROMPT", format!("$E]133;A;cwd=$P$E\\{current}"));
        }
        ShellKind::Other => {}
    }
}

/// Removes SaveShell marks from the stream and returns them. A mark cut off at
/// the end of a read is kept in `pending` and completed by the next read.
fn take_marks(pending: &mut Vec<u8>, chunk: &[u8]) -> (Vec<u8>, Vec<Mark>) {
    // 2026-12-10: a mark longer than this is not one of ours; pass it through
    const MAX_MARK: usize = 64 * 1024;
    let mut data = std::mem::take(pending);
    data.extend_from_slice(chunk);
    let mut out = Vec::with_capacity(data.len());
    let mut marks = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let rest = &data[i..];
        let prefix = if rest.starts_with(PROMPT_MARK) {
            PROMPT_MARK
        } else if rest.starts_with(HISTORY_MARK) {
            HISTORY_MARK
        } else if rest[0] == 0x1b && (PROMPT_MARK.starts_with(rest) || HISTORY_MARK.starts_with(rest)) {
            // 2026-12-10: The start of a mark at the very end of the read.
            pending.extend_from_slice(rest);
            break;
        } else {
            out.push(rest[0]);
            i += 1;
            continue;
        };
        let body_start = i + prefix.len();
        let end = data[body_start..]
            .iter()
            .enumerate()
            .find(|(j, b)| **b == 0x07 || (**b == 0x1b && data.get(body_start + j + 1) == Some(&b'\\')))
            .map(|(j, b)| (body_start + j, if *b == 0x07 { 1 } else { 2 }));
        let Some((end, term_len)) = end else {
            if data.len() - i > MAX_MARK {
                out.extend_from_slice(&data[i..]);
            } else {
                pending.extend_from_slice(&data[i..]);
            }
            break;
        };
        let body = String::from_utf8_lossy(&data[body_start..end]).into_owned();
        if prefix == PROMPT_MARK {
            let cwd = body.strip_prefix(";cwd=").map(|s| s.trim_matches('"').to_string()).filter(|s| !s.is_empty());
            marks.push(Mark::Prompt(cwd));
        } else if let Ok(bytes) = B64.decode(body.trim()) {
            if let Ok(line) = String::from_utf8(bytes) {
                marks.push(Mark::History(line));
            }
        }
        i = end + term_len;
    }
    (out, marks)
}

/// Drag-and-drop auto cd: when a whole input chunk is one existing absolute path,
/// return the command that moves the shell there (the parent folder for a file).
/// Terminals insert a dropped path as text in a single burst, quoted if it has spaces.
fn dropped_path_to_cd(data: &[u8], kind: ShellKind) -> Option<Vec<u8>> {
    if kind == ShellKind::Other {
        return None;
    }
    let s = std::str::from_utf8(data).ok()?.trim();
    if s.len() < 3 || s.contains(['\r', '\n', '\x1b']) {
        return None;
    }
    let s = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
        .unwrap_or(s);
    if s.contains('"') {
        return None;
    }
    let p = std::path::Path::new(s);
    if !p.is_absolute() {
        return None;
    }
    let dir = if p.is_dir() {
        p
    } else if p.is_file() {
        p.parent()?
    } else {
        return None;
    };
    let d = dir.to_string_lossy();
    let line = match kind {
        ShellKind::PowerShell => format!("cd -LiteralPath '{}'\r", d.replace('\'', "''")),
        ShellKind::Cmd => format!("cd /d \"{d}\"\r"),
        ShellKind::Other => return None,
    };
    Some(line.into_bytes())
}

/// Base64 of the UTF-16LE script, as `-EncodedCommand` expects. Avoids any
/// quoting issue with the command line.
fn encode_ps_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    B64.encode(bytes)
}

fn default_name(cwd: &str, id: u32) -> String {
    let base = std::path::Path::new(cwd)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if base.is_empty() {
        format!("s{id}")
    } else {
        format!("{base}-{id}")
    }
}

async fn attach<R, W>(sess: Arc<Session>, size: Size, mut rd: R, mut wr: W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    sess.resize(size);
    let (snapshot, mut rx) = {
        let mut p = sess.parser.lock_any();
        (redraw(&mut p, true), sess.tx.subscribe())
    };
    write_json(&mut wr, T_REPLY, &Reply::Attached { id: sess.id, name: sess.name() }).await?;
    write_frame(&mut wr, T_OUTPUT, &snapshot).await?;
    sess.clients.fetch_add(1, Ordering::Relaxed);

    let (fav_tx, mut fav_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let out = async {
        loop {
            let ev = tokio::select! {
                ev = rx.recv() => ev,
                Some(list) = fav_rx.recv() => {
                    write_frame(&mut wr, T_FAVORITES, &list).await?;
                    continue;
                }
            };
            match ev {
                Ok(Event::Output(b)) => write_frame(&mut wr, T_OUTPUT, &b).await?,
                Ok(Event::Detach) => {
                    write_frame(&mut wr, T_DETACH, &[]).await?;
                    break;
                }
                Ok(Event::Exit) | Err(broadcast::error::RecvError::Closed) => {
                    write_frame(&mut wr, T_EXIT, &[]).await?;
                    break;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // 2026-12-10: A slow client missed chunks; repaint the screen instead.
                    let snap = redraw(&mut sess.parser.lock_any(), false);
                    write_frame(&mut wr, T_OUTPUT, &snap).await?;
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let inp = async {
        while let Some((t, p)) = read_frame(&mut rd).await? {
            match t {
                T_INPUT => {
                    if sess.input.send(sess.translate_input(p)).is_err() {
                        break;
                    }
                }
                T_RESIZE => {
                    if let Ok(size) = serde_json::from_slice::<Size>(&p) {
                        sess.resize(size);
                    }
                }
                // 2026-12-10: favorites travel on the attached connection, which already
                // passed the session's lock, so no password is asked again
                T_FAVORITES_SET => {
                    if let Ok(list) = serde_json::from_slice::<Vec<Favorite>>(&p) {
                        *sess.favorites.lock_any() = list;
                        sess.dirty.store(true, Ordering::Relaxed);
                    }
                    let _ = fav_tx.send(serde_json::to_vec(&*sess.favorites.lock_any())?);
                }
                T_FAVORITES_GET => {
                    let _ = fav_tx.send(serde_json::to_vec(&*sess.favorites.lock_any())?);
                }
                _ => {}
            }
        }
        Ok::<_, anyhow::Error>(())
    };

    let r = tokio::select! {
        r = out => r,
        r = inp => r,
    };
    sess.clients.fetch_sub(1, Ordering::Relaxed);
    r
}

/// Scrollback lines, oldest first, each followed by CR LF.
fn scrollback_lines(p: &mut vt100::Parser) -> Vec<u8> {
    let (rows, cols) = p.screen().size();
    p.set_scrollback(usize::MAX);
    let total = p.screen().scrollback();
    p.set_scrollback(0);
    if total == 0 {
        return Vec::new();
    }
    // 2026-12-10: vt100 0.15 computes `rows - scrollback_offset` when listing visible
    // rows, which underflows (a panic in debug builds) once the offset passes the
    // screen height. The screen is made tall enough to hold the whole scrollback
    // for the read; growing and shrinking only adds and drops blank bottom rows.
    let tall = (rows as usize + total).min(u16::MAX as usize) as u16;
    let total = (tall - rows) as usize;
    p.set_size(tall, cols);
    p.set_scrollback(total);
    let mut out = Vec::new();
    for row in p.screen().rows_formatted(0, cols).take(total) {
        out.extend_from_slice(&row);
        out.extend_from_slice(b"\x1b[0m\r\n");
    }
    p.set_scrollback(0);
    p.set_size(rows, cols);
    out
}

/// Scrollback plus the non-empty part of the screen, as plain lines, for the save file.
fn snapshot(p: &mut vt100::Parser) -> Vec<u8> {
    let mut out = scrollback_lines(p);
    let (_, cols) = p.screen().size();
    let plain: Vec<String> = p.screen().rows(0, cols).collect();
    let used = plain.iter().rposition(|r| !r.trim().is_empty()).map_or(0, |i| i + 1);
    for row in p.screen().rows_formatted(0, cols).take(used) {
        out.extend_from_slice(&row);
        out.extend_from_slice(b"\x1b[0m\r\n");
    }
    out
}

/// Bytes that repaint a client. With `history`, the scrollback is written first
/// and pushed into the client's own scrollback, so scrolling up works after attach.
fn redraw(p: &mut vt100::Parser, history: bool) -> Vec<u8> {
    let mut v = b"\x1b[0m\x1b[H\x1b[2J".to_vec();
    if history {
        let lines = scrollback_lines(p);
        if !lines.is_empty() {
            let (rows, _) = p.screen().size();
            v.extend_from_slice(&lines);
            v.extend_from_slice("\r\n".repeat(rows as usize).as_bytes());
        }
    }
    v.extend_from_slice(&p.screen().state_formatted());
    v
}
