// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

//! Thin terminal client: puts the console in raw VT mode and relays bytes
//! between the console and a daemon session.

use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetConsoleScreenBufferInfo, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
    CONSOLE_SCREEN_BUFFER_INFO, DISABLE_NEWLINE_AUTO_RETURN, ENABLE_VIRTUAL_TERMINAL_INPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};

use zeroize::Zeroizing;

use crate::lang::tr;
use crate::protocol::*;

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PIPE_BUSY: i32 = 231;

const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

/// Connects to the daemon. With `start`, launches it first if it is not running.
/// The daemon exists but does not answer: its pipe stays busy or a reply never comes.
#[derive(Debug)]
pub struct Hung;

impl std::fmt::Display for Hung {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the savesh daemon is not answering")
    }
}

impl std::error::Error for Hung {}

pub fn is_hung(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<Hung>())
}

/// Longest wait for a reply; checking a password takes well under a second.
const REPLY_TIMEOUT: Duration = Duration::from_secs(15);

async fn read_reply<R: tokio::io::AsyncRead + Unpin>(rd: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
    tokio::time::timeout(REPLY_TIMEOUT, read_frame(rd)).await.map_err(|_| anyhow::Error::new(Hung))?
}

pub async fn connect(start: bool) -> Result<Option<NamedPipeClient>> {
    let name = pipe_name();
    let mut spawned = false;
    let mut busy = 0;
    for _ in 0..100 {
        match ClientOptions::new().open(&name) {
            Ok(c) => return Ok(Some(c)),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                // 2026-12-10: A working daemon opens the next pipe instance right after each
                // connection; staying busy for 3 s means it stopped accepting.
                busy += 1;
                if busy >= 60 {
                    return Err(anyhow::Error::new(Hung));
                }
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                if !start {
                    return Ok(None);
                }
                if !spawned {
                    spawn_daemon()?;
                    spawned = true;
                }
            }
            Err(e) => return Err(e).context("cannot connect to the savesh daemon"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!("the savesh daemon did not start in time")
}

fn spawn_daemon() -> Result<()> {
    let exe = std::env::current_exe()?;
    // 2026-12-09: run the daemon from the profile folder so it does not hold a lock
    // on whatever folder the first client was started in
    let home = std::env::var_os("USERPROFILE").unwrap_or_else(|| ".".into());
    let launch = |flags: u32| {
        Command::new(&exe)
            .arg("daemon")
            .current_dir(&home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(flags)
            .spawn()
    };
    let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    // 2026-12-09: terminals and IDEs often put children in a kill-on-close job;
    // breaking away keeps the daemon alive when that window closes. Fall back
    // when the job does not allow breakaway.
    launch(base | CREATE_BREAKAWAY_FROM_JOB)
        .or_else(|_| launch(base))
        .context("cannot start the savesh daemon")?;
    Ok(())
}

/// Sends a one-shot request and returns the reply.
pub async fn request(req: &Request) -> Result<Option<Reply>> {
    let Some(pipe) = connect(false).await? else {
        return Ok(None);
    };
    let (mut rd, mut wr) = tokio::io::split(pipe);
    write_json(&mut wr, T_REQUEST, req).await?;
    match read_reply(&mut rd).await? {
        Some((T_REPLY, p)) => Ok(Some(serde_json::from_slice(&p)?)),
        // 2026-12-10: a daemon from an older build drops the connection on a request
        // it cannot parse
        None => bail!("the running background program is an older version; run 'savesh shutdown' and start savesh again"),
        _ => bail!("unexpected answer from the daemon"),
    }
}

/// Stops a daemon that does not answer and starts a new one; sessions come back
/// from their save files.
pub async fn restart_daemon() -> Result<()> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    };
    let pid = match crate::store::read_daemon_pid().filter(|&p| is_daemon(p)) {
        Some(p) => p,
        // 2026-12-10: daemons from before the pid file are found by their command
        // line, and only when exactly one is running
        None => {
            let found = daemon_processes();
            match found.as_slice() {
                [p] => *p,
                [] => bail!("the savesh daemon process was not found"),
                _ => bail!("several savesh daemons are running; cannot tell which one to stop"),
            }
        }
    };
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            bail!("cannot open the daemon process {pid}");
        }
        TerminateProcess(h, 1);
        WaitForSingleObject(h, 5000);
        CloseHandle(h);
    }
    connect(true).await?.ok_or_else(|| anyhow!("the savesh daemon did not start"))?;
    Ok(())
}

/// A savesh executable started with the `daemon` command, other than this process.
fn is_daemon(pid: u32) -> bool {
    if pid == std::process::id() {
        return false;
    }
    let Some(cmd) = command_line(pid) else { return false };
    let lower = cmd.to_ascii_lowercase();
    let exe_end = if lower.starts_with('"') { lower[1..].find('"').map(|i| i + 2) } else { lower.find(' ') };
    let Some(end) = exe_end else { return false };
    let exe = lower[..end].trim_matches('"');
    let file = exe.rsplit('\\').next().unwrap_or("");
    file.starts_with("savesh") && file.ends_with(".exe") && lower[end..].trim() == "daemon"
}

fn daemon_processes() -> Vec<u32> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut e) != 0;
        while more {
            let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
            let name = String::from_utf16_lossy(&e.szExeFile[..len]).to_ascii_lowercase();
            if name.starts_with("savesh") && name.ends_with(".exe") && is_daemon(e.th32ProcessID) {
                out.push(e.th32ProcessID);
            }
            more = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
    }
    out
}

/// The process's command line; readable for the user's own processes.
fn command_line(pid: u32) -> Option<String> {
    use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
    use windows_sys::Win32::Foundation::{CloseHandle, UNICODE_STRING};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u64; 8192];
        let mut ret = 0u32;
        let status = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut ret);
        CloseHandle(h);
        if status < 0 {
            return None;
        }
        let us = &*(buf.as_ptr() as *const UNICODE_STRING);
        if us.Buffer.is_null() {
            return None;
        }
        let s = std::slice::from_raw_parts(us.Buffer, (us.Length / 2) as usize);
        Some(String::from_utf16_lossy(s))
    }
}

pub struct RawConsole {
    hin: HANDLE,
    hout: HANDLE,
    in_mode: CONSOLE_MODE,
    out_mode: CONSOLE_MODE,
}

impl RawConsole {
    pub fn enable() -> Result<Self> {
        unsafe {
            let hin = GetStdHandle(STD_INPUT_HANDLE);
            let hout = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut in_mode = 0;
            let mut out_mode = 0;
            if GetConsoleMode(hin, &mut in_mode) == 0 || GetConsoleMode(hout, &mut out_mode) == 0 {
                bail!("savesh must run in a console window");
            }
            // 2026-12-10: VT input only: no line editing, no echo, Ctrl+C passed through as a byte.
            SetConsoleMode(hin, ENABLE_VIRTUAL_TERMINAL_INPUT);
            SetConsoleMode(hout, out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN);
            Ok(Self { hin, hout, in_mode, out_mode })
        }
    }
}

impl Drop for RawConsole {
    fn drop(&mut self) {
        unsafe {
            SetConsoleMode(self.hin, self.in_mode);
            SetConsoleMode(self.hout, self.out_mode);
        }
    }
}

pub fn console_size() -> Size {
    unsafe {
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
        if GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) != 0 {
            let w = info.srWindow;
            return Size {
                cols: (w.Right - w.Left + 1).max(1) as u16,
                rows: (w.Bottom - w.Top + 1).max(1) as u16,
            };
        }
    }
    Size { cols: 120, rows: 30 }
}


// 2026-12-10: one thread owns console input for the whole process. A read that is
// in flight cannot be cancelled, so the picker, the prompts and an attached
// session all take keys from this channel instead of each reading stdin.
static INPUT: OnceLock<Mutex<std_mpsc::Receiver<Vec<u8>>>> = OnceLock::new();

fn input() -> MutexGuard<'static, std_mpsc::Receiver<Vec<u8>>> {
    INPUT
        .get_or_init(|| {
            let (tx, rx) = std_mpsc::channel();
            // 2026-12-10: ReadConsoleW (used by std's stdin) yields UTF-16 and std converts it
            // to UTF-8, which is what the pseudo console expects regardless of the
            // console code page.
            std::thread::spawn(move || {
                let mut stdin = std::io::stdin().lock();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stdin.read(&mut buf) {
                    let sent = n > 0 && tx.send(buf[..n].to_vec()).is_ok();
                    // 2026-12-10: keys may be part of a password; clear the copy kept here
                    buf[..n].fill(0);
                    if !sent {
                        break;
                    }
                }
            });
            Mutex::new(rx)
        })
        .lock()
        .unwrap()
}

fn read_key() -> Result<Vec<u8>> {
    input().recv().map_err(|_| anyhow!("console input closed"))
}

/// Writes a line in raw mode, where "\n" alone does not return the cursor.
pub fn say(msg: &str) {
    let mut out = std::io::stdout().lock();
    let _ = write!(out, "{msg}\r\n");
    let _ = out.flush();
}

/// Reads one line with simple editing (Backspace only). `secret` echoes `*`.
/// Returns `None` when cancelled with Esc or Ctrl+C.
pub fn read_line(prompt: &str, secret: bool, initial: &str) -> Result<Option<Secret>> {
    let _raw = RawConsole::enable()?;
    let mut out = std::io::stdout().lock();
    let mut text: Zeroizing<Vec<char>> = Zeroizing::new(initial.chars().collect());
    let shown = |c: char| -> String { if secret { "*".into() } else { c.to_string() } };
    write!(out, "{prompt}{}", text.iter().map(|c| shown(*c)).collect::<String>())?;
    out.flush()?;
    loop {
        let key = Zeroizing::new(read_key()?);
        if *key == b"\x1b" || *key == b"\x03" {
            write!(out, "\r\n")?;
            out.flush()?;
            return Ok(None);
        }
        if key.first() == Some(&0x1b) {
            continue; // 2026-12-10: arrows and other function keys
        }
        for c in String::from_utf8_lossy(&key).chars() {
            match c {
                '\r' | '\n' => {
                    write!(out, "\r\n")?;
                    out.flush()?;
                    return Ok(Some(Zeroizing::new(text.iter().collect())));
                }
                '\x7f' | '\x08' => {
                    if let Some(c) = text.pop() {
                        let w = if !secret && crate::is_wide(c) { 2 } else { 1 };
                        write!(out, "{}{}{}", "\x08".repeat(w), " ".repeat(w), "\x08".repeat(w))?;
                    }
                }
                c if c.is_control() => {}
                c => {
                    text.push(c);
                    write!(out, "{}", shown(c))?;
                }
            }
        }
        out.flush()?;
    }
}

pub enum Pick {
    Attach(u32),
    New,
    /// New session with a given shell: "pwsh" or "cmd".
    NewWith(&'static str),
    End(u32),
    Rename(u32),
    /// Change the address of a telnet, SSH or serial session.
    Edit(u32),
    Lock(u32),
    Unlock(u32),
    Help,
    Language,
    About,
}

/// Arrow-key session picker shown when savesh starts with no command.
/// `rows` are pre-formatted lines, one per id in `ids`; `start` is the row
/// selected first. Returns `None` on cancel.
pub fn pick(header: &str, rows: &[String], ids: &[u32], start: usize) -> Result<Option<Pick>> {
    let raw = RawConsole::enable()?;
    let mut out = std::io::stdout().lock();
    let total = rows.len() + 1; // 2026-12-10: last entry is "new session"
    let mut sel = start.min(total - 1);
    let mut confirm = false;
    let cols = console_size().cols as usize;
    let fit = |s: &str| -> String {
        // 2026-12-10: Keep every line shorter than the window so nothing wraps and the
        // cursor-up redraw stays aligned.
        let mut w = 0;
        s.chars()
            .take_while(|c| {
                w += if crate::is_wide(*c) { 2 } else { 1 };
                w < cols
            })
            .collect()
    };
    let lines = total + 2;

    write!(out, "\x1b[?25l")?;
    let mut first = true;
    let result = loop {
        if !first {
            write!(out, "\x1b[{lines}F")?;
        }
        first = false;
        let title = if confirm {
            {
                let id = ids[sel];
                tr!(
                    format!("End session {id} and close its shell? y = yes, any other key = no"),
                    format!("세션 {id} 을(를) 종료할까요? y = 예, 다른 키 = 아니오")
                )
            }
        } else {
            tr!(
                "SaveShell: Enter open, n new, F2 rename, e address, l lock, Del end, ? help, i about, t 한국어, q quit",
                "SaveShell: Enter 열기, n 새 세션, F2 이름, e 주소, l 잠금, Del 종료, ? 도움말, i 정보, t English, q 나가기"
            )
            .to_string()
        };
        write!(out, "\x1b[2K{}\r\n", fit(&title))?;
        write!(out, "\x1b[2K  {}\r\n", fit(header))?;
        for i in 0..total {
            let text = if i < rows.len() { rows[i].clone() } else { tr!("+ New session", "+ 새 세션").to_string() };
            if i == sel {
                write!(out, "\x1b[2K\x1b[7m> {}\x1b[0m\r\n", fit(&text))?;
            } else {
                write!(out, "\x1b[2K  {}\r\n", fit(&text))?;
            }
        }
        out.flush()?;

        let key = read_key()?;
        let key = key.as_slice();
        if confirm {
            confirm = false;
            if key == b"y" || key == b"Y" {
                break Some(Pick::End(ids[sel]));
            }
            continue;
        }
        let on_session = sel < rows.len();
        match key {
            b"\x1b[3~" | b"-" if on_session => confirm = true,
            b"\x1bOQ" | b"r" | b"R" if on_session => break Some(Pick::Rename(ids[sel])),
            b"l" | b"L" if on_session => break Some(Pick::Lock(ids[sel])),
            b"e" | b"E" if on_session => break Some(Pick::Edit(ids[sel])),
            b"u" | b"U" if on_session => break Some(Pick::Unlock(ids[sel])),
            b"?" | b"h" | b"H" | b"\x1bOP" => break Some(Pick::Help),
            b"t" | b"T" => break Some(Pick::Language),
            b"i" | b"I" => break Some(Pick::About),
            b"\r" | b"\n" => {
                break Some(if on_session { Pick::Attach(ids[sel]) } else { Pick::New });
            }
            b"\x1b[A" | b"k" => sel = (sel + total - 1) % total,
            b"\x1b[B" | b"j" | b"\t" => sel = (sel + 1) % total,
            b"\x1b[H" => sel = 0,
            b"\x1b[F" => sel = total - 1,
            b"n" | b"N" => break Some(Pick::New),
            b"p" | b"P" => break Some(Pick::NewWith("pwsh")),
            b"c" | b"C" => break Some(Pick::NewWith("cmd")),
            // 2026-12-09: a bare ESC is not treated as cancel; an arrow key can arrive
            // split into ESC and "[A" reads, and would otherwise close the picker
            b"q" | b"Q" | b"\x03" => break None,
            [d @ b'1'..=b'9'] => {
                let i = (*d - b'1') as usize;
                if i < total {
                    sel = i;
                }
            }
            _ => {}
        }
    };

    // 2026-12-10: Remove the picker from the screen before the next step takes over.
    write!(out, "\x1b[{lines}F\x1b[J\x1b[?25h")?;
    out.flush()?;
    drop(raw);
    Ok(result)
}

/// Small arrow-key menu. Returns the chosen index, or `None` on q / Ctrl+C.
pub fn choose(title: &str, options: &[&str]) -> Result<Option<usize>> {
    let raw = RawConsole::enable()?;
    let mut out = std::io::stdout().lock();
    let lines = options.len() + 1;
    let mut sel = 0usize;
    write!(out, "\x1b[?25l")?;
    let mut first = true;
    let result = loop {
        if !first {
            write!(out, "\x1b[{lines}F")?;
        }
        first = false;
        write!(out, "\x1b[2K{title}\r\n")?;
        for (i, o) in options.iter().enumerate() {
            if i == sel {
                write!(out, "\x1b[2K\x1b[7m> {}. {o}\x1b[0m\r\n", i + 1)?;
            } else {
                write!(out, "\x1b[2K  {}. {o}\r\n", i + 1)?;
            }
        }
        out.flush()?;
        match read_key()?.as_slice() {
            b"\r" | b"\n" => break Some(sel),
            b"\x1b[A" | b"k" => sel = (sel + options.len() - 1) % options.len(),
            b"\x1b[B" | b"j" | b"\t" => sel = (sel + 1) % options.len(),
            b"q" | b"Q" | b"\x03" => break None,
            [d @ b'1'..=b'9'] if ((*d - b'1') as usize) < options.len() => break Some((*d - b'1') as usize),
            _ => {}
        }
    };
    write!(out, "\x1b[{lines}F\x1b[J\x1b[?25h")?;
    out.flush()?;
    drop(raw);
    Ok(result)
}

/// Ctrl+] inside a session returns to the session list (as in telnet).
const DETACH_KEY: u8 = 0x1d;

/// How an interactive session ended.
pub enum Outcome {
    /// Back to the session list; the session keeps running.
    Detached,
    /// The shell exited.
    Ended,
    /// The daemon went away.
    Lost,
    /// The session is locked; ask for the password and try again.
    Locked { id: u32, name: String, wrong: bool },
}

enum Up {
    Input(Vec<u8>),
    Panel,
    Resize(Size),
    Detach,
}

enum Down {
    Output(Vec<u8>),
    Favorites(Vec<Favorite>),
    Exit,
    Detach,
    Lost,
}

/// Opens or attaches a session and relays I/O until the shell exits, the user
/// detaches, or the connection drops. Closing the window simply ends this
/// process; the session stays in the daemon.
pub async fn interactive(req: Request) -> Result<Outcome> {
    let start = matches!(req, Request::New { .. });
    let Some(pipe) = connect(start).await? else {
        bail!("no sessions running");
    };
    let (mut rd, mut wr) = tokio::io::split(pipe);
    write_json(&mut wr, T_REQUEST, &req).await?;

    let (id, name) = match read_reply(&mut rd).await? {
        Some((T_REPLY, p)) => match serde_json::from_slice::<Reply>(&p)? {
            Reply::Attached { id, name } => (id, name),
            Reply::Locked { id, name, wrong } => return Ok(Outcome::Locked { id, name, wrong }),
            Reply::Error { message } => bail!(message),
            _ => bail!("unexpected answer from the daemon"),
        },
        // 2026-12-10: a daemon that closes the connection instead of answering
        // failed inside the request; it is treated like one that stopped answering
        None => return Err(anyhow::Error::new(Hung)),
        _ => bail!("unexpected answer from the daemon"),
    };

    let raw = RawConsole::enable()?;
    print!("\x1b]0;savesh: {name}\x07");

    let (up_tx, mut up_rx) = mpsc::unbounded_channel::<Up>();
    let (down_tx, mut down_rx) = mpsc::unbounded_channel::<Down>();
    let stop = Arc::new(AtomicBool::new(false));

    // 2026-12-10: Keys come from the shared input thread; this forwarder lets go of it soon
    // after the session ends, so the picker can read the next key.
    {
        let tx = up_tx.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            let rx = input();
            while !stop.load(Ordering::Relaxed) {
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(b) => {
                        let msg = if b.contains(&DETACH_KEY) {
                            Up::Detach
                        } else if b == [FAVORITES_KEY] {
                            Up::Panel
                        } else {
                            Up::Input(b)
                        };
                        if tx.send(msg).is_err() {
                            break;
                        }
                    }
                    Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        });
    }

    // 2026-12-10: Window size changes are not reported as VT input, so poll for them.
    let resize = {
        let tx = up_tx.clone();
        tokio::spawn(async move {
            let mut last = console_size();
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let now = console_size();
                if now.cols != last.cols || now.rows != last.rows {
                    last = now;
                    if tx.send(Up::Resize(now)).is_err() {
                        break;
                    }
                }
            }
        })
    };

    // 2026-12-10: Frame reads are not cancel-safe, so they run in their own task instead of
    // inside the select below.
    let reader = tokio::spawn(async move {
        loop {
            let msg = match read_frame(&mut rd).await {
                Ok(Some((T_OUTPUT, p))) => Down::Output(p),
                Ok(Some((T_EXIT, _))) => Down::Exit,
                Ok(Some((T_DETACH, _))) => Down::Detach,
                Ok(Some((T_FAVORITES, p))) => Down::Favorites(serde_json::from_slice(&p).unwrap_or_default()),
                Ok(Some(_)) => continue,
                Ok(None) | Err(_) => Down::Lost,
            };
            let end = matches!(msg, Down::Exit | Down::Detach | Down::Lost);
            if down_tx.send(msg).is_err() || end {
                break;
            }
        }
    });

    let mut out = std::io::stdout().lock();
    // 2026-12-10: While the favorites panel is open it owns the alternate screen; session
    // output is held back and written once the main screen is shown again.
    let mut panel: Option<Panel> = None;
    let mut held: Vec<u8> = Vec::new();
    let outcome = loop {
        tokio::select! {
            Some(d) = down_rx.recv() => match d {
                Down::Output(b) => {
                    if panel.is_some() {
                        held.extend_from_slice(&b);
                    } else {
                        out.write_all(&b)?;
                        out.flush()?;
                    }
                }
                Down::Favorites(list) => {
                    if let Some(p) = panel.as_mut() {
                        p.items = list;
                        p.loaded = true;
                        p.sel = p.sel.min(p.items.len().saturating_sub(1));
                        p.draw(&mut out, &name)?;
                    }
                }
                Down::Exit => break Outcome::Ended,
                Down::Detach => break Outcome::Detached,
                Down::Lost => break Outcome::Lost,
            },
            Some(u) = up_rx.recv() => {
                let r = match u {
                    Up::Panel if panel.is_none() => {
                        panel = Some(Panel::default());
                        write!(out, "\x1b[?1049h\x1b[H\x1b[2J")?;
                        out.flush()?;
                        write_frame(&mut wr, T_FAVORITES_GET, &[]).await
                    }
                    Up::Panel => Ok(()),
                    Up::Input(b) if panel.is_some() => {
                        let p = panel.as_mut().unwrap();
                        let act = p.key(&b);
                        match act {
                            PanelAction::None => {
                                p.draw(&mut out, &name)?;
                                Ok(())
                            }
                            PanelAction::Save => {
                                let list = serde_json::to_vec(&p.items)?;
                                p.draw(&mut out, &name)?;
                                write_frame(&mut wr, T_FAVORITES_SET, &list).await
                            }
                            PanelAction::Close | PanelAction::Load(_) => {
                                panel = None;
                                write!(out, "\x1b[?1049l")?;
                                out.write_all(&held)?;
                                held.clear();
                                out.flush()?;
                                match act {
                                    PanelAction::Load(cmd) => write_frame(&mut wr, T_INPUT, cmd.as_bytes()).await,
                                    _ => Ok(()),
                                }
                            }
                        }
                    }
                    Up::Input(b) => write_frame(&mut wr, T_INPUT, &b).await,
                    Up::Resize(s) => write_json(&mut wr, T_RESIZE, &s).await,
                    Up::Detach => break Outcome::Detached,
                };
                if r.is_err() {
                    break Outcome::Lost;
                }
            }
        }
    };

    stop.store(true, Ordering::Relaxed);
    resize.abort();
    reader.abort();
    drop(raw);
    // 2026-12-10: Leave any alternate screen or mouse mode the shell's program may have set.
    let _ = write!(out, "\x1b[0m\x1b[?1049l\x1b[?1000l\x1b[?1002l\x1b[?1006l\x1b[?25h\r\n");
    let msg = match &outcome {
        Outcome::Detached => format!(
            "[savesh] {}",
            tr!(format!("left session {id} ({name}); it keeps running"), format!("세션 {id} ({name}) 에서 나왔습니다. 세션은 계속 실행됩니다"))
        ),
        Outcome::Ended => format!("[savesh] {}", tr!(format!("session {id} ({name}) ended"), format!("세션 {id} ({name}) 이 종료되었습니다"))),
        Outcome::Lost => format!("[savesh] {}", tr!("lost connection to the savesh daemon", "백그라운드 프로그램과 연결이 끊겼습니다")),
        Outcome::Locked { .. } => String::new(),
    };
    let _ = write!(out, "{msg}\r\n");
    let _ = out.flush();
    Ok(outcome)
}

/// Opens the favorite commands panel inside a session.
const FAVORITES_KEY: u8 = 0x07;
const MAX_FAVORITES: usize = 99;

#[derive(Default)]
struct Panel {
    items: Vec<Favorite>,
    loaded: bool,
    sel: usize,
    mode: PanelMode,
}

#[derive(Default)]
enum PanelMode {
    #[default]
    Browse,
    /// Typing the command (`note` None) or its note; `at` is the item being
    /// edited, None for a new one.
    Edit { at: Option<usize>, command: String, note: Option<String> },
    Delete,
}

enum PanelAction {
    None,
    Save,
    Close,
    Load(String),
}

impl Panel {
    fn key(&mut self, b: &[u8]) -> PanelAction {
        let esc = b == b"\x1b";
        match &mut self.mode {
            PanelMode::Browse => {
                let n = self.items.len();
                match b {
                    b"\x1b" | b"q" | b"Q" => PanelAction::Close,
                    b"\x1b[A" | b"\x1bOA" | b"k" => {
                        self.sel = self.sel.saturating_sub(1);
                        PanelAction::None
                    }
                    b"\x1b[B" | b"\x1bOB" | b"j" => {
                        if self.sel + 1 < n {
                            self.sel += 1;
                        }
                        PanelAction::None
                    }
                    b"\r" | b"\n" if n > 0 => PanelAction::Load(self.items[self.sel].command.clone()),
                    b"a" | b"A" | b"n" if n < MAX_FAVORITES => {
                        self.mode = PanelMode::Edit { at: None, command: String::new(), note: None };
                        PanelAction::None
                    }
                    b"e" | b"E" | b"\x1bOQ" if n > 0 => {
                        let f = &self.items[self.sel];
                        self.mode = PanelMode::Edit { at: Some(self.sel), command: f.command.clone(), note: None };
                        PanelAction::None
                    }
                    b"d" | b"D" | b"-" | b"\x1b[3~" if n > 0 => {
                        self.mode = PanelMode::Delete;
                        PanelAction::None
                    }
                    [c @ b'1'..=b'9'] => {
                        let i = (c - b'1') as usize;
                        if i < n {
                            PanelAction::Load(self.items[i].command.clone())
                        } else {
                            PanelAction::None
                        }
                    }
                    _ => PanelAction::None,
                }
            }
            PanelMode::Delete => {
                let yes = matches!(b, b"y" | b"Y");
                self.mode = PanelMode::Browse;
                if yes && self.sel < self.items.len() {
                    self.items.remove(self.sel);
                    self.sel = self.sel.min(self.items.len().saturating_sub(1));
                    return PanelAction::Save;
                }
                PanelAction::None
            }
            PanelMode::Edit { at, command, note } => {
                if esc {
                    self.mode = PanelMode::Browse;
                    return PanelAction::None;
                }
                if b.first() == Some(&0x1b) {
                    return PanelAction::None;
                }
                let field = note.as_mut().unwrap_or(command);
                for c in String::from_utf8_lossy(b).chars() {
                    match c {
                        '\r' | '\n' => {
                            if note.is_none() {
                                if command.trim().is_empty() {
                                    self.mode = PanelMode::Browse;
                                    return PanelAction::None;
                                }
                                let old = at.and_then(|i| self.items.get(i)).map(|f| f.note.clone()).unwrap_or_default();
                                *note = Some(old);
                                return PanelAction::None;
                            }
                            let f = Favorite { command: command.trim().to_string(), note: note.take().unwrap_or_default().trim().to_string() };
                            match *at {
                                Some(i) if i < self.items.len() => self.items[i] = f,
                                _ => {
                                    self.items.push(f);
                                    self.sel = self.items.len() - 1;
                                }
                            }
                            self.mode = PanelMode::Browse;
                            return PanelAction::Save;
                        }
                        '\x7f' | '\x08' => {
                            field.pop();
                        }
                        c if c.is_control() => {}
                        c => field.push(c),
                    }
                }
                PanelAction::None
            }
        }
    }

    fn draw(&self, out: &mut impl Write, name: &str) -> Result<()> {
        let size = console_size();
        let cols = size.cols.max(20) as usize;
        let rows = size.rows.max(8) as usize;
        let mut s = String::from("\x1b[H\x1b[2J");
        let title = tr!(format!(" Favorite commands: {name} "), format!(" 즐겨찾기 명령: {name} "));
        s += &format!("\x1b[7m{}\x1b[0m\r\n", fit(&title, cols));
        s += &format!(
            "\x1b[2m{}\x1b[0m\r\n\r\n",
            fit(
                tr!(
                    "Kept with this session only; a locked session keeps them encrypted.",
                    "이 세션에만 저장됩니다. 잠긴 세션은 암호화해서 저장합니다."
                ),
                cols
            )
        );
        if !self.loaded {
            s += tr!("loading...", "불러오는 중...");
        } else if self.items.is_empty() {
            s += tr!("No favorite commands yet. Press a to add one.", "등록된 명령이 없습니다. a 를 눌러 추가하세요.");
            s += "\r\n";
        } else {
            let list_rows = rows.saturating_sub(8).max(1);
            let first = self.sel.saturating_sub(list_rows - 1);
            let cmd_w = self.items.iter().map(|f| crate::display_width(&f.command)).max().unwrap_or(0).min(cols / 2);
            for (i, f) in self.items.iter().enumerate().skip(first).take(list_rows) {
                let num = if i < 9 { format!("{}", i + 1) } else { " ".to_string() };
                let mut line = format!(" {num}  {}", f.command);
                if !f.note.is_empty() {
                    let pad = cmd_w.saturating_sub(crate::display_width(&f.command));
                    line += &format!("{}   \x1b[2m{}\x1b[22m", " ".repeat(pad), f.note);
                }
                let line = fit(&line, cols);
                if i == self.sel && matches!(self.mode, PanelMode::Browse | PanelMode::Delete) {
                    s += &format!("\x1b[7m{line}\x1b[0m\r\n");
                } else {
                    s += &format!("{line}\r\n");
                }
            }
        }
        s += "\r\n";
        match &self.mode {
            PanelMode::Browse => {
                s += &format!(
                    "\x1b[2m{}\x1b[0m",
                    fit(
                        tr!(
                            "1-9 or Enter: put on the prompt (not run)  a add  e edit  d delete  Esc close",
                            "1-9 또는 Enter: 입력줄에 넣기 (실행 안 함)  a 추가  e 수정  d 삭제  Esc 닫기"
                        ),
                        cols
                    )
                );
                s += "\x1b[?25l";
            }
            PanelMode::Delete => {
                let c = self.items.get(self.sel).map(|f| f.command.as_str()).unwrap_or("");
                s += &tr!(format!("Delete \"{c}\"? (y/n) "), format!("\"{c}\" 을(를) 지울까요? (y/n) "));
                s += "\x1b[?25h";
            }
            PanelMode::Edit { command, note, .. } => {
                let label_c = tr!("Command: ", "명령: ");
                match note {
                    None => s += &format!("{label_c}{command}"),
                    Some(n) => {
                        s += &format!("{label_c}{command}\r\n");
                        s += &format!("{}{n}", tr!("Note (optional): ", "설명 (생략 가능): "));
                    }
                }
                s += "\x1b[?25h";
            }
        }
        out.write_all(s.as_bytes())?;
        out.flush()?;
        Ok(())
    }
}

/// Cuts `s` to `cols` terminal columns; escape sequences take no columns.
fn fit(s: &str, cols: usize) -> String {
    let mut w = 0;
    let mut out = String::new();
    let mut in_esc = false;
    for c in s.chars() {
        if in_esc {
            out.push(c);
            if c.is_ascii_alphabetic() {
                in_esc = false;
            }
            continue;
        }
        if c == '\x1b' {
            in_esc = true;
            out.push(c);
            continue;
        }
        let cw = if crate::is_wide(c) { 2 } else { 1 };
        if w + cw > cols.saturating_sub(1) {
            break;
        }
        w += cw;
        out.push(c);
    }
    out
}
