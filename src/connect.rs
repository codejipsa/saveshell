// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

//! Telnet, SSH and serial console sessions.
//!
//! The daemon starts `savesh connect <kind>` inside the session's pseudo
//! console, in place of a shell. It connects to the target, relays bytes
//! between the console and the device, and when the link drops it waits for
//! Enter to connect again, asking the daemon for the current target first so
//! an edited address takes effect.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use windows_sys::Win32::Storage::FileSystem::WriteFile;
use windows_sys::Win32::System::Console::{GetStdHandle, SetConsoleCP, SetConsoleOutputCP, STD_OUTPUT_HANDLE};

use crate::lang::tr;
use crate::protocol::{Reply, Request};

/// A parsed connection target.
pub struct Target {
    pub user: Option<String>,
    pub host: String,
    /// TCP port, or baud rate for a serial port.
    pub port: u32,
}

/// Checks and normalizes a target as typed by the user:
/// ssh `[user@]host[:port]`, telnet `host[:port]`, serial `COMn[:baud]`.
pub fn parse(kind: &str, raw: &str) -> Result<Target> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("the address cannot be empty");
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("the address cannot contain spaces");
    }
    // 2026-12-10: "10.1.2.3@22" is read as host and port; a host part made of
    // digits only cannot be a host name
    let swapped;
    let s = match s.rsplit_once('@') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && !h.contains('@') && !h.contains(':') => {
            swapped = format!("{h}:{p}");
            swapped.as_str()
        }
        _ => s,
    };
    let (user, rest) = match s.rsplit_once('@') {
        Some((u, r)) if kind == "ssh" && !u.is_empty() => (Some(u.to_string()), r),
        Some(_) => bail!("'@' is only used for an ssh user name"),
        None => (None, s),
    };
    // 2026-12-10: "[v6addr]:port" keeps the colons of an IPv6 address apart from the port
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(|| anyhow!("missing ']' in the address"))?;
        (h.to_string(), after.strip_prefix(':'))
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), Some(p)),
            _ => (rest.to_string(), None),
        }
    };
    let default = match kind {
        "ssh" => 22,
        "telnet" => 23,
        "serial" => 9600,
        _ => bail!("unknown connection type '{kind}'"),
    };
    let port = match port {
        None | Some("") => default,
        Some(p) => p.parse::<u32>().map_err(|_| anyhow!("'{p}' is not a number"))?,
    };
    if kind == "serial" {
        let upper = host.to_ascii_uppercase();
        if !upper.starts_with("COM") || upper[3..].parse::<u32>().is_err() {
            bail!("a serial port looks like COM3");
        }
        if !(50..=4_000_000).contains(&port) {
            bail!("baud rate {port} is out of range");
        }
        return Ok(Target { user, host: upper, port });
    }
    if host.is_empty() {
        bail!("the address has no host");
    }
    if !(1..=65535).contains(&port) {
        bail!("port {port} is out of range");
    }
    Ok(Target { user, host, port })
}

impl Target {
    /// The form stored in the session and shown in the list.
    pub fn display(&self, kind: &str) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        let user = self.user.as_ref().map(|u| format!("{u}@")).unwrap_or_default();
        let default = match kind {
            "ssh" => 22,
            "telnet" => 23,
            _ => 9600,
        };
        if self.port == default {
            format!("{user}{host}")
        } else {
            format!("{user}{host}:{}", self.port)
        }
    }
}

/// Serial ports present on this machine, e.g. ["COM1", "COM3"].
pub fn serial_ports() -> Vec<String> {
    serialport::available_ports()
        .map(|v| v.into_iter().map(|p| p.port_name).collect())
        .unwrap_or_default()
}

/// Raw bytes to the console. Device output is not always valid UTF-8, which
/// std's console writer refuses.
pub(crate) fn out(data: &[u8]) {
    let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let mut done = 0u32;
    let mut rest = data;
    while !rest.is_empty() {
        let ok = unsafe { WriteFile(h, rest.as_ptr(), rest.len() as u32, &mut done, std::ptr::null_mut()) };
        if ok == 0 || done == 0 {
            return;
        }
        rest = &rest[done as usize..];
    }
}

pub(crate) fn say(msg: &str) {
    out(format!("{msg}\r\n").as_bytes());
}

/// Console input, read on one thread for the whole process.
fn keys() -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdin.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    rx
}

/// Asks the daemon for the session's current target, so an edit made from the
/// session list applies at the next connect.
/// Asks the daemon for this session's address, or stores a new one (`set`).
fn daemon_target(set: Option<String>) -> Result<Option<String>> {
    let (Ok(id), Ok(token)) = (std::env::var("SAVESHELL_SESSION"), std::env::var("SAVESHELL_TOKEN")) else {
        return Ok(None);
    };
    let Ok(id) = id.parse() else { return Ok(None) };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    match rt.block_on(crate::client::request(&Request::Target { id, token, set }))? {
        Some(Reply::Ok { message }) if !message.is_empty() => Ok(Some(message)),
        Some(Reply::Error { message }) => bail!(message),
        _ => Ok(None),
    }
}

fn current_target(fallback: &str) -> String {
    daemon_target(None).ok().flatten().unwrap_or_else(|| fallback.to_string())
}

/// Entry point of `savesh connect <kind>`.
pub fn run(kind: &str) -> Result<()> {
    crate::lang::load();
    let _raw = crate::client::RawConsole::enable()?;
    unsafe {
        SetConsoleOutputCP(65001);
        SetConsoleCP(65001);
    }
    let mut target = std::env::var("SAVESHELL_TARGET").context("no target given")?;
    std::env::remove_var("SAVESHELL_TARGET");
    let rx = keys();
    loop {
        target = current_target(&target);
        let result = match parse(kind, &target) {
            Err(e) => Err(e),
            Ok(t) => {
                say(&format!("\x1b[2m{} {} ...\x1b[0m", tr!("Connecting to", "접속 중:"), t.display(kind)));
                match kind {
                    "ssh" => crate::ssh::run(&t, &rx),
                    "telnet" => telnet(&t, &rx),
                    "serial" => serial(&t, &rx),
                    _ => Err(anyhow!("unknown connection type")),
                }
            }
        };
        let why = match result {
            Ok(()) => tr!("connection closed", "연결이 끊어졌습니다").to_string(),
            Err(e) => format!("{e:#}"),
        };
        say(&format!("\r\n\x1b[7m [{why}] \x1b[0m"));
        say(tr!(
            "Enter = connect again, e = edit the address, Ctrl+] = session list",
            "Enter = 다시 접속, e = 주소 수정, Ctrl+] = 세션 목록"
        ));
        if wait_enter(&rx)? {
            edit_address(kind, &mut target, &rx)?;
        }
    }
}

/// Asks for a new address on the session's own screen and keeps it in the daemon.
fn edit_address(kind: &str, target: &mut String, rx: &mpsc::Receiver<Vec<u8>>) -> Result<()> {
    loop {
        let Some(raw) = read_line_with(rx, tr!("Address: ", "주소: "), true, target)? else {
            return Ok(());
        };
        match parse(kind, &raw) {
            Err(e) => say(&format!("savesh: {e:#}")),
            Ok(t) => {
                let shown = t.display(kind);
                match daemon_target(Some(shown.clone())) {
                    Ok(Some(saved)) => *target = saved,
                    Ok(None) => *target = shown,
                    Err(e) => {
                        say(&format!("savesh: {e:#}"));
                        continue;
                    }
                }
                return Ok(());
            }
        }
    }
}

/// Waits for Enter (false) or e (true).
fn wait_enter(rx: &mpsc::Receiver<Vec<u8>>) -> Result<bool> {
    loop {
        let key = rx.recv().map_err(|_| anyhow!("console closed"))?;
        if key.contains(&b'\r') || key.contains(&b'\n') {
            return Ok(false);
        }
        if key == b"e" || key == b"E" {
            return Ok(true);
        }
    }
}

/// Reads one line from the console keys; `echo` false shows nothing (passwords).
/// `None` when cancelled with Ctrl+C.
pub(crate) fn read_line(rx: &mpsc::Receiver<Vec<u8>>, prompt: &str, echo: bool) -> Result<Option<zeroize::Zeroizing<String>>> {
    read_line_with(rx, prompt, echo, "")
}

/// `read_line` with `initial` already typed, to be edited.
pub(crate) fn read_line_with(
    rx: &mpsc::Receiver<Vec<u8>>,
    prompt: &str,
    echo: bool,
    initial: &str,
) -> Result<Option<zeroize::Zeroizing<String>>> {
    out(prompt.as_bytes());
    let mut text = zeroize::Zeroizing::new(initial.chars().collect::<Vec<char>>());
    if echo {
        out(initial.as_bytes());
    }
    loop {
        let key = zeroize::Zeroizing::new(rx.recv().map_err(|_| anyhow!("console closed"))?);
        if key.first() == Some(&0x1b) {
            continue;
        }
        for c in String::from_utf8_lossy(&key).chars() {
            match c {
                '\r' | '\n' => {
                    out(b"\r\n");
                    return Ok(Some(zeroize::Zeroizing::new(text.iter().collect())));
                }
                '\x03' => {
                    out(b"\r\n");
                    return Ok(None);
                }
                '\x7f' | '\x08' => {
                    if let Some(c) = text.pop() {
                        if echo {
                            let w = if crate::is_wide(c) { 2 } else { 1 };
                            out(format!("{0}{1}{0}", "\x08".repeat(w), " ".repeat(w)).as_bytes());
                        }
                    }
                }
                c if c.is_control() => {}
                c => {
                    text.push(c);
                    if echo {
                        out(c.to_string().as_bytes());
                    }
                }
            }
        }
    }
}

// 2026-12-10: Telnet (RFC 854) commands and the options SaveShell negotiates.
const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

fn naws() -> Vec<u8> {
    let s = crate::client::console_size();
    let mut v = vec![IAC, SB, OPT_NAWS];
    for b in [(s.cols >> 8) as u8, s.cols as u8, (s.rows >> 8) as u8, s.rows as u8] {
        if b == IAC {
            v.push(IAC);
        }
        v.push(b);
    }
    v.extend_from_slice(&[IAC, SE]);
    v
}

/// Strips telnet commands from received bytes and answers option requests.
struct TelnetState {
    state: u8,
    verb: u8,
    sub: Vec<u8>,
    naws_on: bool,
}

impl TelnetState {
    fn feed(&mut self, data: &[u8], reply: &mut Vec<u8>) -> Vec<u8> {
        // 2026-12-10: States: 0 data, 1 after IAC, 2 after verb, 3 in SB, 4 IAC inside SB.
        let mut text = Vec::with_capacity(data.len());
        for &b in data {
            match self.state {
                0 if b == IAC => self.state = 1,
                0 => text.push(b),
                1 => match b {
                    IAC => {
                        text.push(IAC);
                        self.state = 0;
                    }
                    WILL | WONT | DO | DONT => {
                        self.verb = b;
                        self.state = 2;
                    }
                    SB => {
                        self.sub.clear();
                        self.state = 3;
                    }
                    _ => self.state = 0,
                },
                2 => {
                    self.answer(self.verb, b, reply);
                    self.state = 0;
                }
                3 if b == IAC => self.state = 4,
                3 => self.sub.push(b),
                4 if b == SE => {
                    // 2026-12-10: TTYPE SEND -> TTYPE IS "XTERM"
                    if self.sub.first() == Some(&OPT_TTYPE) && self.sub.get(1) == Some(&1) {
                        reply.extend_from_slice(&[IAC, SB, OPT_TTYPE, 0]);
                        reply.extend_from_slice(b"XTERM");
                        reply.extend_from_slice(&[IAC, SE]);
                    }
                    self.state = 0;
                }
                4 => {
                    self.sub.push(b);
                    self.state = 3;
                }
                _ => self.state = 0,
            }
        }
        text
    }

    fn answer(&mut self, verb: u8, opt: u8, reply: &mut Vec<u8>) {
        match (verb, opt) {
            (WILL, OPT_ECHO | OPT_SGA) => reply.extend_from_slice(&[IAC, DO, opt]),
            (WILL, _) => reply.extend_from_slice(&[IAC, DONT, opt]),
            (DO, OPT_TTYPE | OPT_SGA) => reply.extend_from_slice(&[IAC, WILL, opt]),
            (DO, OPT_NAWS) => {
                reply.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                reply.extend_from_slice(&naws());
                self.naws_on = true;
            }
            (DO, _) => reply.extend_from_slice(&[IAC, WONT, opt]),
            _ => {}
        }
    }
}

fn telnet(t: &Target, rx: &mpsc::Receiver<Vec<u8>>) -> Result<()> {
    let addr = (t.host.as_str(), t.port as u16)
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve {}", t.host))?
        .next()
        .ok_or_else(|| anyhow!("cannot resolve {}", t.host))?;
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).with_context(|| format!("cannot connect to {addr}"))?;
    sock.set_nodelay(true)?;
    let closed = Arc::new(AtomicBool::new(false));
    let (reply_tx, reply_rx) = mpsc::channel::<Vec<u8>>();
    let naws_on = Arc::new(AtomicBool::new(false));
    {
        let mut rd = sock.try_clone()?;
        let closed = closed.clone();
        let naws_on = naws_on.clone();
        std::thread::spawn(move || {
            let mut st = TelnetState { state: 0, verb: 0, sub: Vec::new(), naws_on: false };
            let mut buf = [0u8; 16 * 1024];
            loop {
                match rd.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut reply = Vec::new();
                        let text = st.feed(&buf[..n], &mut reply);
                        if st.naws_on {
                            naws_on.store(true, Ordering::Relaxed);
                        }
                        if !reply.is_empty() && reply_tx.send(reply).is_err() {
                            break;
                        }
                        out(&text);
                    }
                }
            }
            closed.store(true, Ordering::Relaxed);
        });
    }
    let mut last_size = crate::client::console_size();
    let mut last_check = Instant::now();
    while !closed.load(Ordering::Relaxed) {
        while let Ok(r) = reply_rx.try_recv() {
            sock.write_all(&r)?;
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(keys) => {
                let mut data = Vec::with_capacity(keys.len() + 4);
                for (i, &b) in keys.iter().enumerate() {
                    match b {
                        IAC => data.extend_from_slice(&[IAC, IAC]),
                        // 2026-12-10: Enter is sent as CR LF, the telnet end of line
                        b'\r' if keys.get(i + 1) != Some(&b'\n') => data.extend_from_slice(b"\r\n"),
                        _ => data.push(b),
                    }
                }
                if sock.write_all(&data).is_err() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => bail!("console closed"),
        }
        if naws_on.load(Ordering::Relaxed) && last_check.elapsed() > Duration::from_millis(500) {
            last_check = Instant::now();
            let now = crate::client::console_size();
            if now.cols != last_size.cols || now.rows != last_size.rows {
                last_size = now;
                let _ = sock.write_all(&naws());
            }
        }
    }
    let _ = sock.shutdown(std::net::Shutdown::Both);
    Ok(())
}

fn serial(t: &Target, rx: &mpsc::Receiver<Vec<u8>>) -> Result<()> {
    let mut port = serialport::new(&t.host, t.port)
        .timeout(Duration::from_millis(50))
        .open()
        .with_context(|| format!("cannot open {}", t.host))?;
    say(&format!("\x1b[2m{} {} {} bps, 8N1\x1b[0m", tr!("Opened", "열림:"), t.host, t.port));
    let closed = Arc::new(AtomicBool::new(false));
    {
        let mut rd = port.try_clone()?;
        let closed = closed.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match rd.read(&mut buf) {
                    Ok(0) => {}
                    Ok(n) => out(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
                if closed.load(Ordering::Relaxed) {
                    return;
                }
            }
            closed.store(true, Ordering::Relaxed);
        });
    }
    while !closed.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(keys) => {
                if port.write_all(&keys).is_err() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => bail!("console closed"),
        }
    }
    closed.store(true, Ordering::Relaxed);
    Ok(())
}
