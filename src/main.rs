// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

mod client;
mod connect;
mod daemon;
mod lang;
mod protocol;
mod ssh;
mod store;
mod winsec;

use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};
use clap::{Parser, Subcommand};

use client::{say, Outcome, Pick};
use lang::tr;
use protocol::{Connect, Reply, Request, Secret, SessionInfo, PROTOCOL};

/// Keep terminal sessions alive after the window closes, and attach to them again later.
/// Run with no command to pick a running session or start a new one; inside a
/// session, run it (or press Ctrl+]) to go back to that list.
#[derive(Parser)]
#[command(name = "savesh", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,

    /// Session name (default: current folder name plus id)
    #[arg(short, long, global = true)]
    name: Option<String>,

    /// Shell to start: pwsh, powershell, cmd, or a path (default: pwsh if installed, else powershell)
    #[arg(short, long, global = true)]
    shell: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start a new session and attach to it, without the session picker
    New {
        /// Session name, e.g. savesh new "server admin"
        title: Option<String>,
    },
    /// Rename a session: `savesh name "new name"` inside a session, or `savesh name <id|name> "new name"`
    #[command(aliases = ["named", "rename"])]
    Name {
        #[arg(num_args = 1..=2, required = true, value_names = ["TARGET", "NEW_NAME"])]
        values: Vec<String>,
    },
    /// List running sessions
    #[command(alias = "ls")]
    List,
    /// Attach to a running session by id or name
    #[command(alias = "a")]
    Attach { target: String },
    /// End a session right away. Inside a session, with no target, ends the current one.
    #[command(alias = "kill")]
    End { target: Option<String> },
    /// Protect a session with a password, or change its password
    Lock { target: Option<String> },
    /// Remove the password from a session
    Unlock { target: Option<String> },
    /// Save every session and stop the background daemon
    Shutdown,
    #[command(hide = true)]
    Daemon,
    /// Runs inside a session: the telnet, ssh or serial client.
    #[command(hide = true)]
    Connect { kind: String },
}

fn main() {
    let cli = Cli::parse();
    if let Some(Cmd::Connect { kind }) = &cli.cmd {
        if let Err(e) = connect::run(kind) {
            eprintln!("savesh: {e:#}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let r = rt.block_on(run(cli));
    // 2026-12-10: the console input thread may be blocked in a read that cannot be
    // cancelled, so the process exits here instead of waiting on the runtime
    if let Err(e) = r {
        eprintln!("savesh: {e:#}");
        std::process::exit(1);
    }
    std::process::exit(0);
}

async fn run(cli: Cli) -> Result<()> {
    let Some(cmd) = cli.cmd else {
        if let Ok(id) = std::env::var("SAVESHELL_SESSION") {
            // 2026-12-10: Inside a session: send this window back to its session list.
            return match client::request(&Request::Detach { target: id }).await? {
                None => bail!("no sessions running"),
                Some(Reply::Error { message }) => bail!(message),
                Some(_) => Ok(()),
            };
        }
        return session_menu(cli.name, cli.shell).await;
    };
    match cmd {
        Cmd::Daemon => daemon::run().await,
        Cmd::Connect { .. } => Ok(()),
        Cmd::New { title } => {
            refuse_nesting()?;
            new_session(title.or(cli.name), cli.shell.as_deref(), None).await.map(drop)
        }
        Cmd::Attach { target } => {
            refuse_nesting()?;
            attach(target).await.map(drop)
        }
        Cmd::List => {
            match client::request(&Request::List).await? {
                None => println!("no sessions running"),
                Some(Reply::Sessions { items }) if items.is_empty() => println!("no sessions running"),
                Some(Reply::Sessions { items }) => print_sessions(&items),
                Some(other) => print_reply(Some(other))?,
            }
            Ok(())
        }
        Cmd::End { target } => {
            let target = target_or_current(target)?;
            print_reply(with_password(|password| Request::Kill { target: target.clone(), password }).await?.0)
        }
        Cmd::Name { mut values } => {
            let name = values.pop().unwrap_or_default();
            let target = target_or_current(values.pop())?;
            print_reply(
                with_password(|password| Request::Rename { target: target.clone(), name: name.clone(), password })
                    .await?
                    .0,
            )
        }
        Cmd::Lock { target } => print_reply(Some(lock(target_or_current(target)?).await?)),
        Cmd::Unlock { target } => {
            let target = target_or_current(target)?;
            print_reply(with_password(|password| Request::Unlock { target: target.clone(), password }).await?.0)
        }
        Cmd::Shutdown => match client::request(&Request::Shutdown).await? {
            None => {
                println!("daemon is not running");
                Ok(())
            }
            Some(r) => print_reply(Some(r)),
        },
    }
}

/// The start-up session list. Sessions opened from here come back to it when
/// they end or the user leaves them.
async fn session_menu(name: Option<String>, shell: Option<String>) -> Result<()> {
    // 2026-12-10: raw mode is held for the whole menu; switching back to line mode
    // while the input thread waits in a console read would echo the next key
    let _raw = client::RawConsole::enable()?;
    lang::load();
    match check_daemon().await {
        Err(e) if client::is_hung(&e) => recover().await?,
        r => r?,
    }
    // 2026-12-10: after a reboot no daemon runs; start it so saved sessions are listed
    if store::any_saved() {
        client::connect(true).await?;
    }
    let mut start = 0usize;
    let mut name = name;
    loop {
        let items = match client::request(&Request::List).await {
            Ok(Some(Reply::Sessions { items })) => items,
            Err(e) if client::is_hung(&e) => {
                recover().await?;
                continue;
            }
            Err(e) => return Err(e),
            _ => Vec::new(),
        };
        let (header, rows) = if items.is_empty() {
            (tr!("No running sessions", "실행 중인 세션이 없습니다").to_string(), Vec::new())
        } else {
            session_rows(&items)
        };
        let ids: Vec<u32> = items.iter().map(|s| s.id).collect();
        let Some(choice) = client::pick(&header, &rows, &ids, start)? else {
            return Ok(());
        };
        let pos = |id: u32| ids.iter().position(|&i| i == id).unwrap_or(0);
        let result: Result<()> = async {
            match choice {
                Pick::New => {
                    start = items.len();
                    // 2026-12-10: -s/--shell given on the command line skips the shell menu
                    let chosen = match shell.as_deref() {
                        Some(sh) => Some(sh.to_string()),
                        None => client::choose(
                            tr!(
                                "New session: Up/Down, Enter or 1-5 to choose, q = back",
                                "새 세션: 위/아래, Enter 또는 1-5 로 선택, q = 돌아가기"
                            ),
                            &["PowerShell", "cmd", "SSH", "Telnet", tr!("Serial (COM)", "시리얼 (COM)")],
                        )?
                        .map(|i| ["pwsh", "cmd", "ssh", "telnet", "serial"][i].to_string()),
                    };
                    match chosen.as_deref() {
                        None => {}
                        Some(kind @ ("ssh" | "telnet" | "serial")) => {
                            if let Some(target) = ask_target(kind, "")? {
                                let c = Connect { kind: kind.to_string(), target };
                                new_session(name.take(), None, Some(c)).await?;
                            }
                        }
                        Some(sh) => {
                            let sh = if sh == "pwsh" && which("pwsh.exe").is_none() { "powershell" } else { sh };
                            new_session(name.take(), Some(sh), None).await?;
                        }
                    }
                }
                Pick::NewWith(sh) => {
                    start = items.len();
                    // 2026-12-10: PowerShell 7 (pwsh) when installed, otherwise Windows PowerShell
                    let sh = if sh == "pwsh" && which("pwsh.exe").is_none() { "powershell" } else { sh };
                    new_session(name.take(), Some(sh), None).await?;
                }
                Pick::Edit(id) => {
                    start = pos(id);
                    let item = items.iter().find(|s| s.id == id);
                    match item.map(|s| s.shell.as_str()) {
                        Some(kind @ ("ssh" | "telnet" | "serial")) => {
                            let current = item.map(|s| s.cwd.clone()).unwrap_or_default();
                            if let Some(new) = ask_target(kind, &current)? {
                                let r = with_password(|password| Request::Edit {
                                    target: id.to_string(),
                                    connection: new.clone(),
                                    password,
                                })
                                .await?;
                                show_reply(r.0, format!("세션 {id} 주소 변경: {new} (다음 접속부터 적용)"));
                            }
                        }
                        _ => say(tr!(
                            "only telnet, ssh and serial sessions have an address",
                            "주소는 SSH, 텔넷, 시리얼 세션에만 있습니다"
                        )),
                    }
                }
                Pick::Attach(id) => {
                    start = pos(id);
                    attach(id.to_string()).await?;
                }
                Pick::End(id) => {
                    start = pos(id);
                    let (reply, _) = with_password(|password| Request::Kill { target: id.to_string(), password }).await?;
                    if matches!(reply, Some(Reply::Ok { .. })) {
                        wait_gone(id).await?;
                    }
                    show_reply(reply, format!("세션 {id} 을(를) 종료했습니다"));
                }
                Pick::Rename(id) => {
                    start = pos(id);
                    let current = items.iter().find(|s| s.id == id).map(|s| s.name.clone()).unwrap_or_default();
                    if let Some(new) = client::read_line(tr!("New name: ", "새 이름: "), false, &current)? {
                        let r = with_password(|password| Request::Rename { target: id.to_string(), name: new.to_string(), password })
                            .await?;
                        show_reply(r.0, format!("세션 {id} 이름 변경: {current} -> {}", new.trim()));
                    }
                }
                Pick::Lock(id) => {
                    start = pos(id);
                    show_reply(Some(lock(id.to_string()).await?), format!("세션 {id} 비밀번호를 설정했습니다"));
                }
                Pick::Unlock(id) => {
                    start = pos(id);
                    let r = with_password(|password| Request::Unlock { target: id.to_string(), password }).await?;
                    show_reply(r.0, format!("세션 {id} 잠금을 해제했습니다"));
                }
                Pick::Help => {
                    for line in tr!(HELP, HELP_KO).lines() {
                        say(line);
                    }
                }
                Pick::Language => lang::toggle(),
                Pick::About => {
                    for line in about().lines() {
                        say(line);
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = result {
            if client::is_hung(&e) {
                recover().await?;
                continue;
            }
            say(&format!("savesh: {}", localize(&format!("{e:#}"))));
        }
    }
}

const HELP: &str = "\
In the session list
  Up/Down, j/k, 1-9   move
  Enter               open the session (or start one on \"+ New session\")
  n                   new session (PowerShell, cmd, SSH, telnet, serial)
  p                   new PowerShell session
  c                   new cmd session
  F2 or r             rename
  e                   change the address of an SSH, telnet or serial session
  l                   lock with a password, or change the password
  u                   remove the password
  Del or -            end the session (asks y/n)
  ? or F1             this help
  i                   about SaveShell (author, source)
  t                   한국어 화면으로 (the choice is remembered)
  q or Ctrl+C         quit (sessions keep running)

Saving
  Every session is saved and comes back after a reboot or shutdown
  (folder, screen, PowerShell history; \"saved\" in the list until opened).
  A locked session is saved encrypted with its password and is never
  deleted without it. A command typed with a leading space is not saved.

Inside a session
  Ctrl+]              back to the session list
  Ctrl+G              favorite commands of this session: a number puts the
                      command on the prompt without running it; a add,
                      e edit, d delete, Esc close
  savesh              same, typed at the prompt
  savesh name \"...\"   rename this session
  savesh lock         lock this session
  savesh end          end this session now
  closing the window  the session keeps running

Commands
  savesh new [name]   start a session without the list
  savesh ls           list sessions
  savesh attach <id|name>
  savesh end <id|name>
  savesh name <id|name> \"new name\"
  savesh lock [id|name] / savesh unlock [id|name]
  savesh shutdown     stop the background program (sessions are saved)
";

const REPO_URL: &str = "https://github.com/codejipsa/saveshell";

fn about() -> String {
    let v = env!("CARGO_PKG_VERSION");
    tr!(
        format!(
            "SaveShell {v}\n  Made by    Codejipsa (코드집사)\n  Source     {REPO_URL}\n  Issues     {REPO_URL}/issues\n  License    Apache-2.0, free to use\n"
        ),
        format!(
            "SaveShell {v}\n  만든 이    코드집사 (Codejipsa)\n  소스       {REPO_URL}\n  문의       {REPO_URL}/issues\n  라이선스   Apache-2.0, 무료\n  누군가에게 도움이 되길\n"
        )
    )
}

const HELP_KO: &str = "\
세션 목록에서
  위/아래, j/k, 1-9   이동
  Enter               세션 열기 (\"+ 새 세션\" 에서는 새로 만들기)
  n                   새 세션 (PowerShell, cmd, SSH, 텔넷, 시리얼 중 선택)
  p                   새 PowerShell 세션
  c                   새 cmd 세션
  F2 또는 r           이름 바꾸기
  e                   SSH, 텔넷, 시리얼 세션의 주소 바꾸기
  l                   비밀번호로 잠그기, 또는 비밀번호 바꾸기
  u                   잠금 해제
  Del 또는 -          세션 종료 (y/n 확인)
  ? 또는 F1           이 도움말
  i                   만든 이, 소스 주소
  t                   English screens (선택은 기억됩니다)
  q 또는 Ctrl+C       나가기 (세션은 계속 실행)

저장
  모든 세션은 저장되어 재부팅이나 shutdown 뒤에도 돌아옵니다
  (폴더, 화면, PowerShell 명령 기록. 열기 전까지 목록에 \"저장됨\" 표시).
  잠긴 세션은 그 비밀번호로 암호화해 저장하고, 비밀번호 없이는 지울 수 없습니다.
  앞에 공백을 넣고 친 명령은 저장하지 않습니다.

세션 안에서
  Ctrl+]              세션 목록으로 돌아가기
  Ctrl+G              이 세션의 즐겨찾기 명령. 번호를 누르면 실행하지 않고
                      입력줄에 넣어 줍니다 (고친 뒤 Enter). a 추가, e 수정,
                      d 삭제, Esc 닫기
  savesh              위와 같음 (프롬프트에서 입력)
  savesh name \"...\"   이 세션 이름 바꾸기
  savesh lock         이 세션 잠그기
  savesh end          이 세션 바로 종료
  창 닫기             세션은 계속 실행

명령어 (영어로 입력)
  savesh new [이름]   목록 없이 바로 새 세션
  savesh ls           세션 목록 출력
  savesh attach <번호|이름>
  savesh end <번호|이름>
  savesh name <번호|이름> \"새 이름\"
  savesh lock [번호|이름] / savesh unlock [번호|이름]
  savesh shutdown     백그라운드 프로그램 중지 (세션은 저장됨)
";

/// Shows a reply on a raw-mode screen. `ok_ko` replaces a success message in Korean mode.
fn show_reply(r: Option<Reply>, ok_ko: String) {
    match r {
        None => say(&format!("savesh: {}", localize("no sessions running"))),
        Some(Reply::Ok { message }) if !message.is_empty() => say(if lang::korean() { &ok_ko } else { &message }),
        Some(Reply::Error { message }) => say(&format!("savesh: {}", localize(&message))),
        _ => {}
    }
}

/// Korean text for the messages the menu can show; English stays as it is.
fn localize(msg: &str) -> String {
    if !lang::korean() {
        return msg.to_string();
    }
    const MAP: &[(&str, &str)] = &[
        ("wrong password", "비밀번호가 틀렸습니다"),
        ("cancelled", "취소했습니다"),
        ("passwords do not match", "두 비밀번호가 다릅니다. 바뀐 것은 없습니다"),
        ("password cannot be empty", "비밀번호를 비워둘 수 없습니다. 바뀐 것은 없습니다"),
        ("no sessions running", "실행 중인 세션이 없습니다"),
        ("no session '", "해당 세션이 없습니다"),
        ("is not locked", "잠겨 있지 않은 세션입니다"),
        ("is not running", "실행 중이 아닌 세션입니다. 먼저 열고 나서 잠금을 바꾸세요"),
        ("already being opened", "다른 창에서 이 세션을 여는 중입니다"),
        ("only telnet, ssh and serial", "주소는 SSH, 텔넷, 시리얼 세션에만 있습니다"),
        ("is not a number", "포트나 속도는 숫자여야 합니다"),
        ("is out of range", "포트나 속도 값이 범위를 벗어났습니다"),
        ("serial port looks like", "시리얼 포트는 COM3 처럼 적습니다"),
        ("address cannot", "주소를 올바르게 입력하세요"),
        ("could not save", "저장하지 못해서 아무것도 멈추지 않았습니다"),
        ("session name cannot be empty", "세션 이름을 비워둘 수 없습니다"),
        ("session name is too long", "세션 이름이 너무 깁니다 (최대 40자)"),
        ("cannot contain control characters", "세션 이름에 제어 문자를 쓸 수 없습니다"),
        ("cannot be only digits", "세션 이름을 숫자만으로 지을 수 없습니다"),
        ("already exists", "같은 이름의 세션이 이미 있습니다"),
        ("older version", "예전 버전 백그라운드 프로그램이 실행 중입니다. 'savesh shutdown' 후 다시 실행하세요"),
    ];
    MAP.iter()
        .find(|(en, _)| msg.contains(en))
        .map(|(_, ko)| ko.to_string())
        .unwrap_or_else(|| msg.to_string())
}

/// Waits (max 2 s) until an ended session is gone from the list; the daemon
/// drops it only after its shell has exited.
async fn wait_gone(id: u32) -> Result<()> {
    for _ in 0..40 {
        match client::request(&Request::List).await? {
            Some(Reply::Sessions { items }) if items.iter().any(|s| s.id == id) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await
            }
            _ => break,
        }
    }
    Ok(())
}

// 2026-12-10: three password tries per action; the daemon adds a delay after each miss
const PASSWORD_TRIES: usize = 3;

/// Sends a request that may meet a locked session, asking for the password when
/// the daemon says so. Returns the final reply and the password that was accepted.
async fn with_password(make: impl Fn(Option<Secret>) -> Request) -> Result<(Option<Reply>, Option<Secret>)> {
    let mut password = None;
    let mut tries = 0;
    loop {
        match client::request(&make(password.clone())).await? {
            Some(Reply::Locked { id, name, wrong }) => {
                if wrong {
                    if tries >= PASSWORD_TRIES {
                        return Ok((Some(Reply::Error { message: "wrong password".into() }), None));
                    }
                    say(&localize("wrong password"));
                }
                match client::read_line(&tr!(format!("Password for session {id} ({name}): "), format!("세션 {id} ({name}) 비밀번호: ")), true, "")? {
                    Some(p) => password = Some(p),
                    None => return Ok((Some(Reply::Error { message: "cancelled".into() }), None)),
                }
                tries += 1;
            }
            other => return Ok((other, password)),
        }
    }
}

/// Attaches, asking for the password when the session is locked.
async fn attach(target: String) -> Result<Outcome> {
    let mut password = None;
    let mut tries = 0;
    loop {
        let req = Request::Attach { target: target.clone(), size: client::console_size(), password: password.clone() };
        match client::interactive(req).await? {
            Outcome::Locked { id, name, wrong } => {
                if wrong {
                    if tries >= PASSWORD_TRIES {
                        bail!("wrong password");
                    }
                    say(&localize("wrong password"));
                }
                match client::read_line(&tr!(format!("Password for session {id} ({name}): "), format!("세션 {id} ({name}) 비밀번호: ")), true, "")? {
                    Some(p) => password = Some(p),
                    None => return Ok(Outcome::Detached),
                }
                tries += 1;
            }
            other => return Ok(other),
        }
    }
}

/// Sets a password on a session, or changes it (the current one is checked first).
async fn lock(target: String) -> Result<Reply> {
    let (reply, current) = with_password(|password| Request::Check { target: target.clone(), password }).await?;
    match reply {
        Some(Reply::Ok { .. }) => {}
        Some(r) => return Ok(r),
        None => bail!("no sessions running"),
    }
    let Some(new) = client::read_line(tr!("New password: ", "새 비밀번호: "), true, "")? else {
        return Ok(Reply::Error { message: "cancelled".into() });
    };
    if new.is_empty() {
        return Ok(Reply::Error { message: "password cannot be empty; nothing changed".into() });
    }
    let Some(again) = client::read_line(tr!("Repeat new password: ", "새 비밀번호 확인: "), true, "")? else {
        return Ok(Reply::Error { message: "cancelled".into() });
    };
    if again != new {
        return Ok(Reply::Error { message: "passwords do not match; nothing changed".into() });
    }
    match client::request(&Request::Lock { target, password: current, new }).await? {
        Some(r) => Ok(r),
        None => bail!("no sessions running"),
    }
}

fn target_or_current(target: Option<String>) -> Result<String> {
    target
        .or_else(|| std::env::var("SAVESHELL_SESSION").ok())
        .ok_or_else(|| anyhow!("not inside a savesh session; give a session id or name (see: savesh ls)"))
}

/// Asks for the address of a telnet, SSH or serial session, checked before it is sent.
fn ask_target(kind: &str, current: &str) -> Result<Option<String>> {
    let hint = match kind {
        "ssh" => tr!("user@host or user@host:port", "사용자@주소 또는 사용자@주소:포트").to_string(),
        "telnet" => tr!("host or host:port (port 23 if left out)", "주소 또는 주소:포트 (포트 생략 시 23)").to_string(),
        _ => {
            let ports = connect::serial_ports();
            let found = if ports.is_empty() { tr!("none found", "찾은 포트 없음").to_string() } else { ports.join(", ") };
            format!("{} ({}: {found})", tr!("COMn or COMn:baud, 9600 if left out", "COM번호 또는 COM번호:속도, 생략 시 9600"), tr!("ports", "포트"))
        }
    };
    say(&format!("{} {hint}", tr!("Address:", "주소 형식:")));
    loop {
        let Some(raw) = client::read_line(tr!("> ", "> "), false, current)? else {
            return Ok(None);
        };
        match connect::parse(kind, &raw) {
            Ok(t) => return Ok(Some(t.display(kind))),
            Err(e) => say(&format!("savesh: {e:#}")),
        }
    }
}

/// Replaces a daemon that stopped answering; its sessions come back from their
/// save files.
async fn recover() -> Result<()> {
    static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 2 {
        bail!(tr!(
            "the background program keeps failing; see %LOCALAPPDATA%\\SaveShell\\daemon.log",
            "백그라운드 프로그램이 계속 실패합니다. %LOCALAPPDATA%\\SaveShell\\daemon.log 를 확인하세요"
        ));
    }
    say(tr!(
        "The background program stopped answering; restarting it. Sessions come back as last saved.",
        "백그라운드 프로그램이 응답하지 않아 다시 시작합니다. 세션은 마지막으로 저장된 상태로 돌아옵니다."
    ));
    client::restart_daemon().await?;
    say(tr!("Restarted.", "다시 시작했습니다."));
    Ok(())
}

/// Offers to replace a running daemon that speaks an older protocol; such a
/// daemon would silently ignore what it does not know, such as connection sessions.
async fn check_daemon() -> Result<()> {
    if client::connect(false).await?.is_none() {
        return Ok(());
    }
    // 2026-12-10: A daemon without Version support also predates saving on shutdown.
    let saves = match client::request(&Request::Version).await {
        Ok(Some(Reply::Version { protocol, .. })) if protocol >= PROTOCOL => return Ok(()),
        Ok(None) => return Ok(()),
        Ok(Some(Reply::Version { .. })) => true,
        Err(e) if client::is_hung(&e) => return Err(e),
        _ => false,
    };
    if saves {
        // 2026-12-10: Its sessions are saved on shutdown, so it is replaced without asking.
        say(tr!(
            "Updating the background program to this version; sessions are saved and come back.",
            "백그라운드 프로그램을 새 버전으로 바꿉니다. 세션은 저장되어 다시 나옵니다."
        ));
    } else {
        say(tr!(
            "The background program running now is an older version that cannot save sessions; replacing it closes them.",
            "지금 실행 중인 백그라운드 프로그램은 세션을 저장하지 못하는 예전 버전입니다. 바꾸면 실행 중인 세션이 닫힙니다."
        ));
        let Some(answer) = client::read_line(tr!("Replace it now? (y/n) ", "지금 새 버전으로 바꿀까요? (y/n) "), false, "")? else {
            return Ok(());
        };
        if !answer.trim().eq_ignore_ascii_case("y") {
            return Ok(());
        }
    }
    let asked = tokio::time::timeout(std::time::Duration::from_secs(20), client::request(&Request::Shutdown)).await;
    if let Ok(Ok(Some(Reply::Error { message }))) = &asked {
        say(&format!("savesh: {message}"));
    }
    let mut gone = false;
    for _ in 0..50 {
        if matches!(client::connect(false).await, Ok(None)) {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // 2026-12-10: a daemon that fails while saving does not stop by itself
    if gone {
        client::connect(true).await?;
    } else {
        client::restart_daemon().await?;
    }
    say(tr!("Replaced with the new version.", "새 버전으로 바꿨습니다."));
    Ok(())
}

async fn new_session(name: Option<String>, shell: Option<&str>, connect: Option<Connect>) -> Result<Outcome> {
    let (shell, args) = resolve_shell(shell);
    let req = Request::New {
        name,
        shell,
        args,
        cwd: std::env::current_dir()?.to_string_lossy().into_owned(),
        env: std::env::vars().collect(),
        size: client::console_size(),
        connect,
    };
    client::interactive(req).await
}

fn refuse_nesting() -> Result<()> {
    if let Ok(id) = std::env::var("SAVESHELL_SESSION") {
        bail!("already inside savesh session {id}; run savesh or press Ctrl+] to go back to the session list");
    }
    Ok(())
}

fn print_reply(r: Option<Reply>) -> Result<()> {
    match r {
        None => bail!("no sessions running"),
        Some(Reply::Ok { message }) => {
            println!("{message}");
            Ok(())
        }
        Some(Reply::Error { message }) => bail!(message),
        Some(_) => bail!("unexpected answer from the daemon"),
    }
}

fn print_sessions(items: &[SessionInfo]) {
    let (header, rows) = session_rows(items);
    println!("{header}");
    for r in rows {
        println!("{r}");
    }
}

/// Header and one aligned line per session, shared by `ls` and the start-up picker.
fn session_rows(items: &[protocol::SessionInfo]) -> (String, Vec<String>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let name_label = tr!("NAME", "이름");
    let width = items.iter().map(|s| display_width(&s.name)).max().unwrap_or(0).max(display_width(name_label)).clamp(4, 40);
    // 2026-12-10: every column is padded by display width, since Hangul labels
    // and values take two terminal columns per character
    let line = |cols: [&str; 7]| -> String {
        format!(
            "{} {} {} {} {} {} {}",
            pad(cols[0], 4),
            pad(cols[1], width),
            pad(cols[2], 7),
            pad(cols[3], 12),
            pad(cols[4], 9),
            pad(cols[5], 10),
            cols[6]
        )
    };
    let header = line([
        "ID",
        name_label,
        tr!("LOCK", "잠금"),
        tr!("SHELL", "셸"),
        tr!("ATTACHED", "연결됨"),
        tr!("STARTED", "시작"),
        tr!("FOLDER", "폴더"),
    ]);
    let mut rows = Vec::with_capacity(items.len());
    for s in items {
        let shell = PathBuf::from(&s.shell)
            .file_stem()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_else(|| s.shell.clone());
        let id = s.id.to_string();
        let started = ago(now.saturating_sub(s.created_unix));
        rows.push(line([
            &id,
            &s.name,
            if s.locked { tr!("locked", "잠김") } else { "-" },
            &shell,
            if s.stopped {
                tr!("saved", "저장됨")
            } else if s.clients > 0 {
                tr!("yes", "예")
            } else {
                tr!("no", "아니오")
            },
            &started,
            if s.locked { "-" } else { &s.cwd },
        ]));
    }
    (header, rows)
}

/// Terminal column width: East Asian wide characters (Hangul, CJK, full-width forms) take two columns.
pub fn display_width(s: &str) -> usize {
    s.chars().map(|c| if is_wide(c) { 2 } else { 1 }).sum()
}

pub fn is_wide(c: char) -> bool {
    matches!(c as u32,
        0x1100..=0x115F | 0x2E80..=0xA4CF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF | 0xFE30..=0xFE4F
        | 0xFF00..=0xFF60 | 0xFFE0..=0xFFE6)
}

fn pad(s: &str, width: usize) -> String {
    format!("{s}{}", " ".repeat(width.saturating_sub(display_width(s))))
}

fn ago(secs: u64) -> String {
    let (n, en, ko) = match secs {
        0..=59 => (secs, "s ago", "초 전"),
        60..=3599 => (secs / 60, "m ago", "분 전"),
        3600..=86399 => (secs / 3600, "h ago", "시간 전"),
        _ => (secs / 86400, "d ago", "일 전"),
    };
    format!("{n}{}", tr!(en, ko))
}

fn resolve_shell(choice: Option<&str>) -> (String, Vec<String>) {
    let ps_args = || vec!["-NoLogo".to_string()];
    let Some(raw) = choice else {
        return match which("pwsh.exe") {
            Some(p) => (p, ps_args()),
            None => (which("powershell.exe").unwrap_or_else(|| "powershell.exe".into()), ps_args()),
        };
    };
    match raw.to_ascii_lowercase().as_str() {
        "cmd" | "cmd.exe" => (std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".into()), vec![]),
        "pwsh" | "pwsh.exe" => (which("pwsh.exe").unwrap_or_else(|| "pwsh.exe".into()), ps_args()),
        "powershell" | "powershell.exe" => {
            (which("powershell.exe").unwrap_or_else(|| "powershell.exe".into()), ps_args())
        }
        _ => (which(raw).unwrap_or_else(|| raw.to_string()), vec![]),
    }
}

fn which(name: &str) -> Option<String> {
    let p = PathBuf::from(name);
    if p.is_absolute() {
        return p.is_file().then(|| name.to_string());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|c| c.is_file())
        .map(|c| c.to_string_lossy().into_owned())
}
