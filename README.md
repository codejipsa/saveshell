# SaveShell

**tmux for Windows, with SSH, telnet and serial built in.** One exe, no WSL, no install.

English | [한국어](README.ko.md)

Keep Windows terminal sessions alive after the window closes, and pick up where you left off, even after a reboot.

One `savesh.exe`, nothing to install. It runs on a fresh Windows 10 (1809 or later) or Windows 11.

## Why

- Closing a terminal window kills the shell and whatever was running in it.
- After a reboot, the folder, the screen and the command history of each window are gone.
- On a PC shared by several people, everyone's terminals end up mixed together.

SaveShell keeps each shell in a background process, so a window is only a view of it. Close the window and the session keeps running; open SaveShell again and pick it from the list.

## Features

- **Sessions survive the window.** PowerShell (pwsh when installed, otherwise Windows PowerShell) and cmd run under a ConPTY owned by a background daemon.
- **Sessions survive a reboot.** Every session is saved every few seconds and on logoff or shutdown: folder, screen, scrollback and PowerShell history. Saved sessions come back in the list and start again in the same folder with the same screen.
- **Built-in SSH, telnet and serial console.** No OpenSSH or PuTTY needed. Every key exchange, cipher and host key type is offered, including the legacy ones (SHA-1, CBC, 3DES, DSA) that older network equipment still uses. When the link drops, press Enter to reconnect or `e` to change the address.
- **Favorite commands per session.** Ctrl+G opens a numbered list. Pick one and it is put on the prompt, not run, so you can edit it before pressing Enter.
- **Password lock per session.** A locked session cannot be opened, ended or read without its password, even by other people on the same Windows account.
- **Drag and drop to cd.** Drop a folder or a file from Explorer on an empty prompt and the shell moves there.
- **English and Korean screens.** The first start follows the Windows display language; press `t` in the list to switch.

## Usage

Run `savesh` (or double-click `savesh.exe`). A session list appears.

```
In the session list
  Up/Down, j/k, 1-9   move
  Enter               open the session (or start one on "+ New session")
  n                   new session (PowerShell, cmd, SSH, telnet, serial)
  p / c               new PowerShell / cmd session
  F2 or r             rename
  e                   change the address of an SSH, telnet or serial session
  l / u               lock with a password / remove the password
  Del or -            end the session
  t                   switch language
  q or Ctrl+C         quit (sessions keep running)

Inside a session
  Ctrl+]              back to the session list
  Ctrl+G              favorite commands of this session
  closing the window  the session keeps running
```

Commands:

| Command | Action |
|---|---|
| `savesh` | session list |
| `savesh new [name]` | start a session without the list |
| `savesh ls` | list sessions |
| `savesh attach <id\|name>` | open a session |
| `savesh end <id\|name>` | end a session |
| `savesh name <id\|name> "new name"` | rename |
| `savesh lock [id\|name]` / `savesh unlock [id\|name]` | set or remove a password |
| `savesh shutdown` | save every session and stop the background daemon |

Inside a session, `savesh` with no target acts on the current session, e.g. `savesh name "web server"`.

SSH address formats: `user@host`, `user@host:port`, `host` (the user name is asked). For telnet, `host:port` or `host@port`; for serial, `COM3` or `COM3:115200`.

## Security

- Save files are under `%LOCALAPPDATA%\SaveShell`.
  - Unlocked session: encrypted with Windows DPAPI for the current user, so the file is useless on another account or machine.
  - Locked session: ChaCha20-Poly1305 with a key derived from the session password (Argon2id).
- The daemon's named pipe is limited to the current user's SID.
- Lines typed with a leading space are not kept in the history.
- SSH host keys are kept in `%LOCALAPPDATA%\SaveShell\known_hosts`. A new key is shown and must be confirmed before any credential is sent; a changed key is refused.
- No network traffic other than the SSH and telnet connections you open.

## Build

Requires Rust (stable, `x86_64-pc-windows-msvc`) and the Visual Studio Build Tools.

```
cargo build --release
```

The result is `target\release\savesh.exe`. The C runtime is linked statically, so the exe runs without the Visual C++ Redistributable.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright 2026 코드집사 (codejipsa)
