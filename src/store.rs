// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

//! Session save files, so sessions come back after a reboot.
//!
//! One JSON file per session under `%LOCALAPPDATA%\SaveShell\sessions`.
//! The header (id, name, shell, password hash) is plain; the payload (folder,
//! screen, command history) is encrypted:
//! - locked session: ChaCha20-Poly1305 with a key derived from the session
//!   password (Argon2id), so other people on the same Windows account cannot
//!   read it;
//! - unlocked session: Windows DPAPI for the current user, so the file is
//!   useless when copied to another account or machine.

use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use password_hash::rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

const VERSION: u32 = 1;

#[derive(Clone, Serialize, Deserialize)]
pub struct Header {
    pub version: u32,
    pub id: u32,
    pub name: String,
    pub shell: String,
    pub args: Vec<String>,
    pub created_unix: u64,
    pub saved_unix: u64,
    /// Argon2 PHC hash of the session password; `None` when not locked.
    pub lock_hash: Option<String>,
    /// Salt for the payload key of a locked session (base64).
    pub key_salt: Option<String>,
    /// Folder (or address) shown in the list; only kept for unlocked sessions.
    pub cwd: Option<String>,
    /// "ssh", "telnet" or "serial" for a connection session.
    #[serde(default)]
    pub connect: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct File {
    #[serde(flatten)]
    header: Header,
    /// "pw" (password key) or "dpapi".
    cipher: String,
    nonce: String,
    data: String,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Payload {
    pub cwd: String,
    /// Terminal bytes that redraw the saved scrollback and screen.
    pub screen: String,
    pub history: Vec<String>,
    /// Address of a connection session.
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub favorites: Vec<crate::protocol::Favorite>,
}

impl Payload {
    pub fn new(
        cwd: String,
        screen: &[u8],
        history: Vec<String>,
        target: Option<String>,
        favorites: Vec<crate::protocol::Favorite>,
    ) -> Self {
        Self { cwd, screen: B64.encode(screen), history, target, favorites }
    }

    pub fn screen_bytes(&self) -> Vec<u8> {
        B64.decode(&self.screen).unwrap_or_default()
    }
}

fn dir() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or_else(|| anyhow!("LOCALAPPDATA is not set"))?;
    Ok(PathBuf::from(base).join("SaveShell").join("sessions"))
}

fn path(id: u32) -> Result<PathBuf> {
    Ok(dir()?.join(format!("{id}.json")))
}

pub fn new_salt() -> String {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    B64.encode(salt)
}

/// Payload key of a locked session.
pub fn derive_key(password: &str, salt_b64: &str) -> Result<Key> {
    let salt = B64.decode(salt_b64).context("bad key salt")?;
    let mut key = Zeroizing::new([0u8; 32]);
    argon2::Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|e| anyhow!("cannot derive key: {e}"))?;
    Ok(key)
}

/// Writes the save file; `key` must be given exactly when the header is locked.
pub fn save(header: &Header, payload: &Payload, key: Option<&Key>) -> Result<()> {
    let plain = Zeroizing::new(serde_json::to_vec(payload)?);
    let (cipher, nonce, data) = match key {
        Some(k) => {
            let mut nonce = [0u8; 12];
            OsRng.fill_bytes(&mut nonce);
            let c = ChaCha20Poly1305::new(k.as_ref().into())
                .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
                .map_err(|_| anyhow!("encryption failed"))?;
            ("pw", B64.encode(nonce), B64.encode(c))
        }
        None => ("dpapi", String::new(), B64.encode(dpapi::protect(&plain)?)),
    };
    let file = File { header: header.clone(), cipher: cipher.into(), nonce, data };
    let dir = dir()?;
    std::fs::create_dir_all(&dir)?;
    // 2026-12-10: write to a temporary file and rename, so a crash or power cut
    // during the write never leaves a half-written save file
    let tmp = dir.join(format!("{}.json.tmp", header.id));
    std::fs::write(&tmp, serde_json::to_vec(&file)?)?;
    std::fs::rename(&tmp, path(header.id)?)?;
    Ok(())
}

/// Reads every save file header; unreadable files are skipped.
fn base_dir() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or_else(|| anyhow!("LOCALAPPDATA is not set"))?;
    Ok(PathBuf::from(base).join("SaveShell"))
}

pub fn write_daemon_pid(pid: u32) -> Result<()> {
    let dir = base_dir()?;
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join(pid_file()), pid.to_string())?;
    Ok(())
}

pub fn read_daemon_pid() -> Option<u32> {
    std::fs::read_to_string(base_dir().ok()?.join(pid_file())).ok()?.trim().parse().ok()
}

/// One file per pipe name, as each pipe has its own daemon.
fn pid_file() -> String {
    let pipe = crate::protocol::pipe_name();
    format!("{}.pid", pipe.rsplit('\\').next().unwrap_or("saveshell"))
}

/// Appends a line to daemon.log, kept under 1 MiB by starting over.
pub fn log(line: &str) {
    let Ok(dir) = base_dir() else { return };
    let path = dir.join("daemon.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1 << 20) {
        let _ = std::fs::remove_file(&path);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let _ = writeln!(f, "{secs} {line}");
    }
}

/// True when at least one session is kept in a save file.
pub fn any_saved() -> bool {
    let Ok(dir) = dir() else { return false };
    let Ok(entries) = std::fs::read_dir(dir) else { return false };
    entries.flatten().any(|e| e.path().extension().is_some_and(|x| x == "json"))
}

pub fn load_all() -> Vec<Header> {
    let Ok(dir) = dir() else { return Vec::new() };
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<Header> = entries
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| std::fs::read(e.path()).ok())
        .filter_map(|b| serde_json::from_slice::<File>(&b).ok())
        .map(|f| f.header)
        .filter(|h| h.version == VERSION)
        .collect();
    v.sort_by_key(|h| h.id);
    v
}

/// Decrypts the payload of a saved session.
pub fn open(id: u32, key: Option<&Key>) -> Result<Payload> {
    let file: File = serde_json::from_slice(&std::fs::read(path(id)?)?)?;
    let data = B64.decode(&file.data).context("bad save file")?;
    let plain = Zeroizing::new(match (file.cipher.as_str(), key) {
        ("pw", Some(k)) => {
            let nonce = B64.decode(&file.nonce).context("bad save file")?;
            if nonce.len() != 12 {
                bail!("bad save file");
            }
            ChaCha20Poly1305::new(k.as_ref().into())
                .decrypt(Nonce::from_slice(&nonce), data.as_slice())
                .map_err(|_| anyhow!("cannot decrypt the saved session"))?
        }
        ("pw", None) => bail!("the saved session is locked"),
        ("dpapi", _) => dpapi::unprotect(&data)?,
        _ => bail!("unknown save file format"),
    });
    Ok(serde_json::from_slice(&plain)?)
}

/// Rewrites only the header (rename), keeping the encrypted payload.
pub fn update_header(header: &Header) -> Result<()> {
    let p = path(header.id)?;
    let mut file: File = serde_json::from_slice(&std::fs::read(&p)?)?;
    file.header = header.clone();
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(&file)?)?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}

pub fn remove(id: u32) {
    if let Ok(p) = path(id) {
        let _ = std::fs::remove_file(p);
    }
}

mod dpapi {
    use anyhow::{bail, Result};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
    }

    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        // 2026-12-10: SAFETY: the API returned a buffer of cbData bytes allocated with LocalAlloc.
        unsafe {
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
            LocalFree(out.pbData as _);
            v
        }
    }

    pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        let ok = unsafe {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            bail!("DPAPI encryption failed: {}", std::io::Error::last_os_error());
        }
        Ok(take(out))
    }

    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        let ok = unsafe {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            bail!("DPAPI decryption failed: {}", std::io::Error::last_os_error());
        }
        Ok(take(out))
    }
}
