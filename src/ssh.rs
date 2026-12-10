// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

//! Built-in SSH client, so an SSH session needs nothing installed on Windows.
//!
//! Every key exchange, cipher and host key type the library implements is
//! offered, modern ones first and legacy ones (SHA-1, CBC, 3DES, DSA) last,
//! because older network equipment only speaks those. Host keys are checked
//! against `%LOCALAPPDATA%\SaveShell\known_hosts`; a new key is shown and
//! confirmed before any credential is sent, a changed key is refused.

use std::borrow::Cow;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{cipher, kex, mac, ChannelMsg, MethodKind};

use crate::connect::{out, read_line, say, Target};
use crate::lang::tr;

struct Handler {
    seen: Arc<Mutex<Option<PublicKey>>>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    // 2026-12-10: The key is only recorded here; it is checked against known_hosts right after
    // the handshake and before authentication, where the user can be asked.
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
            *self.seen.lock().unwrap() = Some(key.clone());
        }
        Ok(true)
    }
}

fn preferred() -> russh::Preferred {
    russh::Preferred {
        kex: Cow::Owned(vec![
            kex::MLKEM768X25519_SHA256,
            kex::SNTRUP761X25519_SHA512,
            kex::SNTRUP761X25519_SHA512_OPENSSH,
            kex::CURVE25519,
            kex::CURVE25519_PRE_RFC_8731,
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
            kex::DH_GEX_SHA256,
            kex::DH_G18_SHA512,
            kex::DH_G17_SHA512,
            kex::DH_G16_SHA512,
            kex::DH_G15_SHA512,
            kex::DH_G14_SHA256,
            kex::DH_G14_SHA1,
            kex::DH_GEX_SHA1,
            kex::DH_G1_SHA1,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]),
        key: Cow::Owned(vec![
            Algorithm::Ed25519,
            Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
            Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 },
            Algorithm::Ecdsa { curve: EcdsaCurve::NistP521 },
            Algorithm::Rsa { hash: Some(HashAlg::Sha512) },
            Algorithm::Rsa { hash: Some(HashAlg::Sha256) },
            Algorithm::Rsa { hash: None },
            Algorithm::Dsa,
        ]),
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Owned(vec![
            cipher::CHACHA20_POLY1305,
            cipher::AES_256_GCM,
            cipher::AES_128_GCM,
            cipher::AES_256_CTR,
            cipher::AES_192_CTR,
            cipher::AES_128_CTR,
            cipher::AES_256_CBC,
            cipher::AES_192_CBC,
            cipher::AES_128_CBC,
            cipher::TRIPLE_DES_CBC,
        ]),
        mac: Cow::Owned(vec![
            mac::HMAC_SHA512_ETM,
            mac::HMAC_SHA256_ETM,
            mac::HMAC_SHA512,
            mac::HMAC_SHA256,
            mac::HMAC_SHA1_ETM,
            mac::HMAC_SHA1,
        ]),
        compression: russh::Preferred::DEFAULT.compression,
    }
}

/// Connects, logs in and relays the console until the shell or the link ends.
pub fn run(t: &Target, rx: &mpsc::Receiver<Vec<u8>>) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(session(t, rx))
}

async fn session(t: &Target, rx: &mpsc::Receiver<Vec<u8>>) -> Result<()> {
    let config = Arc::new(client::Config {
        preferred: preferred(),
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 4,
        ..Default::default()
    });
    let seen = Arc::new(Mutex::new(None));
    let handler = Handler { seen: seen.clone() };
    let addr = (t.host.as_str(), t.port as u16);
    let mut handle = tokio::time::timeout(Duration::from_secs(15), client::connect(config, addr, handler))
        .await
        .map_err(|_| anyhow!("timed out connecting to {}:{}", t.host, t.port))?
        .with_context(|| format!("cannot connect to {}:{}", t.host, t.port))?;

    let key = seen.lock().unwrap().take().ok_or_else(|| anyhow!("the server sent no host key"))?;
    check_host_key(t, &key, rx)?;

    let user = match &t.user {
        Some(u) => u.clone(),
        None => match read_line(rx, tr!("login as: ", "사용자 이름: "), true)? {
            Some(u) if !u.trim().is_empty() => u.trim().to_string(),
            _ => bail!("no user name"),
        },
    };
    authenticate(&mut handle, &user, t, rx).await?;

    let ch = handle.channel_open_session().await?;
    let size = crate::client::console_size();
    ch.request_pty(false, "xterm-256color", size.cols as u32, size.rows as u32, 0, 0, &[]).await?;
    ch.request_shell(false).await?;
    let (mut read, write) = ch.split();

    let mut last = size;
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    let mut since_resize = 0u32;
    loop {
        tokio::select! {
            msg = read.wait() => match msg {
                Some(ChannelMsg::Data { data }) => out(&data),
                Some(ChannelMsg::ExtendedData { data, .. }) => out(&data),
                Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            },
            _ = tick.tick() => {
                while let Ok(keys) = rx.try_recv() {
                    write.data_bytes(keys).await.map_err(|e| anyhow!("{e}"))?;
                }
                since_resize += 1;
                if since_resize >= 25 {
                    since_resize = 0;
                    let now = crate::client::console_size();
                    if now.cols != last.cols || now.rows != last.rows {
                        last = now;
                        let _ = write.window_change(now.cols as u32, now.rows as u32, 0, 0).await;
                    }
                }
            }
        }
    }
    let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "").await;
    Ok(())
}

fn known_hosts_file() -> Result<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or_else(|| anyhow!("LOCALAPPDATA is not set"))?;
    Ok(std::path::PathBuf::from(base).join("SaveShell").join("known_hosts"))
}

/// Lines are `host:port algorithm base64-key`, the OpenSSH public key format after the host.
fn check_host_key(t: &Target, key: &PublicKey, rx: &mpsc::Receiver<Vec<u8>>) -> Result<()> {
    let host = format!("{}:{}", t.host, t.port);
    let line = key.to_openssh().map_err(|e| anyhow!("{e}"))?;
    let key_text: String = line.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    let file = known_hosts_file()?;
    let known = std::fs::read_to_string(&file).unwrap_or_default();
    let mut same_algo_other_key = false;
    for l in known.lines() {
        let mut parts = l.splitn(2, ' ');
        if parts.next() != Some(host.as_str()) {
            continue;
        }
        let stored = parts.next().unwrap_or("").trim();
        if stored == key_text {
            return Ok(());
        }
        if stored.split_whitespace().next() == key_text.split_whitespace().next() {
            same_algo_other_key = true;
        }
    }
    let fp = key.fingerprint(HashAlg::Sha256);
    if same_algo_other_key {
        say(&format!("\x1b[7m {} \x1b[0m", tr!("WARNING: the host key has CHANGED", "경고: 호스트 키가 바뀌었습니다")));
        say(&format!("  {host}  {fp}"));
        bail!(tr!(
            "refused; if the device was replaced, delete its line from %LOCALAPPDATA%\\SaveShell\\known_hosts",
            "접속을 거부했습니다. 장비를 교체했다면 %LOCALAPPDATA%\\SaveShell\\known_hosts 에서 해당 줄을 지우세요"
        ));
    }
    say(&format!("{} {host}", tr!("First connection to", "처음 접속하는 장비:")));
    say(&format!("  {} {fp}", key.algorithm()));
    let answer = read_line(rx, tr!("Trust this host key? (yes/no): ", "이 호스트 키를 신뢰할까요? (yes/no): "), true)?;
    match answer.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        Some(a) if a == "yes" || a == "y" => {
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&file)?;
            use std::io::Write;
            writeln!(f, "{host} {key_text}")?;
            Ok(())
        }
        _ => bail!(tr!("host key not trusted", "호스트 키를 신뢰하지 않아 접속하지 않았습니다")),
    }
}

/// Tries the user's key files, then keyboard-interactive, then password, as the
/// server allows.
async fn authenticate(h: &mut client::Handle<Handler>, user: &str, t: &Target, rx: &mpsc::Receiver<Vec<u8>>) -> Result<()> {
    let methods = match h.authenticate_none(user).await? {
        AuthResult::Success => return Ok(()),
        AuthResult::Failure { remaining_methods, .. } => remaining_methods.to_vec(),
    };

    if methods.contains(&MethodKind::PublicKey) {
        let rsa_hash = h.best_supported_rsa_hash().await.ok().flatten().flatten();
        for key in user_keys(rx) {
            let k = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
            if let Ok(AuthResult::Success) = h.authenticate_publickey(user, k).await {
                return Ok(());
            }
        }
    }

    if methods.contains(&MethodKind::KeyboardInteractive) {
        let mut resp = h.authenticate_keyboard_interactive_start(user, None).await?;
        let mut rounds = 0;
        loop {
            match resp {
                KeyboardInteractiveAuthResponse::Success => return Ok(()),
                KeyboardInteractiveAuthResponse::Failure { .. } => break,
                KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts } => {
                    rounds += 1;
                    if rounds > 6 {
                        break;
                    }
                    if !name.is_empty() {
                        say(&name);
                    }
                    if !instructions.is_empty() {
                        say(&instructions);
                    }
                    let mut answers = Vec::with_capacity(prompts.len());
                    for p in &prompts {
                        match read_line(rx, &p.prompt, p.echo)? {
                            Some(a) => answers.push(a.to_string()),
                            None => bail!("cancelled"),
                        }
                    }
                    resp = h.authenticate_keyboard_interactive_respond(answers).await?;
                }
            }
        }
    }

    if methods.contains(&MethodKind::Password) {
        for _ in 0..3 {
            let prompt = format!("{user}@{}'s password: ", t.host);
            let Some(pw) = read_line(rx, &prompt, false)? else { bail!("cancelled") };
            if h.authenticate_password(user, pw.as_str()).await?.success() {
                return Ok(());
            }
            say(tr!("Permission denied, please try again.", "로그인 실패. 다시 입력하세요."));
        }
    }
    bail!("authentication failed")
}

/// Private keys from %USERPROFILE%\.ssh, asking for the passphrase of an encrypted one.
fn user_keys(rx: &mpsc::Receiver<Vec<u8>>) -> Vec<russh::keys::PrivateKey> {
    let Some(home) = std::env::var_os("USERPROFILE") else { return Vec::new() };
    let dir = std::path::PathBuf::from(home).join(".ssh");
    let mut keys = Vec::new();
    for name in ["id_ed25519", "id_ecdsa", "id_rsa", "id_dsa"] {
        let path = dir.join(name);
        if !path.is_file() {
            continue;
        }
        match russh::keys::load_secret_key(&path, None) {
            Ok(k) => keys.push(k),
            Err(_) => {
                let prompt = format!("{} {}: ", tr!("Passphrase for", "키 암호:"), path.display());
                if let Ok(Some(pass)) = read_line(rx, &prompt, false) {
                    if let Ok(k) = russh::keys::load_secret_key(&path, Some(pass.as_str())) {
                        keys.push(k);
                    }
                }
            }
        }
    }
    keys
}
