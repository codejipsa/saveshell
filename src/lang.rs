// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

//! Language of the interactive screens (session list, prompts, help).
//! Command-line output stays English.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static KOREAN: AtomicBool = AtomicBool::new(false);

/// Picks the English or Korean text for the current language.
macro_rules! tr {
    ($en:expr, $ko:expr) => {
        if $crate::lang::korean() { $ko } else { $en }
    };
}
pub(crate) use tr;

pub fn korean() -> bool {
    KOREAN.load(Ordering::Relaxed)
}

fn file() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(PathBuf::from(base).join("SaveShell").join("lang"))
}

/// Loads the saved choice; without one, follows the Windows display language.
pub fn load() {
    let ko = match file().and_then(|f| std::fs::read_to_string(f).ok()) {
        Some(s) => s.trim() == "ko",
        None => windows_is_korean(),
    };
    KOREAN.store(ko, Ordering::Relaxed);
}

/// 2026-12-10: the low 10 bits of a LANGID are the primary language; 0x12 is Korean.
fn windows_is_korean() -> bool {
    // 2026-12-10: SAFETY: takes no arguments and only reads the user's UI language setting.
    let id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
    id & 0x3ff == 0x12
}

/// Switches between English and Korean and remembers the choice.
pub fn toggle() {
    let ko = !korean();
    KOREAN.store(ko, Ordering::Relaxed);
    if let Some(f) = file() {
        if let Some(dir) = f.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(f, if ko { "ko" } else { "en" });
    }
}
