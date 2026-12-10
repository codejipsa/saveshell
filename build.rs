// Copyright 2026 코드집사 (codejipsa)
// https://github.com/codejipsa/saveshell
// SPDX-License-Identifier: Apache-2.0

fn main() {
    println!("cargo:rerun-if-changed=assets/saveshell.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/saveshell.ico");
    res.set("FileDescription", "SaveShell");
    res.set("ProductName", "SaveShell");
    res.set("LegalCopyright", "Copyright 2026 codejipsa. Apache-2.0");
    // 2026-12-09: portable Build Tools are not registered, so rc.exe is not found
    // through the registry; use the SDK folder from the environment when present
    if let (Ok(dir), Ok(ver)) = (std::env::var("WindowsSDKDir"), std::env::var("WindowsSDKVersion")) {
        let bin = std::path::Path::new(&dir).join("bin").join(ver.trim_end_matches('\\')).join("x64");
        if bin.join("rc.exe").is_file() {
            res.set_toolkit_path(&bin.to_string_lossy());
        }
    }
    if let Err(e) = res.compile() {
        println!("cargo:warning=icon not embedded: {e}");
    }
}
