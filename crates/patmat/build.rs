//! Build script compiling the small macOS Objective-C bridge for `LocalAuthentication` (Q21)
//! and `Security.framework` code-signature/origin validation (Q22) with zero extra Cargo deps.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/macos_auth.m");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let obj_path = out_dir.join("macos_auth.o");
    let lib_path = out_dir.join("libpatmat_macos_auth.a");

    let clang_status = Command::new("/usr/bin/clang")
        .args([
            "-c",
            "-fobjc-arc",
            "-fPIC",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "src/macos_auth.m",
            "-o",
        ])
        .arg(&obj_path)
        .status()
        .expect("failed to invoke /usr/bin/clang to compile src/macos_auth.m");
    assert!(
        clang_status.success(),
        "clang failed to compile src/macos_auth.m (status: {clang_status})"
    );

    let ar_status = Command::new("/usr/bin/ar")
        .args(["rcs"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to invoke /usr/bin/ar for libpatmat_macos_auth.a");
    assert!(
        ar_status.success(),
        "ar failed to archive libpatmat_macos_auth.a (status: {ar_status})"
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=patmat_macos_auth");
    println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    println!("cargo:rustc-link-lib=framework=Security");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}
