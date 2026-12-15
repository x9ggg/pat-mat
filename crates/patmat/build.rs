//! Build script compiling the small macOS Objective-C bridge for `LocalAuthentication` (Q21)
//! and `Security.framework` code-signature/origin validation (Q22) with zero extra Cargo deps.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git_stdout(manifest_dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(manifest_dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn emit_build_revision() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));

    // Emit rerun-if-changed on git HEAD / active ref / packed-refs when inside a git checkout
    // (supports both normal repositories and linked git worktrees).
    if let Some(head_rel) = git_stdout(&manifest_dir, &["rev-parse", "--git-path", "HEAD"]) {
        let head_path = manifest_dir.join(&head_rel);
        if head_path.exists() {
            println!("cargo:rerun-if-changed={}", head_path.display());
            if let Ok(head_contents) = fs::read_to_string(&head_path) {
                if let Some(ref_name) = head_contents.trim().strip_prefix("ref:") {
                    let ref_name = ref_name.trim();
                    if !ref_name.is_empty() {
                        if let Some(ref_rel) =
                            git_stdout(&manifest_dir, &["rev-parse", "--git-path", ref_name])
                        {
                            let ref_path = manifest_dir.join(&ref_rel);
                            if ref_path.exists() {
                                println!("cargo:rerun-if-changed={}", ref_path.display());
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(packed_rel) = git_stdout(&manifest_dir, &["rev-parse", "--git-path", "packed-refs"])
    {
        let packed_path = manifest_dir.join(&packed_rel);
        if packed_path.exists() {
            println!("cargo:rerun-if-changed={}", packed_path.display());
        }
    }

    let revision = git_stdout(&manifest_dir, &["rev-parse", "--short", "HEAD"])
        .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=PATMAT_BUILD_REVISION={revision}");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/macos_auth.m");

    emit_build_revision();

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
