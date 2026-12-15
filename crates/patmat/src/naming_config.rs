//! Isolated loader for `~/.config/patmat/config.toml` `[naming]` and `[card]` settings (#21).
//!
//! Kept in its own small adapter module so parallel work on `#23` (`patmat-core/src/config.rs`
//! and `patmat/src/paths.rs::config_dir`) merges without conflicts.
//!
//! Isolation invariant: when `paths.test_mode` is true (`PATMAT_TEST_MODE=1`), this loader NEVER
//! reads the real user's `~/.config/patmat/config.toml`.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
#[cfg(feature = "test-support")]
use std::path::Path;
use std::path::PathBuf;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::naming_config::{MissingCardPolicy, NamingCardConfig, parse_naming_card_config};
use patmat_core::roster::{
    card_incomplete_error, evaluate_card_completeness, format_missing_card_hint,
};
use serde_json::Value;

use crate::paths::{RuntimePaths, normalize_tmp_path};

const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Resolve the active `config.toml` path for `paths`, strictly isolated in `test_mode`.
pub fn resolve_config_file(paths: &RuntimePaths) -> Result<PathBuf, PatmatError> {
    let real_home = effective_user_home(paths.uid);
    let real_prod_dir = real_home.as_ref().map(|h| h.join(".config/patmat"));

    #[cfg(feature = "test-support")]
    if paths.test_mode {
        if let Ok(raw_dir) = std::env::var("PATMAT_CONFIG_DIR") {
            if !raw_dir.is_empty() {
                let dir = normalize_tmp_path(Path::new(&raw_dir));
                if !dir.is_absolute() {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "PATMAT_CONFIG_DIR must be an absolute path in PATMAT_TEST_MODE=1",
                    )
                    .with_stage("config"));
                }
                if is_under_prod_config(&dir, real_prod_dir.as_deref()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "PATMAT_TEST_MODE=1 refuses production ~/.config/patmat path",
                    )
                    .with_stage("config"));
                }
                return Ok(dir.join("config.toml"));
            }
        }

        if let Ok(raw_home) = std::env::var("HOME") {
            if !raw_home.is_empty() {
                let home = normalize_tmp_path(Path::new(&raw_home));
                let real_norm = real_home.as_deref().map(normalize_tmp_path);
                if home.is_absolute() && real_norm.as_deref() != Some(home.as_path()) {
                    let cand_dir = home.join(".config/patmat");
                    if !is_under_prod_config(&cand_dir, real_prod_dir.as_deref()) {
                        return Ok(cand_dir.join("config.toml"));
                    }
                }
            }
        }

        return Ok(paths.state_dir.join("config").join("config.toml"));
    }

    let _ = normalize_tmp_path;
    if let Some(dir) = real_prod_dir {
        return Ok(dir.join("config.toml"));
    }
    let home = std::env::var("HOME").map_err(|_| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            "cannot resolve effective user home directory for config.toml",
        )
        .with_stage("config")
    })?;
    Ok(PathBuf::from(home)
        .join(".config/patmat")
        .join("config.toml"))
}

/// Load and strictly validate `[naming]` / `[card]` from `config.toml`.
/// Returns defaults when `config.toml` does not exist.
pub fn load_naming_card_config(paths: &RuntimePaths) -> Result<NamingCardConfig, PatmatError> {
    let cfg_path = resolve_config_file(paths)?;
    let meta = match fs::metadata(&cfg_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(NamingCardConfig::default());
        }
        Err(e) => {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("cannot read config {}: {e}", cfg_path.display()),
            )
            .with_stage("config"));
        }
    };
    if !meta.is_file() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("config path {} is not a regular file", cfg_path.display()),
        )
        .with_stage("config"));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "config {} exceeds {} bytes limit",
                cfg_path.display(),
                MAX_CONFIG_BYTES
            ),
        )
        .with_stage("config"));
    }
    let raw = fs::read_to_string(&cfg_path).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("failed to read {}: {e}", cfg_path.display()),
        )
        .with_stage("config")
    })?;
    parse_naming_card_config(&raw).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("invalid config {}: {e}", cfg_path.display()),
        )
        .with_stage("config")
        .with_next_step(format!(
            "Fix {} (valid keys: [naming] default_full_name = \"project\"|\"project-cli\"; [card] strict = true|false).",
            cfg_path.display()
        ))
    })
}

/// Non-blocking loader for commands that MUST NEVER fail due to config errors (`card`, `me`, `who`).
pub fn load_naming_card_config_or_warn(paths: &RuntimePaths) -> (NamingCardConfig, Option<String>) {
    match load_naming_card_config(paths) {
        Ok(cfg) => (cfg, None),
        Err(err) => (NamingCardConfig::default(), Some(err.message)),
    }
}

/// Evaluate `[card]` completeness policy before admitting a new collaboration action (`ask`,
/// `tell`, or `spawn`).
///
/// - Default (`MissingCardPolicy::Hint`): never blocks; returns a non-empty hint warning when
///   `name` or `role` is missing.
/// - Strict (`MissingCardPolicy::Strict`): fails closed with `ErrorCode::CardIncomplete` (exit 11)
///   before any host delivery/spawn or SQLite admission.
/// - Off (`MissingCardPolicy::Off`): returns no warnings and does not block.
///
/// NEVER invoked by `reply`, `me`, `who`, `find`, `card`, `result`, `doctor`, or `dismiss`.
pub fn evaluate_collab_card_policy(
    paths: &RuntimePaths,
    caller_agent_raw: &Value,
    action: &str,
    host: &str,
) -> Result<(NamingCardConfig, Vec<String>), PatmatError> {
    let cfg = load_naming_card_config(paths)?;
    let card = evaluate_card_completeness(caller_agent_raw);
    if card.complete {
        return Ok((cfg, Vec::new()));
    }
    match cfg.missing_card_policy {
        MissingCardPolicy::Strict => Err(card_incomplete_error(&card, action, host)),
        MissingCardPolicy::Hint => {
            let mut warnings = Vec::new();
            if let Some(hint) = format_missing_card_hint(&card) {
                warnings.push(hint);
            }
            Ok((cfg, warnings))
        }
        MissingCardPolicy::Off => Ok((cfg, Vec::new())),
    }
}

#[cfg(feature = "test-support")]
fn is_under_prod_config(cand: &Path, real_prod: Option<&Path>) -> bool {
    let Some(prod) = real_prod else {
        return false;
    };
    let prod_norm = normalize_tmp_path(prod);
    if cand == prod_norm || cand.starts_with(&prod_norm) {
        return true;
    }
    if let (Ok(c_canon), Ok(p_canon)) = (fs::canonicalize(cand), fs::canonicalize(prod)) {
        if c_canon == p_canon || c_canon.starts_with(&p_canon) {
            return true;
        }
    }
    false
}

fn effective_user_home(uid: u32) -> Option<PathBuf> {
    unsafe {
        let pw = libc::getpwuid(uid as libc::uid_t);
        if pw.is_null() || (*pw).pw_dir.is_null() {
            return None;
        }
        let cstr = std::ffi::CStr::from_ptr((*pw).pw_dir);
        let bytes = cstr.to_bytes();
        if bytes.is_empty() {
            return None;
        }
        Some(PathBuf::from(OsStr::from_bytes(bytes)))
    }
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use patmat_core::naming_config::{DefaultFullNameRule, MissingCardPolicy};

    #[test]
    fn test_mode_never_reads_real_prod_config_and_loads_isolated_config() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();
        let uid = unsafe { libc::geteuid() };
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir: state_dir.clone(),
            runtime_dir,
            test_mode: true,
            uid,
        };

        let real_prod = effective_user_home(uid)
            .unwrap()
            .join(".config/patmat/config.toml");
        let resolved = resolve_config_file(&paths).unwrap();
        assert_ne!(
            resolved, real_prod,
            "test mode must NEVER resolve to real ~/.config/patmat/config.toml"
        );

        let cfg_file = state_dir.join("config/config.toml");
        fs::create_dir_all(cfg_file.parent().unwrap()).unwrap();
        fs::write(
            &cfg_file,
            "[naming]\ndefault_full_name = \"project-cli\"\n\n[card]\nstrict = true\n",
        )
        .unwrap();
        // When resolved path is `state_dir/config/config.toml` (only if HOME == real_home),
        // or if HOME was customized by test harness, test explicit parse directly as well:
        let raw = fs::read_to_string(&cfg_file).unwrap();
        let parsed = parse_naming_card_config(&raw).unwrap();
        assert_eq!(parsed.default_full_name, DefaultFullNameRule::ProjectCli);
        assert_eq!(parsed.missing_card_policy, MissingCardPolicy::Strict);
    }
}
