//! Identifier formats (rulings Q5, Q11, Q14, Q23). Callers supply the 16 random bytes from the OS
//! CSPRNG so formatting stays deterministic and testable.

use crate::error::{ErrorCode, PatmatError};

/// Maximum UTF-8 byte length for an incoming opaque message ID (rulings Q14).
pub const MAX_OPAQUE_ID_BYTES: usize = 128;

/// Maximum ASCII prefix length for daemon-generated ask/tell IDs (rulings Q14).
pub const MAX_MESSAGE_PREFIX_LEN: usize = 32;

/// Lowercase hexadecimal encoding.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0xf) as usize] as char);
    }
    out
}

/// Identifier kinds with a fixed prefix and 128 random bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdKind {
    /// `d_` daemon incarnation.
    Daemon,
    /// `ws_` workspace session.
    Session,
    /// `i_` agent instance.
    Instance,
    /// `op_` client-generated mutation operation.
    Operation,
    /// `c_` management connection.
    Connection,
    /// `v_` management conversation.
    Conversation,
    /// `res_` spawn capacity reservation (Phase 2 #31).
    Reservation,
    /// `prm_` short-lived one-time blocking-prompt credential (Phase 2 #30; RAM-only).
    Prompt,
    /// `rly_` ephemeral private file-relay request identifier (Phase 3 #48).
    Relay,
    /// `cls_` short-lived RAM-only close impact confirmation snapshot identifier (Phase 3 #38).
    CloseSnapshot,
}

impl IdKind {
    pub fn prefix(self) -> &'static str {
        match self {
            IdKind::Daemon => "d_",
            IdKind::Session => "ws_",
            IdKind::Instance => "i_",
            IdKind::Operation => "op_",
            IdKind::Connection => "c_",
            IdKind::Conversation => "v_",
            IdKind::Reservation => "res_",
            IdKind::Prompt => "prm_",
            IdKind::Relay => "rly_",
            IdKind::CloseSnapshot => "cls_",
        }
    }
}

/// Format `<prefix><32 lowercase hex>`.
pub fn format_id(kind: IdKind, random: [u8; 16]) -> String {
    format!("{}{}", kind.prefix(), hex(&random))
}

/// True when `text` is `<prefix><32 lowercase hex>` for `kind`.
pub fn is_id(kind: IdKind, text: &str) -> bool {
    text.strip_prefix(kind.prefix()).is_some_and(|rest| {
        rest.len() == 32
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Derive the Q14 safe ASCII prefix for an `ask` or `tell` message ID:
/// 1. Use `mgr` for management callers.
/// 2. Otherwise use sender full name if non-empty, else pane address.
/// 3. Lowercase ASCII letters, remove colons, replace characters outside `[a-z0-9_-]` with `-`.
/// 4. Limit to 32 ASCII bytes; trim leading dashes so IDs never look like CLI flags.
/// 5. Fall back to `agent` when empty.
pub fn derive_message_prefix(
    sender_name: Option<&str>,
    pane_id: Option<&str>,
    is_management: bool,
) -> String {
    if is_management {
        return "mgr".to_string();
    }
    let raw = sender_name
        .filter(|s| !s.is_empty())
        .or_else(|| pane_id.filter(|s| !s.is_empty()));
    let Some(raw) = raw else {
        return "agent".to_string();
    };
    let mut out = String::with_capacity(raw.len().min(MAX_MESSAGE_PREFIX_LEN));
    for ch in raw.chars() {
        if ch == ':' {
            continue;
        }
        let mapped = if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            ch.to_ascii_lowercase()
        } else {
            '-'
        };
        if out.is_empty() && mapped == '-' {
            continue;
        }
        out.push(mapped);
        if out.len() >= MAX_MESSAGE_PREFIX_LEN {
            break;
        }
    }
    if out.is_empty() || !out.bytes().any(|b| b.is_ascii_alphanumeric()) {
        "agent".to_string()
    } else if !is_management && out == "mgr" {
        // Reserve the `mgr-` message ID prefix exclusively for daemon-verified management
        // callers so a peer renaming its card to `mgr` can never forge a management ID (#41 AC2).
        "peer-mgr".to_string()
    } else {
        out
    }
}

/// Format `<safe-prefix>-<32 lowercase hex>` for an `ask` or `tell` message (rulings Q14).
pub fn format_message_id(prefix: &str, random: [u8; 16]) -> String {
    format!("{prefix}-{}", hex(&random))
}

/// Validate an incoming opaque message ID (rulings Q14): 1–128 UTF-8 bytes, no whitespace,
/// control characters, or unsafe envelope delimiters.
pub fn validate_opaque_id(id: &str) -> Result<(), PatmatError> {
    if id.is_empty() {
        return Err(PatmatError::new(
            ErrorCode::InvalidId,
            "message id must not be empty",
        ));
    }
    if id.len() > MAX_OPAQUE_ID_BYTES {
        return Err(PatmatError::new(
            ErrorCode::InvalidId,
            format!("message id exceeds {MAX_OPAQUE_ID_BYTES} bytes"),
        ));
    }
    if id.chars().any(char::is_whitespace) {
        return Err(PatmatError::new(
            ErrorCode::InvalidId,
            format!("--re id must not contain whitespace: {id}"),
        ));
    }
    for ch in id.chars() {
        if ch.is_control() || matches!(ch, '[' | ']' | '\\') {
            return Err(PatmatError::new(
                ErrorCode::InvalidId,
                format!("message id contains forbidden character: {id}"),
            ));
        }
    }
    Ok(())
}

/// True when `id` matches the recognizable pre-daemon legacy ask ID format
/// `^[A-Za-z0-9_-]+-[0-9a-fA-F]{6}$` (rulings Q29).
pub fn is_legacy_ask_id(id: &str) -> bool {
    let Some((prefix, suffix)) = id.rsplit_once('-') else {
        return false;
    };
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && suffix.len() == 6
        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_validates_prefixed_ids() {
        let id = format_id(IdKind::Operation, [0xab; 16]);
        assert_eq!(id, "op_abababababababababababababababab");
        assert!(is_id(IdKind::Operation, &id));
        assert!(!is_id(IdKind::Instance, &id));
        assert!(!is_id(
            IdKind::Operation,
            "op_ABABABABABABABABABABABABABABABAB"
        ));
        assert!(!is_id(IdKind::Operation, "op_abab"));
    }

    #[test]
    fn derives_q14_message_prefixes_and_formats_128bit_ids() {
        assert_eq!(
            derive_message_prefix(Some("web"), Some("w1:p1"), false),
            "web"
        );
        assert_eq!(derive_message_prefix(None, Some("w1:p2"), false), "w1p2");
        assert_eq!(derive_message_prefix(Some("Web_01"), None, false), "web_01");
        assert_eq!(derive_message_prefix(Some("中文"), None, false), "agent");
        assert_eq!(derive_message_prefix(None, None, false), "agent");
        assert_eq!(
            derive_message_prefix(Some("web"), Some("w1:p1"), true),
            "mgr"
        );
        // Ordinary peers cannot hijack the reserved `mgr` management ID prefix via card rename (#41 AC2).
        assert_ne!(
            derive_message_prefix(Some("mgr"), Some("w1:p1"), false),
            "mgr"
        );
        assert_ne!(
            derive_message_prefix(Some("MGR"), Some("w1:p1"), false),
            "mgr"
        );
        assert_eq!(
            derive_message_prefix(Some("mgr"), Some("w1:p1"), false),
            "peer-mgr"
        );
        let long = "a".repeat(50);
        assert_eq!(derive_message_prefix(Some(&long), None, false).len(), 32);

        let id = format_message_id("web", [0x01; 16]);
        assert_eq!(id, "web-01010101010101010101010101010101");
        assert!(validate_opaque_id(&id).is_ok());
    }

    #[test]
    fn rejects_invalid_opaque_ids() {
        assert_eq!(
            validate_opaque_id("").unwrap_err().code,
            ErrorCode::InvalidId
        );
        assert_eq!(
            validate_opaque_id("bad id").unwrap_err().code,
            ErrorCode::InvalidId
        );
        assert_eq!(
            validate_opaque_id("bad]id").unwrap_err().code,
            ErrorCode::InvalidId
        );
        assert_eq!(
            validate_opaque_id("bad\nid").unwrap_err().code,
            ErrorCode::InvalidId
        );
        assert_eq!(
            validate_opaque_id(&"a".repeat(129)).unwrap_err().code,
            ErrorCode::InvalidId
        );
    }

    #[test]
    fn recognizes_q29_legacy_six_hex_ask_ids() {
        assert!(is_legacy_ask_id("web-00000a"));
        assert!(is_legacy_ask_id("my_app-1-AbCdEf"));
        assert!(is_legacy_ask_id("w1p1-123456"));
        assert!(!is_legacy_ask_id("web-0123456789abcdef0123456789abcdef"));
        assert!(!is_legacy_ask_id("-123456"));
        assert!(!is_legacy_ask_id("web-12345"));
        assert!(!is_legacy_ask_id("web-12345g"));
        assert!(!is_legacy_ask_id("notsix"));
    }
}
