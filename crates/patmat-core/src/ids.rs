//! Identifier formats (rulings Q5, Q11, Q14, Q23). Callers supply the 16 random bytes from the OS
//! CSPRNG so formatting stays deterministic and testable.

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
}
