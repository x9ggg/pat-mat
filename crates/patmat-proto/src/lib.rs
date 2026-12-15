//! The pat-mat local IPC protocol (rulings Q5). MCP stdio is a separate boundary.

pub mod frame;
pub mod ipc;
pub mod tools;

pub use frame::{FrameError, MAX_FRAME_BYTES, read_frame, read_frame_cancellable, write_frame};
pub use ipc::*;
pub use tools::{
    FULL_NAME_PATTERN, MAX_DISPLAY_COLS, management_mcp_tools, ordinary_mcp_tools, spawn_kind_enum,
};
