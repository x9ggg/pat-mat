//! The pat-mat local IPC protocol (rulings Q5). MCP stdio is a separate boundary.

pub mod frame;
pub mod ipc;
pub mod tools;

pub use frame::{FrameError, MAX_FRAME_BYTES, read_frame, read_frame_cancellable, write_frame};
pub use ipc::*;
pub use tools::{
    FULL_NAME_PATTERN, MANAGEMENT_TOOL_CATALOG, MAX_DISPLAY_COLS, ManagementToolDescriptor,
    management_mcp_tools, management_mcp_tools_for_scope, management_tool_descriptor,
    management_tool_schema_by_name, ordinary_mcp_tools, spawn_kind_enum,
    visible_management_tool_names_for_scope, visible_management_tool_names_with_implemented,
};
