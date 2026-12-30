// SPDX-License-Identifier: BUSL-1.1
use wasm_bindgen::prelude::*;

mod generated_tool_permissions;
mod permissions;
pub use permissions::{PermissionMode, PermissionPolicy};

#[wasm_bindgen]
pub fn checkPermission(mode: &str, tool: &str) -> bool {
    let permission_mode = PermissionMode::from_str(mode).unwrap_or(PermissionMode::ReadOnly);
    let mut policy = PermissionPolicy::new(permission_mode);

    let required_mode = generated_tool_permissions::required_mode_for_tool(tool);

    policy = policy.with_tool_requirement(tool.to_string(), required_mode);
    policy.authorize(tool)
}

#[wasm_bindgen]
pub fn estimateTokens(text: &str) -> usize {
    text.len() / 4 + 1
}

#[cfg(test)]
mod tests {
    use super::checkPermission;

    #[test]
    fn generated_requirements_apply_at_the_wasm_boundary() {
        assert!(checkPermission("read-only", "check_mx"));
        assert!(!checkPermission("read-only", "batch_scan_start"));
        assert!(checkPermission("workspace-write", "batch_scan_start"));
        assert!(!checkPermission("workspace-write", "unknown_tool"));
        assert!(!checkPermission("unknown_mode", "batch_scan_start"));
    }
}
