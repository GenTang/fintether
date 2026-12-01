use fintether_protocol::tool::ToolIntent;
use fintether_protocol::ErrorCode;

pub fn check_tool_allowed(tool: &str, allowed: &[String]) -> Result<(), ErrorCode> {
    if allowed.iter().any(|t| t == tool || t == "*") {
        Ok(())
    } else {
        Err(ErrorCode::OutOfAllowlist)
    }
}

pub fn scope_permits_tool(tool: &str, scope_tools: &[String]) -> bool {
    !scope_tools.is_empty() && scope_tools.iter().any(|t| t == tool || t == "*")
}

pub fn intent_requires_approval(intent: ToolIntent) -> bool {
    matches!(
        intent,
        ToolIntent::Write | ToolIntent::Destructive | ToolIntent::Human
    )
}

pub fn destructive_always_confirm(intent: ToolIntent) -> bool {
    intent == ToolIntent::Destructive
}

pub fn intent_rank(intent: ToolIntent) -> u8 {
    match intent {
        ToolIntent::Read => 0,
        ToolIntent::Write => 1,
        ToolIntent::Human => 2,
        ToolIntent::Destructive => 3,
    }
}

/// Enforces that the caller cannot claim a lower tier than the tool declares.
pub fn enforce_declared_intent(
    declared: ToolIntent,
    requested: ToolIntent,
) -> Result<ToolIntent, ErrorCode> {
    if intent_rank(requested) < intent_rank(declared) {
        Err(ErrorCode::IntentMismatch)
    } else {
        Ok(declared)
    }
}
