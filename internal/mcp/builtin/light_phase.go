package builtin

// ToolStartInvestigation is the light-phase-only tool with which the model PROPOSES
// escalation to a full investigation. It is deliberately NOT listed in IsBuiltinTool or
// GetAllBuiltinTools: it must not appear in the normal full agent's tool list. The server
// decides (internal/escalation); the model can never grant itself anything.
const ToolStartInvestigation = "start_investigation"
