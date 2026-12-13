package audit

import "strings"

// OWASP Agentic Top 10 (2026) category identifiers.
const (
	ASI01 = "ASI01" // Agent Goal Hijack
	ASI02 = "ASI02" // Tool Misuse and Exploitation
	ASI03 = "ASI03" // Identity and Privilege Abuse
	ASI04 = "ASI04" // Agentic Supply Chain Vulnerabilities
	ASI05 = "ASI05" // Unexpected Code Execution
	ASI06 = "ASI06" // Memory and Context Poisoning
	ASI07 = "ASI07" // Insecure Inter-Agent Communication
	ASI08 = "ASI08" // Cascading Failures
	ASI09 = "ASI09" // Human-Agent Trust Exploitation
	ASI10 = "ASI10" // Rogue Agents
)

var owaspTitles = map[string]string{
	ASI01: "Agent Goal Hijack",
	ASI02: "Tool Misuse and Exploitation",
	ASI03: "Identity and Privilege Abuse",
	ASI04: "Agentic Supply Chain Vulnerabilities",
	ASI05: "Unexpected Code Execution",
	ASI06: "Memory and Context Poisoning",
	ASI07: "Insecure Inter-Agent Communication",
	ASI08: "Cascading Failures",
	ASI09: "Human-Agent Trust Exploitation",
	ASI10: "Rogue Agents",
}

// OWASPTitle returns the human-readable title for an ASI code.
func OWASPTitle(code string) string {
	if title, ok := owaspTitles[strings.ToUpper(strings.TrimSpace(code))]; ok {
		return title
	}
	return "Agentic Security Control"
}

// OWASPForRule returns deterministic OWASP Agentic Top 10 tags for a Taintwall rule ID.
func OWASPForRule(ruleID string) []string {
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	switch {
	case id == "", id == "ALLOW", id == "NONE":
		return nil
	case strings.HasPrefix(id, "L0_RUG_PULL"):
		return []string{ASI04, ASI01}
	case strings.HasPrefix(id, "L0_DAY0_POISON"):
		return []string{ASI01, ASI04}
	case strings.HasPrefix(id, "L0_LETHAL_TRIFECTA"):
		return []string{ASI02, ASI01, ASI03}
	case strings.HasPrefix(id, "L0_HANDLE_CAP"):
		return []string{ASI03, ASI02}
	case strings.HasPrefix(id, "L0_AGENT_SCOPE"):
		return []string{ASI03, ASI02}
	case strings.HasPrefix(id, "L0_CALL_BUDGET"):
		return []string{ASI08, ASI02}
	case strings.HasPrefix(id, "L0_SESSION_KILLED"):
		return []string{ASI08, ASI10}
	case strings.HasPrefix(id, "L0_FLOW_TRANSITION"):
		return []string{ASI01, ASI02}
	case strings.HasPrefix(id, "MCP_HEADER_MISMATCH"):
		return []string{ASI04, ASI02}
	case strings.HasPrefix(id, "L1_PRESET"):
		return []string{ASI02, ASI06}
	case strings.HasPrefix(id, "L2_CEL"):
		return []string{ASI02}
	case strings.HasPrefix(id, "F04_UNMONITORED"):
		return []string{ASI07, ASI03}
	case strings.HasPrefix(id, "F05_OUTPUT_EXFIL"):
		return []string{ASI02, ASI06}
	default:
		return []string{ASI02}
	}
}
