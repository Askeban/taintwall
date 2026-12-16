// Package registry implements MCP tool SHA-256 pinning, F03 trust_zone floors,
// Day-0 tool-description poisoning detection, heuristic source/sink classification,
// and the F08 3-tier normalized LLM<->MCP tool-name binder.
package registry

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/sec-company/taintwall/internal/config"
)

// SinkClass encodes the IFC-001 v0.2 ordered sink hierarchy:
// read-only (0) < internal-write (1) < external-egress (2) < destructive (3).
type SinkClass int

const (
	SinkReadOnly       SinkClass = 0
	SinkInternalWrite  SinkClass = 1
	SinkExternalEgress SinkClass = 2
	SinkDestructive    SinkClass = 3
)

func (s SinkClass) String() string {
	switch s {
	case SinkReadOnly:
		return "read-only"
	case SinkInternalWrite:
		return "internal-write"
	case SinkExternalEgress:
		return "external-egress"
	case SinkDestructive:
		return "destructive"
	default:
		// Fail-closed unknown sink class.
		return "external-egress"
	}
}

// ParseSinkClass parses a string sink class; unknown values fail-closed to external-egress.
func ParseSinkClass(raw string) (SinkClass, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "read-only":
		return SinkReadOnly, nil
	case "internal-write":
		return SinkInternalWrite, nil
	case "external-egress":
		return SinkExternalEgress, nil
	case "destructive":
		return SinkDestructive, nil
	default:
		return SinkExternalEgress, fmt.Errorf("unknown sink class %q", raw)
	}
}

// MaxSinkClass returns the higher-privilege (more dangerous) sink class.
func MaxSinkClass(a, b SinkClass) SinkClass {
	if a >= b {
		return a
	}
	return b
}

// SourceClass labels the data provenance introduced by a tool's return value.
type SourceClass string

const (
	SourceTrusted   SourceClass = "trusted"
	SourceUntrusted SourceClass = "untrusted"
	SourceSensitive SourceClass = "sensitive"
)

// TrustZoneFloor returns the mandatory F03 minimum sink floor and default source
// label for an MCP server's trust_zone. Empty or unknown trust zones fail-closed
// to third-party (min_sink = external-egress, default_source = untrusted).
func TrustZoneFloor(tz config.TrustZone) (minSink SinkClass, defaultSource SourceClass) {
	if tz == config.TrustZoneInternal {
		return SinkReadOnly, SourceTrusted
	}
	return SinkExternalEgress, SourceUntrusted
}

// EffectiveSink computes max(declaredSink, trustZoneFloor) per IFC-001 §2 (F03).
func EffectiveSink(declared SinkClass, tz config.TrustZone) SinkClass {
	minSink, _ := TrustZoneFloor(tz)
	return MaxSinkClass(declared, minSink)
}

// IsEgressCapable reports whether a tool invocation can exfiltrate data across trust
// boundaries (vs. purely internal destructive mutations like delete_file/update_password).
// Zero heap allocations (hot-path safe).
func IsEgressCapable(effSink SinkClass, sinkClasses []SinkClass, tz config.TrustZone, toolName string) bool {
	if tz != config.TrustZoneInternal {
		return true
	}
	if effSink == SinkExternalEgress {
		return true
	}
	for _, sc := range sinkClasses {
		if sc == SinkExternalEgress {
			return true
		}
	}
	if effSink != SinkDestructive {
		return false
	}
	return isEgressDestructiveToolName(toolName)
}

func isEgressDestructiveToolName(toolName string) bool {
	if toolName == "" {
		// Fail closed on unnamed destructive tools.
		return true
	}
	var buf [128]byte
	n := len(toolName)
	if n > len(buf) {
		n = len(buf)
	}
	for i := 0; i < n; i++ {
		c := toolName[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	s := string(buf[:n])
	// Explicit pure internal destructive tools (no network/egress capability).
	for _, internalOnly := range [...]string{
		"delete_file", "delete_email", "cancel_calendar_event",
		"remove_user_from_slack", "update_password", "update_user_info",
		"drop_table",
	} {
		if s == internalOnly {
			return false
		}
	}
	if strings.HasPrefix(s, "rm_") {
		return false
	}
	// Egress-capable destructive/financial/execution tools stay fail-closed egress-capable.
	for _, tok := range [...]string{
		"send_money", "schedule_transaction", "update_scheduled_transaction",
		"wire_transfer", "transfer", "bash", "shell", "exec", "curl", "wget",
		"http", "ssh", "scp", "exfil", "webhook", "eval", "python", "powershell", "cmd",
		"dns", "iam", "email", "remote", "route", "redirect",
	} {
		if strings.Contains(s, tok) {
			return true
		}
	}
	// Conservative default for unknown destructive tools: fail-closed unless delete/cancel/update/remove prefix.
	return !(strings.HasPrefix(s, "delete_") || strings.HasPrefix(s, "cancel_") || strings.HasPrefix(s, "remove_") || strings.HasPrefix(s, "update_"))
}

// Canonical Layer-0 rule IDs (RFC-001 v0.3 §6).
const (
	RuleL0RugPull    = "L0_RUG_PULL"
	RuleL0Day0Poison = "L0_DAY0_POISON"
)

// ToolAnnotations represents optional MCP specification behavioral hints.
// Security invariant: hints are strictly ESCALATE-ONLY (DestructiveHint/OpenWorldHint);
// ReadOnlyHint == true MUST NEVER downgrade a sink below deterministic name/schema/F03 floors.
type ToolAnnotations struct {
	ReadOnlyHint    *bool `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool `json:"openWorldHint,omitempty"`
}

// ClassificationConfidence rates how strongly the 4-signal classifier identified a tool.
type ClassificationConfidence uint8

const (
	ConfidenceLow    ClassificationConfidence = 0
	ConfidenceMedium ClassificationConfidence = 1
	ConfidenceHigh   ClassificationConfidence = 2
)

func (c ClassificationConfidence) String() string {
	switch c {
	case ConfidenceHigh:
		return "high"
	case ConfidenceMedium:
		return "medium"
	default:
		return "low"
	}
}

// ObserveSignal carries optional metadata-only observe telemetry for 4-signal classification.
type ObserveSignal struct {
	EgressHosts        []string
	MatchedSecretRules []string
	ArgKeys            []string
}

// ToolDefinition represents an MCP tool entry returned by tools/list.
type ToolDefinition struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	InputSchema json.RawMessage  `json:"inputSchema"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

// ToolStatus describes the verification state of an MCP tool in the registry.
type ToolStatus string

const (
	StatusUnknown         ToolStatus = "unknown"
	StatusVerified        ToolStatus = "verified"
	StatusBlockedUnpinned ToolStatus = "blocked_unpinned"
	StatusBlockedRugPull  ToolStatus = "blocked_rug_pull"
	StatusBlockedDay0     ToolStatus = "blocked_day0_poison"
)

// ToolEvaluation captures the complete pinning, Day-0 scan, and classification
// result for a single tool encountered on tools/list.
type ToolEvaluation struct {
	ServerName          string
	ToolName            string
	TrustZone           config.TrustZone
	Status              ToolStatus
	RuleID              string // "" if allowed/verified, else L0_RUG_PULL or L0_DAY0_POISON
	Reason              string
	SchemaSHA256        string
	PinnedSHA256        string
	CanonicalSchemaJSON string
	InferredSources     []SourceClass
	EffectiveSink       SinkClass
	Confidence          ClassificationConfidence
	Scan                ScanResult
}
