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

// Canonical Layer-0 rule IDs (RFC-001 v0.3 §6).
const (
	RuleL0RugPull    = "L0_RUG_PULL"
	RuleL0Day0Poison = "L0_DAY0_POISON"
)

// ToolDefinition represents an MCP tool entry returned by tools/list.
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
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
	Scan                ScanResult
}
