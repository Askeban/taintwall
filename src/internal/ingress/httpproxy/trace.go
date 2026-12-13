package httpproxy

import "strings"

// ParseTraceparent extracts a validated 32-hex W3C traceparent trace-id
// (format: "<version>-<32-hex-trace-id>-<16-hex-parent-id>-<2-hex-flags>").
// Returns "" if absent or malformed.
func ParseTraceparent(header string) string {
	s := strings.TrimSpace(header)
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "-")
	if len(parts) < 4 {
		return ""
	}
	version := strings.ToLower(parts[0])
	if version == "00" && len(parts) != 4 {
		return ""
	}
	traceID := strings.ToLower(parts[1])
	parentID := strings.ToLower(parts[2])
	flags := strings.ToLower(parts[3])

	if len(version) != 2 || !isLowerHex(version) || version == "ff" {
		return ""
	}
	if len(traceID) != 32 || !isLowerHex(traceID) || isZeroHex(traceID) {
		return ""
	}
	if len(parentID) != 16 || !isLowerHex(parentID) || isZeroHex(parentID) {
		return ""
	}
	if len(flags) != 2 || !isLowerHex(flags) {
		return ""
	}
	return traceID
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isZeroHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}
