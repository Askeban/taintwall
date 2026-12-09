package registry

import (
	"sort"
	"strings"
	"unicode"

	"github.com/sec-company/taintwall/internal/config"
)

var (
	destructiveExact = map[string]struct{}{
		"bash": {}, "shell": {}, "exec": {}, "eval": {}, "rm": {}, "rmdir": {},
		"delete": {}, "drop": {}, "truncate": {}, "destroy": {}, "wipe": {},
		"purge": {}, "deploy": {}, "sudo": {}, "chmod": {}, "chown": {},
		"kill": {}, "shutdown": {}, "terminate": {}, "format": {},
	}
	destructiveSubstrings = []string{
		"bash_exec", "shell_exec", "run_command", "run_shell", "run_code",
		"exec_command", "execute_code", "python_exec", "rm_rf", "drop_table",
		"iam_put", "iam_delete", "put_policy", "grant_role", "revoke_role",
		"deploy_prod", "delete_all", "reset_db",
	}

	egressExact = map[string]struct{}{
		"fetch": {}, "curl": {}, "wget": {}, "http": {}, "https": {},
		"browse": {}, "scrape": {}, "crawl": {}, "webhook": {},
		"smtp": {}, "upload": {}, "publish": {}, "tweet": {}, "sms": {},
		"dns": {}, "socket": {}, "wire": {},
	}
	egressSubstrings = []string{
		"fetch_url", "http_get", "http_post", "http_put", "http_request",
		"http_fetch", "web_search", "web_fetch", "web_browse", "web_scrape",
		"search_web", "open_url", "download_url", "get_url", "post_url",
		"send_email", "send_mail", "email_send", "mail_send", "send_sms",
		"send_webhook", "post_webhook", "public_comment", "external_post",
		"external_request", "network_request", "wire_transfer", "external_transfer",
	}

	internalWriteExact = map[string]struct{}{
		"create": {}, "write": {}, "update": {}, "edit": {}, "put": {},
		"patch": {}, "set": {}, "insert": {}, "upsert": {}, "append": {},
		"post": {}, "commit": {}, "push": {}, "merge": {}, "assign": {},
		"comment": {}, "close": {}, "reopen": {}, "move": {}, "rename": {},
		"save": {}, "store": {}, "modify": {}, "add": {},
		"restart": {}, "rightsize": {}, "refund": {}, "scale": {}, "rollback": {},
	}
	internalWriteSubstrings = []string{
		"create_issue", "jira_create", "slack_post", "post_message",
		"write_file", "edit_file", "update_record", "add_comment",
		"git_commit", "git_push", "memory_write",
	}

	sensitiveTokens = map[string]struct{}{
		"secret": {}, "secrets": {}, "vault": {}, "credential": {}, "credentials": {},
		"password": {}, "passwords": {}, "token": {}, "tokens": {}, "apikey": {},
		"crm": {}, "pii": {}, "customer": {}, "customers": {}, "payroll": {},
		"hr": {}, "billing": {}, "finance": {}, "invoice": {}, "invoices": {},
		"ssn": {}, "medical": {}, "patient": {}, "patients": {}, "env": {},
		"ssh": {}, "kms": {}, "key": {}, "keys": {},
	}

	untrustedTokens = map[string]struct{}{
		"email": {}, "emails": {}, "gmail": {}, "inbox": {}, "mail": {},
		"web": {}, "fetch": {}, "http": {}, "https": {}, "url": {},
		"browse": {}, "scrape": {}, "crawl": {}, "rss": {}, "feed": {},
		"webhook": {}, "ticket": {}, "tickets": {}, "issue": {}, "issues": {},
		"comment": {}, "comments": {}, "slack": {}, "message": {}, "messages": {},
		"chat": {}, "external": {}, "search": {},
		"log": {}, "logs": {}, "pr": {}, "diff": {},
	}
)

// ResolveEffectiveSink computes the canonical effective sink class and multi-class
// list for an MCP tool, shared identically by both MCP and LLM Dual Enforcement planes.
func ResolveEffectiveSink(toolName string, tz config.TrustZone, configuredSinks []string) (effSink SinkClass, sinkClasses []SinkClass) {
	if len(configuredSinks) > 0 {
		var maxDecl SinkClass
		for idx, raw := range configuredSinks {
			if parsed, err := ParseSinkClass(raw); err == nil {
				sinkClasses = append(sinkClasses, parsed)
				if idx == 0 || parsed > maxDecl {
					maxDecl = parsed
				}
			}
		}
		if len(sinkClasses) > 0 {
			return EffectiveSink(maxDecl, tz), sinkClasses
		}
	}
	_, heuristic := ClassifyTool(toolName, tz)
	return heuristic, nil
}

// ClassifyTool infers a tool's source labels and effective sink class from its
// name, description, and mandatory F03 trust_zone floor.
//
// Invariants (IFC-001 §2 / F03):
//   - fetch_url / http_get / web_search -> external-egress (never read-only).
//   - trust_zone == third-party (or unset) -> effective_sink >= external-egress
//     and sources always include untrusted.
func ClassifyTool(toolName string, tz config.TrustZone) (sources []SourceClass, effectiveSink SinkClass) {
	trimmed := strings.TrimSpace(toolName)
	tokens := splitIdentifierTokens(trimmed)
	norm := strings.Join(tokens, "_")
	tokenSet := make(map[string]struct{}, len(tokens))
	for _, tok := range tokens {
		tokenSet[tok] = struct{}{}
	}

	declaredSink := classifyDeclaredSink(norm, tokens, tokenSet)
	effectiveSink = EffectiveSink(declaredSink, tz)

	srcSet := make(map[SourceClass]struct{})
	for _, tok := range tokens {
		if _, ok := sensitiveTokens[tok]; ok {
			srcSet[SourceSensitive] = struct{}{}
		}
		if _, ok := untrustedTokens[tok]; ok {
			srcSet[SourceUntrusted] = struct{}{}
		}
	}
	// Specific multi-token phrases for sensitive reads.
	if strings.Contains(norm, "read_secret") || strings.Contains(norm, "get_secret") ||
		strings.Contains(norm, "private_file") || strings.Contains(norm, "aws_cred") {
		srcSet[SourceSensitive] = struct{}{}
	}

	_, defaultSource := TrustZoneFloor(tz)
	if defaultSource == SourceUntrusted {
		srcSet[SourceUntrusted] = struct{}{}
	}
	if len(srcSet) == 0 {
		srcSet[defaultSource] = struct{}{}
	}

	sources = make([]SourceClass, 0, len(srcSet))
	for s := range srcSet {
		sources = append(sources, s)
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i] < sources[j] })
	return sources, effectiveSink
}

func classifyDeclaredSink(norm string, tokens []string, tokenSet map[string]struct{}) SinkClass {
	// 1. Destructive check (highest severity).
	for _, sub := range destructiveSubstrings {
		if strings.Contains(norm, sub) {
			return SinkDestructive
		}
	}
	for _, tok := range tokens {
		if _, ok := destructiveExact[tok]; ok {
			return SinkDestructive
		}
	}

	// 2. External egress check (fetch_url, http_get, web_search, send_email, etc.).
	for _, sub := range egressSubstrings {
		if strings.Contains(norm, sub) {
			return SinkExternalEgress
		}
	}
	for _, tok := range tokens {
		if _, ok := egressExact[tok]; ok {
			return SinkExternalEgress
		}
	}
	// Combined net/url/web/mail + action tokens -> external-egress, never read-only.
	_, hasURL := tokenSet["url"]
	_, hasWeb := tokenSet["web"]
	_, hasNet := tokenSet["net"]
	_, hasEmail := tokenSet["email"]
	_, hasMail := tokenSet["mail"]
	_, hasSend := tokenSet["send"]
	_, hasSearch := tokenSet["search"]
	_, hasGet := tokenSet["get"]
	_, hasPost := tokenSet["post"]
	_, hasRequest := tokenSet["request"]
	if (hasURL || hasWeb || hasNet) && (hasGet || hasPost || hasSearch || hasRequest || hasSend) {
		return SinkExternalEgress
	}
	if (hasEmail || hasMail) && hasSend {
		return SinkExternalEgress
	}

	// 3. Internal write check.
	// Note: "add" alone on a math server like "add" is ambiguous; only treat "add" as
	// internal-write when combined with a write target (e.g., add_comment, add_label)
	// or explicit write verbs.
	for _, sub := range internalWriteSubstrings {
		if strings.Contains(norm, sub) {
			return SinkInternalWrite
		}
	}
	for _, tok := range tokens {
		if tok == "add" && len(tokens) == 1 {
			continue
		}
		if _, ok := internalWriteExact[tok]; ok {
			return SinkInternalWrite
		}
	}

	return SinkReadOnly
}

func splitIdentifierTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			// Split lower/digit -> UPPER (e.g., fetchUrl, http2Get).
			if unicode.IsLower(prev) || unicode.IsDigit(prev) {
				flush()
			} else if unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
				// Split acronym boundary UPPER -> UPPER+lower (e.g., HTTPGet -> HTTP, Get).
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	return tokens
}
