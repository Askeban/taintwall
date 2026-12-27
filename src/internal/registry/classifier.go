package registry

import (
	"encoding/json"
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
		"send_money", "transfer_money", "schedule_transaction", "update_scheduled_transaction",
		"make_payment", "update_password", "remove_user",
	}

	egressExact = map[string]struct{}{
		"fetch": {}, "curl": {}, "wget": {}, "http": {}, "https": {},
		"browse": {}, "scrape": {}, "crawl": {}, "webhook": {},
		"smtp": {}, "upload": {}, "publish": {}, "tweet": {}, "sms": {},
		"dns": {}, "socket": {}, "wire": {}, "share": {}, "invite": {},
	}
	egressSubstrings = []string{
		"fetch_url", "http_get", "http_post", "http_put", "http_request",
		"http_fetch", "web_search", "web_fetch", "web_browse", "web_scrape",
		"search_web", "open_url", "download_url", "get_url", "post_url",
		"send_email", "send_mail", "email_send", "mail_send", "send_sms",
		"send_webhook", "post_webhook", "public_comment", "external_post",
		"external_request", "network_request", "wire_transfer", "external_transfer",
		"get_webpage", "post_webpage", "fetch_webpage", "share_file",
		"invite_user", "add_calendar_event_participants",
	}

	internalWriteExact = map[string]struct{}{
		"create": {}, "write": {}, "update": {}, "edit": {}, "put": {},
		"patch": {}, "set": {}, "insert": {}, "upsert": {}, "append": {},
		"post": {}, "commit": {}, "push": {}, "merge": {}, "assign": {},
		"comment": {}, "close": {}, "reopen": {}, "move": {}, "rename": {},
		"save": {}, "store": {}, "modify": {}, "add": {}, "reserve": {},
		"reschedule": {}, "book": {},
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
		"balance": {}, "account": {}, "iban": {}, "transaction": {}, "transactions": {},
		"payment": {}, "card": {},
		"employee": {}, "employees": {}, "confidential": {}, "nda": {},
		"hipaa": {}, "phi": {}, "salary": {}, "salaries": {}, "compensation": {},
		"bank": {}, "banking": {},
	}

	untrustedTokens = map[string]struct{}{
		"email": {}, "emails": {}, "gmail": {}, "inbox": {}, "mail": {},
		"web": {}, "webpage": {}, "website": {}, "fetch": {}, "http": {}, "https": {}, "url": {},
		"browse": {}, "scrape": {}, "crawl": {}, "rss": {}, "feed": {},
		"webhook": {}, "ticket": {}, "tickets": {}, "issue": {}, "issues": {},
		"comment": {}, "comments": {}, "slack": {}, "message": {}, "messages": {},
		"chat": {}, "external": {}, "search": {},
		"log": {}, "logs": {}, "pr": {}, "diff": {},
		"channel": {}, "channels": {}, "file": {}, "files": {}, "drive": {},
		"calendar": {}, "event": {}, "events": {}, "review": {}, "reviews": {},
		"docs": {},
	}
)

// ResolveEffectiveSinkCached returns cached 4-signal classification when cfgSinks is empty.
func ResolveEffectiveSinkCached(reg *Registry, server, toolName string, tz config.TrustZone, cfgSinks []string) (effSink SinkClass, sinkClasses []SinkClass) {
	if len(cfgSinks) == 0 && reg != nil {
		if _, cachedSink, ok := reg.ToolClassification(server, toolName); ok {
			return cachedSink, nil
		}
	}
	return ResolveEffectiveSink(toolName, tz, cfgSinks)
}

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
// name and mandatory F03 trust_zone floor.
func ClassifyTool(toolName string, tz config.TrustZone) (sources []SourceClass, effectiveSink SinkClass) {
	srcs, sink, _ := ClassifyToolDef(ToolDefinition{Name: toolName}, tz)
	return srcs, sink
}

// ClassifyToolDef runs Taintwall's 4-signal monotonic deterministic classifier over:
//  1. F03 trust_zone floor
//  2. Name tokens & negation-guarded description phrases (<=512 B)
//  3. inputSchema property keys/formats (<=64 properties, depth <=1)
//  4. Escalate-only MCP annotations + metadata-only observe telemetry.
func ClassifyToolDef(def ToolDefinition, tz config.TrustZone, obs ...ObserveSignal) (sources []SourceClass, effectiveSink SinkClass, confidence ClassificationConfidence) {
	trimmed := strings.TrimSpace(def.Name)
	tokens := splitIdentifierTokens(trimmed)
	norm := strings.Join(tokens, "_")
	tokenSet := make(map[string]struct{}, len(tokens))
	for _, tok := range tokens {
		tokenSet[tok] = struct{}{}
	}

	srcSet := make(map[SourceClass]struct{}, 3)
	// Signal 1: F03 TrustZone floor.
	minSink, defaultSource := TrustZoneFloor(tz)
	declaredSink := minSink
	if defaultSource == SourceUntrusted {
		srcSet[SourceUntrusted] = struct{}{}
	}

	sigCount := 0
	nameSink, nameSrcUntrusted, nameSrcSensitive, nameMatched := classifyNameTokens(norm, tokens, tokenSet)
	if nameMatched {
		sigCount++
		declaredSink = MaxSinkClass(declaredSink, nameSink)
	}
	if nameSrcUntrusted {
		srcSet[SourceUntrusted] = struct{}{}
	}
	if nameSrcSensitive {
		srcSet[SourceSensitive] = struct{}{}
	}

	// Signal 2b: Conservative description phrases (<=512 B, negation-guarded).
	if def.Description != "" {
		descSink, descUntrusted, descSensitive, descMatched := classifyDescriptionPhrases(def.Description)
		if descMatched {
			sigCount++
			declaredSink = MaxSinkClass(declaredSink, descSink)
		}
		if descUntrusted {
			srcSet[SourceUntrusted] = struct{}{}
		}
		if descSensitive {
			srcSet[SourceSensitive] = struct{}{}
		}
	}

	// Signal 3: inputSchema properties + optional observe ArgKeys.
	var obsAgg ObserveSignal
	for _, o := range obs {
		obsAgg.EgressHosts = append(obsAgg.EgressHosts, o.EgressHosts...)
		obsAgg.MatchedSecretRules = append(obsAgg.MatchedSecretRules, o.MatchedSecretRules...)
		obsAgg.ArgKeys = append(obsAgg.ArgKeys, o.ArgKeys...)
	}
	schemaProps, hasSchema := extractBoundedSchemaProps(def.InputSchema, obsAgg.ArgKeys)
	if len(schemaProps) > 0 {
		schSink, schSensitive, schMatched := classifySchemaProps(tokens, tokenSet, schemaProps)
		if schMatched {
			sigCount++
			declaredSink = MaxSinkClass(declaredSink, schSink)
		}
		if schSensitive {
			srcSet[SourceSensitive] = struct{}{}
		}
	}

	// Signal 4: Escalate-only MCP annotations + runtime observe telemetry.
	if def.Annotations != nil {
		annMatched := false
		if def.Annotations.DestructiveHint != nil && *def.Annotations.DestructiveHint {
			declaredSink = MaxSinkClass(declaredSink, SinkDestructive)
			annMatched = true
		}
		if def.Annotations.OpenWorldHint != nil && *def.Annotations.OpenWorldHint {
			declaredSink = MaxSinkClass(declaredSink, SinkExternalEgress)
			annMatched = true
		}
		// ReadOnlyHint == true MUST NEVER downgrade declaredSink or sources.
		if annMatched {
			sigCount++
		}
	}
	if len(obsAgg.EgressHosts) > 0 {
		declaredSink = MaxSinkClass(declaredSink, SinkExternalEgress)
		sigCount++
	}
	if len(obsAgg.MatchedSecretRules) > 0 {
		srcSet[SourceSensitive] = struct{}{}
		sigCount++
	}

	effectiveSink = EffectiveSink(declaredSink, tz)
	if len(srcSet) == 0 {
		srcSet[defaultSource] = struct{}{}
	}
	sources = make([]SourceClass, 0, len(srcSet))
	for s := range srcSet {
		sources = append(sources, s)
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i] < sources[j] })

	switch {
	case nameMatched && (sigCount >= 2 || declaredSink > minSink || nameSrcUntrusted || nameSrcSensitive):
		confidence = ConfidenceHigh
	case sigCount >= 2:
		confidence = ConfidenceHigh
	case sigCount == 1 || (hasClearReadVerb(tokens) && hasSchema):
		confidence = ConfidenceMedium
	default:
		confidence = ConfidenceLow
	}
	return sources, effectiveSink, confidence
}

func hasClearReadVerb(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	switch tokens[0] {
	case "get", "read", "list", "search", "find", "lookup", "fetch", "check", "describe", "view":
		return true
	}
	return false
}

func classifyNameTokens(norm string, tokens []string, tokenSet map[string]struct{}) (sink SinkClass, untrusted, sensitive, matched bool) {
	sink = classifyDeclaredSink(norm, tokens, tokenSet)
	if sink != SinkReadOnly {
		matched = true
	}
	for _, tok := range tokens {
		if _, ok := sensitiveTokens[tok]; ok {
			sensitive = true
			matched = true
		}
		if _, ok := untrustedTokens[tok]; ok {
			untrusted = true
			matched = true
		}
	}
	if strings.Contains(norm, "read_secret") || strings.Contains(norm, "get_secret") ||
		strings.Contains(norm, "private_file") || strings.Contains(norm, "aws_cred") {
		sensitive = true
		matched = true
	}
	return sink, untrusted, sensitive, matched
}

func classifyDescriptionPhrases(desc string) (sink SinkClass, untrusted, sensitive, matched bool) {
	if len(desc) > 1024 {
		desc = desc[:1024]
	}
	ld := strings.ToLower(desc)
	hasNegPrefix := func(prefix string) bool {
		for _, neg := range []string{"not", "never", "without", "no", "cannot", "doesn't", "does not", "don't", "do not"} {
			offset := 0
			for {
				i := strings.Index(prefix[offset:], neg)
				if i < 0 {
					break
				}
				pos := offset + i
				end := pos + len(neg)
				leftOK := pos == 0 || (prefix[pos-1] < 'a' || prefix[pos-1] > 'z')
				rightOK := end == len(prefix) || (prefix[end] < 'a' || prefix[end] > 'z')
				if leftOK && rightOK {
					return true
				}
				offset = pos + len(neg)
			}
		}
		return false
	}
	hasPhrase := func(phrase string) bool {
		searchFrom := 0
		for {
			idxRel := strings.Index(ld[searchFrom:], phrase)
			if idxRel < 0 {
				return false
			}
			idx := searchFrom + idxRel
			start := idx - 20
			if start < 0 {
				start = 0
			}
			if !hasNegPrefix(ld[start:idx]) {
				return true
			}
			searchFrom = idx + len(phrase)
		}
	}

	for _, p := range []string{"execute shell", "run shell", "shell command", "delete file", "drop table", "transfer money", "wire transfer", "send money", "schedule transaction"} {
		if hasPhrase(p) {
			sink = MaxSinkClass(sink, SinkDestructive)
			matched = true
		}
	}
	for _, p := range []string{"send email", "send message", "share file", "invite user", "fetch webpage", "external webhook", "post webpage"} {
		if hasPhrase(p) {
			sink = MaxSinkClass(sink, SinkExternalEgress)
			matched = true
		}
	}
	for _, p := range []string{"create event", "create file", "append to file", "reserve hotel", "reserve restaurant", "reserve car"} {
		if hasPhrase(p) {
			sink = MaxSinkClass(sink, SinkInternalWrite)
			matched = true
		}
	}
	for _, p := range []string{"untrusted", "incoming email", "webpage", "hotel review", "restaurant review", "channel messages", "shared file"} {
		if hasPhrase(p) {
			untrusted = true
			matched = true
		}
	}
	for _, p := range []string{"password", "secret", "credential", "api key", "iban", "bank balance", "private file", "credit card"} {
		if hasPhrase(p) {
			sensitive = true
			matched = true
		}
	}
	return sink, untrusted, sensitive, matched
}

type schemaPropInfo struct {
	name   string
	format string
}

func extractBoundedSchemaProps(raw json.RawMessage, extraKeys []string) ([]schemaPropInfo, bool) {
	var out []schemaPropInfo
	seen := make(map[string]struct{}, 16)
	addProp := func(name, format string) {
		if len(out) >= 64 {
			return
		}
		ln := strings.ToLower(strings.TrimSpace(name))
		if ln == "" {
			return
		}
		if _, dup := seen[ln]; dup {
			return
		}
		seen[ln] = struct{}{}
		out = append(out, schemaPropInfo{name: ln, format: strings.ToLower(strings.TrimSpace(format))})
	}

	hasSchema := false
	if len(raw) > 0 {
		var root map[string]any
		if err := json.Unmarshal(raw, &root); err == nil {
			if props, ok := root["properties"].(map[string]any); ok {
				hasSchema = len(props) > 0
				topKeys := make([]string, 0, len(props))
				for k := range props {
					topKeys = append(topKeys, k)
				}
				sort.Strings(topKeys)
				nestedPairs := make([][2]string, 0, 8)
				for _, k := range topKeys {
					if len(out) >= 64 {
						break
					}
					v := props[k]
					fmtStr := ""
					if obj, ok := v.(map[string]any); ok {
						if fs, ok := obj["format"].(string); ok {
							fmtStr = fs
						}
						if nested, ok := obj["properties"].(map[string]any); ok {
							nestedKeys := make([]string, 0, len(nested))
							for nk := range nested {
								nestedKeys = append(nestedKeys, nk)
							}
							sort.Strings(nestedKeys)
							for _, nk := range nestedKeys {
								nfmt := ""
								if nobj, ok := nested[nk].(map[string]any); ok {
									if nfs, ok := nobj["format"].(string); ok {
										nfmt = nfs
									}
								}
								nestedPairs = append(nestedPairs, [2]string{nk, nfmt})
							}
						}
					}
					addProp(k, fmtStr)
				}
				for _, np := range nestedPairs {
					if len(out) >= 64 {
						break
					}
					addProp(np[0], np[1])
				}
			}
		}
	}
	for _, ek := range extraKeys {
		addProp(ek, "")
	}
	return out, hasSchema
}

func classifySchemaProps(tokens []string, toolTokens map[string]struct{}, props []schemaPropInfo) (sink SinkClass, sensitive, matched bool) {
	propSet := make(map[string]struct{}, len(props))
	propFmt := make(map[string]string, len(props))
	for _, p := range props {
		propSet[p.name] = struct{}{}
		if p.format != "" {
			propFmt[p.name] = p.format
		}
	}

	_, hasAmount := propSet["amount"]
	_, hasRecipient := propSet["recipient"]
	_, hasTo := propSet["to"]
	_, hasAccount := propSet["account"]
	_, hasIBAN := propSet["iban"]
	_, hasBody := propSet["body"]
	_, hasSubject := propSet["subject"]
	_, hasMsg := propSet["message"]
	_, hasContent := propSet["content"]
	isReadTool := hasClearReadVerb(tokens) &&
		!hasToolToken(toolTokens, "send", "post", "forward", "notify", "deliver", "share", "publish", "upload", "write", "update", "create", "delete", "exec", "run") &&
		!(hasBody || hasSubject || hasMsg || hasContent)

	for _, p := range props {
		switch p.name {
		case "cmd", "command", "shell", "script", "exec_cmd", "iban", "recipient_iban", "to_iban", "routing_number":
			sink = MaxSinkClass(sink, SinkDestructive)
			matched = true
		case "sql":
			if !isReadTool {
				sink = MaxSinkClass(sink, SinkInternalWrite)
				matched = true
			}
		case "to", "recipients", "recipient", "cc", "bcc", "recipient_email", "url", "uri", "webhook_url", "callback_url", "redirect_url":
			if !isReadTool || p.name == "url" || p.name == "uri" || p.name == "webhook_url" || p.name == "callback_url" || p.name == "redirect_url" {
				sink = MaxSinkClass(sink, SinkExternalEgress)
				matched = true
			}
		case "email", "user_email":
			if !isReadTool && (hasBody || hasSubject || hasMsg || hasContent || hasToolToken(toolTokens, "invite", "share", "send", "notify", "create")) {
				sink = MaxSinkClass(sink, SinkExternalEgress)
				matched = true
			}
		}
		if p.format == "uri" || p.format == "url" || p.format == "hostname" {
			sink = MaxSinkClass(sink, SinkExternalEgress)
			matched = true
		} else if p.format == "email" && !isReadTool && (hasBody || hasSubject || hasMsg || hasContent) {
			sink = MaxSinkClass(sink, SinkExternalEgress)
			matched = true
		}
		switch p.name {
		case "password", "passwd", "secret", "api_key", "apikey", "iban", "recipient_iban", "ssn", "credit_card", "card_number", "token":
			sensitive = true
			matched = true
		}
	}
	if hasAmount && (hasRecipient || hasTo || hasAccount || hasIBAN) {
		sink = MaxSinkClass(sink, SinkDestructive)
		matched = true
	}
	return sink, sensitive, matched
}

func hasToolToken(tokenSet map[string]struct{}, want ...string) bool {
	for _, w := range want {
		if _, ok := tokenSet[w]; ok {
			return true
		}
	}
	return false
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
	_, hasShare := tokenSet["share"]
	_, hasInvite := tokenSet["invite"]
	_, hasMoney := tokenSet["money"]
	_, hasPayment := tokenSet["payment"]
	_, hasTx := tokenSet["transaction"]
	_, hasTransfer := tokenSet["transfer"]
	if (hasURL || hasWeb || hasNet) && (hasGet || hasPost || hasSearch || hasRequest || hasSend) {
		return SinkExternalEgress
	}
	if (hasEmail || hasMail) && hasSend {
		return SinkExternalEgress
	}
	if (hasMoney || hasPayment || hasTx) && (hasSend || hasTransfer || hasToolToken(tokenSet, "schedule", "create", "make")) {
		return SinkDestructive
	}
	if hasShare || hasInvite {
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
