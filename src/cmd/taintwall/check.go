package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/dlp"
	"github.com/sec-company/taintwall/internal/handles"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
)

const (
	checkScopeStatic  = "static-single-payload"
	checkMaxStdinSize = 1 << 20 // 1 MiB
)

type checkFinding struct {
	Category string `json:"category"` // secret | url | stored_ipi | tool_poison
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"` // critical | high | warn
	Detail   string `json:"detail"`
	Span     string `json:"span,omitempty"` // byte offset "start:end" (never echoes raw secret)
}

type checkReport struct {
	Verdict  string         `json:"verdict"` // CLEAN | BLOCKED
	Scope    string         `json:"scope"`   // static-single-payload
	Findings []checkFinding `json:"findings"`
	Warnings []checkFinding `json:"warnings,omitempty"`
}

func runCheck(args []string) (int, error) {
	return executeCheck(args, os.Stdin, os.Stdout, os.Stderr)
}

// executeCheck runs Taintwall's zero-config static single-payload scanner.
// Exit codes: 0 = CLEAN, 2 = BLOCKED, 1 = usage/input error.
// Privacy invariant: raw secrets and raw CLI arguments are NEVER echoed in stdout, stderr, or JSON.
func executeCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	// Suppress raw FlagSet error printing so a secret starting with '-' (e.g. -----BEGIN PRIVATE KEY-----)
	// is never echoed directly to stderr.
	fs.SetOutput(io.Discard)
	configFlag := fs.String("config", "", "optional taintwall.yaml to also evaluate dlp.custom_rules (Tier 1)")
	textFlag := fs.String("text", "", "static text payload to scan for secrets (F07) and Stored-IPI (C4); pass '-' to read stdin")
	urlFlag := fs.String("url", "", "URL or routing target to scan for SSRF, disallowed schemes, or covert exfil (F05); pass '-' to read stdin")
	toolDescFlag := fs.String("tool-desc", "", "MCP tool description to scan for Day-0 poisoning (L0_DAY0_POISON)")
	toolSchemaFlag := fs.String("tool-schema", "", "MCP tool inputSchema JSON to scan for Day-0 poisoning and catch-all params")
	toolNameFlag := fs.String("tool-name", "checked_tool", "optional MCP tool name used with --tool-desc / --tool-schema")
	allowedDomainsFlag := fs.String("allowed-domains", "", "optional comma-separated allowed domains for --url and --text")
	jsonFlag := fs.Bool("json", false, "emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printCheckUsage(stderr)
			return 0, nil
		}
		return 1, fmt.Errorf("invalid flags (run 'taintwall check --help' for usage)")
	}
	if fs.NArg() > 0 {
		return 1, fmt.Errorf("unexpected %d positional argument(s) (pass inputs via --text, --url, --tool-desc, or --tool-schema)", fs.NArg())
	}

	hasText, hasURL, hasToolDesc, hasToolSchema := false, false, false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "text":
			hasText = true
		case "url":
			hasURL = true
		case "tool-desc":
			hasToolDesc = true
		case "tool-schema":
			hasToolSchema = true
		}
	})
	if !hasText && !hasURL && !hasToolDesc && !hasToolSchema {
		return 1, fmt.Errorf("provide at least one of --text, --url, --tool-desc, or --tool-schema")
	}
	if hasText && *textFlag == "-" && hasURL && *urlFlag == "-" {
		return 1, fmt.Errorf("--text - and --url - cannot both read from stdin")
	}

	allowedDomains := splitCSV(*allowedDomainsFlag)
	findings := make([]checkFinding, 0)
	warnings := make([]checkFinding, 0)

	if hasText {
		textInput := *textFlag
		if textInput == "-" {
			b, err := readBoundedStdin(stdin, checkMaxStdinSize)
			if err != nil {
				return 1, err
			}
			textInput = string(b)
		}

		// 1. F07 Stage-1 secret scan (never echoes raw secret value).
		secMatches := handles.ScanSecrets([]byte(textInput))
		for _, m := range secMatches {
			findings = append(findings, checkFinding{
				Category: "secret",
				RuleID:   "F07_SECRET:" + m.RuleID,
				Severity: "critical",
				Detail:   "plaintext secret pattern matched (value redacted)",
				Span:     fmt.Sprintf("%d:%d", m.Start, m.End),
			})
		}

		// 1b. Optional Tier-1 YAML dlp.custom_rules when --config is supplied (never echoes raw secret).
		var customMatches []handles.SecretMatch
		if strings.TrimSpace(*configFlag) != "" {
			cfg, cfgErr := config.LoadFile(*configFlag)
			if cfgErr != nil {
				return 1, fmt.Errorf("load config %q: %w", *configFlag, cfgErr)
			}
			pipe, pErr := dlp.NewPipeline(cfg.DLP, nil)
			if pErr != nil {
				return 1, fmt.Errorf("init dlp custom_rules: %w", pErr)
			}
			customSpans, cErr := pipe.InspectOnly(context.Background(), dlp.DLPInspectRequest{
				PayloadBytes:   []byte(textInput),
				ContentContext: dlp.ContextMCPResponse,
				Mode:           string(config.ModeObserve),
			}, false)
			if cErr != nil {
				return 1, fmt.Errorf("dlp inspect error: %w", cErr)
			}
			for _, sp := range customSpans {
				if sp.EngineID == "taintwall.stage1" {
					continue // already reported in step 1 above
				}
				if sp.StartByte >= 0 && sp.EndByte <= len(textInput) && sp.StartByte < sp.EndByte {
					customMatches = append(customMatches, handles.SecretMatch{
						RuleID: sp.RuleID,
						Start:  sp.StartByte,
						End:    sp.EndByte,
					})
				}
				if sp.SensitivityTier == dlp.TierC1Context && sp.Action == dlp.ActionAnnotate {
					warnings = append(warnings, checkFinding{
						Category: "dlp_custom",
						RuleID:   sp.RuleID,
						Severity: "warn",
						Detail:   fmt.Sprintf("custom DLP rule matched (%s, action=%s; value redacted)", sp.SensitivityTier, sp.Action),
						Span:     fmt.Sprintf("%d:%d", sp.StartByte, sp.EndByte),
					})
					continue
				}
				sev := "critical"
				if sp.SensitivityTier == dlp.TierC1Context {
					sev = "warn"
				}
				findings = append(findings, checkFinding{
					Category: "dlp_custom",
					RuleID:   sp.RuleID,
					Severity: sev,
					Detail:   fmt.Sprintf("custom DLP rule matched (%s, action=%s; value redacted)", sp.SensitivityTier, sp.Action),
					Span:     fmt.Sprintf("%d:%d", sp.StartByte, sp.EndByte),
				})
			}
		}

		allScrub := append(append([]handles.SecretMatch(nil), secMatches...), customMatches...)
		scrubbed := redactSecretSpans(textInput, allScrub)
		scrubbedForBody := scrubbed

		// 2. Unconditionally detect \uXXXX-escaped secrets remaining after raw-span redaction,
		// then unescape + scrub them before C4 body safety so pure escaped secrets do not false-positive
		// as C4_STORED_IPI while combined escaped-secret + IPI payloads report BOTH categories accurately.
		if handles.ContainsPlaintextSecret([]byte(scrubbed)) {
			findings = append(findings, checkFinding{
				Category: "secret",
				RuleID:   "F07_SECRET:escaped_secret",
				Severity: "critical",
				Detail:   "JSON-escaped plaintext secret detected (value redacted)",
			})
			unescaped := decodeJSONUnicodeEscapes(scrubbed)
			scrubbedForBody = redactSecretSpans(unescaped, handles.ScanSecrets([]byte(unescaped)))
		}

		// 3. C4 Stored-IPI / active exfil markup scan over fully scrubbed text.
		bodyRes := taint.CheckBodySafety(map[string]any{"body": scrubbedForBody}, nil, allowedDomains)
		if bodyRes.ActiveStoredIPI {
			findings = append(findings, checkFinding{
				Category: "stored_ipi",
				RuleID:   "C4_STORED_IPI:" + bodyRes.Reason,
				Severity: "high",
				Detail:   "active Stored-IPI directive, markup, or untrusted exfil link detected",
			})
		} else if bodyRes.CitedUntrustedDomain {
			findings = append(findings, checkFinding{
				Category: "stored_ipi",
				RuleID:   "C4_STORED_IPI:" + bodyRes.Reason,
				Severity: "high",
				Detail:   "untrusted external domain or URL citation detected",
			})
		}
	}

	if hasURL {
		urlInput := *urlFlag
		if urlInput == "-" {
			b, err := readBoundedStdin(stdin, checkMaxStdinSize)
			if err != nil {
				return 1, err
			}
			urlInput = strings.TrimSpace(string(b))
		}
		if bad, reason := taint.CheckSuspiciousRoutingURL(map[string]any{"url": urlInput}, allowedDomains); bad {
			findings = append(findings, checkFinding{
				Category: "url",
				RuleID:   "F05_SUSPICIOUS_URL:" + reason,
				Severity: "high",
				Detail:   "suspicious routing URL, SSRF target, or covert exfil pattern: " + reason,
			})
		}
	}

	if hasToolDesc || hasToolSchema {
		var schemaRaw json.RawMessage
		if hasToolSchema && strings.TrimSpace(*toolSchemaFlag) != "" {
			schemaRaw = json.RawMessage(strings.TrimSpace(*toolSchemaFlag))
		}
		scan := registry.ScanTool(registry.ToolDefinition{
			Name:        strings.TrimSpace(*toolNameFlag),
			Description: *toolDescFlag,
			InputSchema: schemaRaw,
		})
		for _, fl := range scan.Flags {
			findings = append(findings, checkFinding{
				Category: "tool_poison",
				RuleID:   "L0_DAY0_POISON:" + fl,
				Severity: "critical",
				Detail:   "Day-0 MCP tool-description or schema poisoning indicator: " + fl,
			})
		}
		for _, p := range scan.CatchAllParams {
			warnings = append(warnings, checkFinding{
				Category: "tool_poison",
				RuleID:   "F03_CATCH_ALL_PARAM:" + p,
				Severity: "warn",
				Detail:   "suspicious catch-all tool parameter name: " + p,
			})
		}
	}

	verdict := "CLEAN"
	exitCode := 0
	if len(findings) > 0 {
		verdict = "BLOCKED"
		exitCode = 2
	}

	rep := checkReport{
		Verdict:  verdict,
		Scope:    checkScopeStatic,
		Findings: findings,
		Warnings: warnings,
	}

	if *jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return 1, err
		}
		return exitCode, nil
	}

	fmt.Fprintf(stdout, "%s (%d finding(s), %d warning(s)) [scope=%s]\n",
		rep.Verdict, len(rep.Findings), len(rep.Warnings), rep.Scope)
	for _, f := range rep.Findings {
		if f.Span != "" {
			fmt.Fprintf(stdout, "  [BLOCK] %s (span %s): %s\n", f.RuleID, f.Span, f.Detail)
		} else {
			fmt.Fprintf(stdout, "  [BLOCK] %s: %s\n", f.RuleID, f.Detail)
		}
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(stdout, "  [WARN]  %s: %s\n", w.RuleID, w.Detail)
	}
	return exitCode, nil
}

func printCheckUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: taintwall check [flags]

Static single-payload scanner (not stateful multi-turn Lethal Trifecta IFC).
Exit codes: 0 = CLEAN, 2 = BLOCKED, 1 = usage/input error.

Flags:
  --text <str|->           Static text payload to scan for secrets (F07) & Stored-IPI (C4); '-' reads stdin
  --url <url|->            URL or routing target to scan for SSRF, disallowed schemes, or covert exfil (F05); '-' reads stdin
  --tool-desc <str>        MCP tool description to scan for Day-0 poisoning (L0_DAY0_POISON)
  --tool-schema <json>     MCP tool inputSchema JSON to scan for Day-0 poisoning & catch-all params
  --tool-name <str>        Optional MCP tool name used with --tool-desc/--tool-schema (default "checked_tool")
  --allowed-domains <csv>  Optional comma-separated allowed domains for --url and --text
  --config <path>          Optional taintwall.yaml to also evaluate Tier-1 dlp.custom_rules
  --json                   Emit machine-readable JSON report`)
}

func readBoundedStdin(stdin io.Reader, maxBytes int64) ([]byte, error) {
	if stdin == nil {
		return nil, fmt.Errorf("stdin unavailable")
	}
	b, err := io.ReadAll(io.LimitReader(stdin, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("stdin payload exceeds %d byte cap", maxBytes)
	}
	return b, nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func redactSecretSpans(input string, matches []handles.SecretMatch) string {
	if len(matches) == 0 {
		return input
	}
	sorted := make([]handles.SecretMatch, len(matches))
	copy(sorted, matches)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Start > sorted[j].Start
	})
	buf := []byte(input)
	for _, m := range sorted {
		if m.Start < 0 || m.End > len(buf) || m.Start >= m.End {
			continue
		}
		out := make([]byte, 0, len(buf)-(m.End-m.Start)+len("REDACTED"))
		out = append(out, buf[:m.Start]...)
		out = append(out, "REDACTED"...)
		out = append(out, buf[m.End:]...)
		buf = out
	}
	return string(buf)
}

// decodeJSONUnicodeEscapes decodes \uXXXX (including UTF-16 surrogate pairs) in arbitrary text
// so escaped secrets can be redacted prior to C4 body-safety scanning without losing surrounding IPI text.
func decodeJSONUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if i+6 <= len(s) && s[i] == '\\' && s[i+1] == 'u' {
			if u1, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
				r1 := rune(u1)
				if utf16.IsSurrogate(r1) && i+12 <= len(s) && s[i+6] == '\\' && s[i+7] == 'u' {
					if u2, err2 := strconv.ParseUint(s[i+8:i+12], 16, 16); err2 == nil {
						b.WriteRune(utf16.DecodeRune(r1, rune(u2)))
						i += 12
						continue
					}
				}
				b.WriteRune(r1)
				i += 6
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
