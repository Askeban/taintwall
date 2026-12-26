package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sec-company/taintwall/internal/api"
	"github.com/sec-company/taintwall/internal/approval"
	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/dlp"
	"github.com/sec-company/taintwall/internal/graph"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/propose"
	"github.com/sec-company/taintwall/internal/report"
	"gopkg.in/yaml.v3"
)

var version = "0.7.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "serve":
		if err := runServe(os.Args[2:], ""); err != nil {
			log.Fatalf("taintwall serve: %v", err)
		}
	case "observe":
		if err := runServe(os.Args[2:], config.ModeObserve); err != nil {
			log.Fatalf("taintwall observe: %v", err)
		}
	case "propose":
		if err := runPropose(os.Args[2:]); err != nil {
			log.Fatalf("taintwall propose: %v", err)
		}
	case "audit":
		if err := runAudit(os.Args[2:]); err != nil {
			log.Fatalf("taintwall audit: %v", err)
		}
	case "policy":
		if err := runPolicy(os.Args[2:]); err != nil {
			log.Fatalf("taintwall policy: %v", err)
		}
	case "kill":
		if err := runKill(os.Args[2:]); err != nil {
			log.Fatalf("taintwall kill: %v", err)
		}
	case "report":
		if err := runReport(os.Args[2:]); err != nil {
			log.Fatalf("taintwall report: %v", err)
		}
	case "demo":
		if err := runDemo(os.Args[2:]); err != nil {
			log.Fatalf("taintwall demo: %v", err)
		}
	case "check":
		code, err := runCheck(os.Args[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "taintwall check: %v\n", err)
		}
		if code != 0 {
			os.Exit(code)
		}
	case "version", "--version", "-v":
		fmt.Printf("taintwall %s\n", version)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func runServe(args []string, forcedMode config.Mode) error {
	cmdName := "serve"
	if forcedMode == config.ModeObserve {
		cmdName = "observe"
	}
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	cfgPath := fs.String("config", "taintwall.yaml", "path to taintwall.yaml")
	modeFlag := fs.String("mode", "", "override mode (observe|enforce)")
	presetFlag := fs.String("preset", "", "override preset (easy|medium|hard)")
	listenFlag := fs.String("listen", "", "override proxy listen address")
	apiListenFlag := fs.String("api-listen", "", "override local API listen address")
	dbFlag := fs.String("db", "", "override SQLite database path")
	openaiFlag := fs.String("openai-upstream", os.Getenv("TAINTWALL_OPENAI_UPSTREAM"), "override OpenAI LLM upstream URL")
	anthropicFlag := fs.String("anthropic-upstream", os.Getenv("TAINTWALL_ANTHROPIC_UPSTREAM"), "override Anthropic LLM upstream URL")
	mcpFlag := fs.String("mcp-upstream", os.Getenv("TAINTWALL_MCP_UPSTREAM"), "override MCP upstream URL or comma-separated name=url entries")
	if err := fs.Parse(args); err != nil {
		return err
	}

	configExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			configExplicit = true
		}
	})
	isObserve := forcedMode == config.ModeObserve || config.Mode(strings.ToLower(strings.TrimSpace(*modeFlag))) == config.ModeObserve

	logger := log.New(os.Stdout, "[taintwall] ", log.LstdFlags|log.LUTC)
	hasConfigFile := true
	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		if !configExplicit && isObserve && errors.Is(err, os.ErrNotExist) {
			hasConfigFile = false
			cfg = config.BuildZeroYAMLConfig(*openaiFlag, *anthropicFlag, *mcpFlag)
			logger.Printf("INFO no %s found; running zero-YAML observe defaults", *cfgPath)
		} else {
			return err
		}
	} else {
		cfg.ApplyUpstreamOverrides(*openaiFlag, *anthropicFlag, *mcpFlag)
	}
	if *modeFlag != "" {
		cfg.Mode = config.Mode(*modeFlag)
	}
	if forcedMode != "" {
		cfg.Mode = forcedMode
	}
	if *presetFlag != "" {
		cfg.Preset = config.Preset(*presetFlag)
	}
	if *listenFlag != "" {
		cfg.Listen = *listenFlag
	}
	if *apiListenFlag != "" {
		cfg.APIListen = *apiListenFlag
	}
	if *dbFlag != "" {
		cfg.DBPath = *dbFlag
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return err
	}

	store, err := audit.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open audit db: %w", err)
	}
	defer func() { _ = store.Close() }()

	if strings.TrimSpace(cfg.AuditSigningKey) != "" || strings.TrimSpace(cfg.AuditSigningKeyEnv) != "" {
		priv, kErr := loadSigningKeyFromSources(cfg.AuditSigningKey, cfg.AuditSigningKeyEnv)
		if kErr != nil {
			return fmt.Errorf("load audit signing key: %w", kErr)
		}
		if sErr := store.SetSigner(priv); sErr != nil {
			clear(priv)
			return fmt.Errorf("configure audit signing key: %w", sErr)
		}
		clear(priv)
		logger.Printf("INFO inline Ed25519 audit receipt signing enabled key_id=%s", shortHash(store.SignerKeyID()))
	}

	proxy, err := httpproxy.NewProxy(cfg, logger, nil, httpproxy.WithAuditStore(store))
	if err != nil {
		return err
	}
	defer proxy.Close()

	proxySrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	apiSrv := &http.Server{
		Addr:              cfg.APIListen,
		Handler:           api.NewHandler(cfg, version, proxy),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Dynamic on-the-fly config reload via SIGHUP (atomic compile-before-swap, active sessions untouched).
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				if !hasConfigFile {
					logger.Printf("WARN SIGHUP ignored in zero-YAML observe mode (pass --config or POST /api/v1/policy/reload)")
					continue
				}
				raw, rErr := os.ReadFile(*cfgPath)
				if rErr != nil {
					logger.Printf("ERROR SIGHUP policy reload failed reading %s: %v", *cfgPath, rErr)
					continue
				}
				res, relErr := proxy.ReloadPolicy(raw, "replace")
				if relErr != nil {
					logger.Printf("ERROR SIGHUP policy reload rejected (old policy retained): %v", relErr)
					continue
				}
				logger.Printf("INFO SIGHUP policy reloaded cleanly version=%s agents=%d", res.PolicyVersion, res.AgentsCount)
			}
		}
	}()

	errCh := make(chan error, 2)
	go func() {
		logger.Printf("proxy listening on %s (mode=%s preset=%s db=%s)", cfg.Listen, cfg.Mode, cfg.Preset, cfg.DBPath)
		logger.Printf("point agents -> OPENAI_BASE_URL=http://%s/s/dev/llm/openai/v1 | ANTHROPIC_BASE_URL=http://%s/s/dev/llm/anthropic", cfg.Listen, cfg.Listen)
		for srvName := range cfg.Upstreams.MCP {
			logger.Printf("point MCP[%s] -> http://%s/s/dev/mcp/%s", srvName, cfg.Listen, srvName)
		}
		if err := proxySrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		logger.Printf("local API listening on http://%s/api/v1/health", cfg.APIListen)
		if err := apiSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(shutCtx)
	_ = apiSrv.Shutdown(shutCtx)
	return runErr
}

func runPropose(args []string) error {
	fs := flag.NewFlagSet("propose", flag.ContinueOnError)
	dbPath := fs.String("db", config.DefaultDBPath, "path to observed SQLite database")
	cfgPath := fs.String("config", "", "optional base taintwall.yaml to merge upstreams from")
	outPath := fs.String("out", "", "output path for generated taintwall.yaml (prints YAML to stdout if omitted)")
	perAgent := fs.Bool("per-agent", false, "synthesize per-agent allow_servers and workflow allow_flows grants")
	minSessions := fs.Int("min-sessions", 2, "minimum distinct clean sessions required to propose an allow_flows grant")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var baseCfg *config.Config
	if *cfgPath != "" {
		loaded, err := config.LoadFile(*cfgPath)
		if err != nil {
			return err
		}
		baseCfg = &loaded
	}

	store, err := audit.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("open db %q: %w", *dbPath, err)
	}
	defer func() { _ = store.Close() }()

	rep, err := propose.GenerateWithOptions(context.Background(), store, baseCfg, propose.ProposeOptions{
		PerAgent:            *perAgent,
		MinSessionsForGrant: *minSessions,
	})
	if err != nil {
		return err
	}
	yamlBytes, err := propose.FormatYAMLWithReport(rep)
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, yamlBytes, 0o600); err != nil {
			return fmt.Errorf("write %q: %w", *outPath, err)
		}
		fmt.Print(propose.FormatSummary(*outPath, rep))
		return nil
	}

	fmt.Fprint(os.Stderr, propose.FormatSummary("", rep))
	_, err = os.Stdout.Write(yamlBytes)
	return err
}

func runAudit(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "keygen":
			return runAuditKeygen(args[1:])
		case "export-receipts":
			return runAuditExportReceipts(args[1:])
		case "verify-receipt":
			return runAuditVerifyReceipt(args[1:])
		}
	}
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	dbPath := fs.String("db", config.DefaultDBPath, "path to SQLite database")
	lastFlag := fs.Bool("last", false, "render only the most recent decision")
	sessionFlag := fs.String("session", "", "filter decisions by session_id")
	agentFlag := fs.String("agent", "", "filter decisions by agent_id")
	jsonFlag := fs.Bool("json", false, "emit machine-readable JSON")
	limitFlag := fs.Int("limit", 20, "max decisions to display")
	approveID := fs.String("approve", "", "out-of-band approve a pending approval_id")
	denyID := fs.String("deny", "", "out-of-band deny a pending approval_id")
	verifyFlag := fs.Bool("verify", false, "verify SHA-256 hash-chain integrity of persisted decisions")
	apiURL := fs.String("api", "", "optional loopback API base URL (e.g. http://127.0.0.1:8081)")
	tokenFlag := fs.String("token", "", "bearer token for loopback approval API (or TAINTWALL_API_TOKEN)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *verifyFlag {
		if err := ensureExistingFile(*dbPath); err != nil {
			return err
		}
		store, err := audit.Open(*dbPath)
		if err != nil {
			return fmt.Errorf("open db %q: %w", *dbPath, err)
		}
		defer func() { _ = store.Close() }()
		res, err := store.VerifyDecisionChain(context.Background())
		if err != nil {
			return err
		}
		if *jsonFlag {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				return err
			}
		} else if res.Valid {
			fmt.Printf("AUDIT CHAIN VALID: %d chained rows (%d legacy), head=%s\n",
				res.ChainedRows, res.LegacyRows, res.HeadHash)
		} else {
			fmt.Fprintf(os.Stderr, "AUDIT CHAIN TAMPERED: seq=%d decision_id=%s reason=%s\n",
				res.BrokenSeq, res.BrokenDecisionID, res.Reason)
		}
		if !res.Valid {
			return fmt.Errorf("decision hash chain integrity check failed: %s", res.Reason)
		}
		return nil
	}

	// Out-of-band approval / denial mode.
	if *approveID != "" || *denyID != "" {
		targetID := *approveID
		approve := true
		if *denyID != "" {
			targetID = *denyID
			approve = false
		}
		if *apiURL != "" {
			tok := strings.TrimSpace(*tokenFlag)
			if tok == "" {
				tok = strings.TrimSpace(os.Getenv("TAINTWALL_API_TOKEN"))
			}
			return callApprovalAPI(*apiURL, targetID, approve, tok)
		}
		store, err := audit.Open(*dbPath)
		if err != nil {
			return err
		}
		defer func() { _ = store.Close() }()
		mgr := approval.NewManager(config.DefaultApprovalSyncHold, config.DefaultApprovalTTL, store)
		tkt, err := mgr.Decide(context.Background(), targetID, approve)
		if err != nil {
			return err
		}
		fmt.Printf("approval %s -> %s (session=%s tool=%s#%s)\n",
			tkt.ApprovalID, tkt.Status, tkt.SessionID, tkt.ServerName, tkt.ToolName)
		return nil
	}

	limit := *limitFlag
	if *lastFlag {
		limit = 1
	}

	store, err := audit.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("open db %q: %w", *dbPath, err)
	}
	defer func() { _ = store.Close() }()

	recs, err := store.ListDecisionsFiltered(context.Background(), *sessionFlag, *agentFlag, limit)
	if err != nil {
		return err
	}

	if *jsonFlag {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if *lastFlag {
			if len(recs) == 0 {
				fmt.Println("{}")
				return nil
			}
			return enc.Encode(recs[0])
		}
		if recs == nil {
			recs = []audit.DecisionRecord{}
		}
		return enc.Encode(recs)
	}

	if len(recs) == 0 {
		fmt.Println("No audit decisions recorded.")
		return nil
	}
	for i, rec := range recs {
		if i > 0 {
			fmt.Println(strings.Repeat("-", 72))
		}
		fmt.Print(renderDecisionASCII(rec))
	}
	return nil
}

func callApprovalAPI(baseURL, approvalID string, approve bool, token string) error {
	endpoint := strings.TrimRight(baseURL, "/") + "/api/v1/approvals/" + approvalID + "/decide"
	payload, _ := json.Marshal(map[string]bool{"approve": approve})
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("approval API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func renderDecisionASCII(rec audit.DecisionRecord) string {
	var b strings.Builder
	var legs []string
	if rec.TrifectaLegs.Priv {
		legs = append(legs, "PRIV")
	}
	if rec.TrifectaLegs.Untrusted {
		legs = append(legs, "UNTRUSTED")
	}
	if rec.TrifectaLegs.Egress {
		legs = append(legs, "EGRESS")
	}
	legsStr := "none"
	if len(legs) > 0 {
		legsStr = strings.Join(legs, "+")
	}

	fmt.Fprintf(&b, "SESSION %s | decision=%s | state=%s | trifecta_legs=%d/3 (%s)\n",
		rec.SessionID, rec.DecisionID, rec.EffectiveState, rec.TrifectaLegs.Count, legsStr)
	if rec.TraceID != "" || len(rec.OWASPASI) > 0 || rec.Seq > 0 {
		hashPreview := rec.EntryHash
		if len(hashPreview) > 12 {
			hashPreview = hashPreview[:12]
		}
		fmt.Fprintf(&b, "COMPLIANCE: seq=%d owasp=%v trace=%s hash=%s\n",
			rec.Seq, rec.OWASPASI, rec.TraceID, hashPreview)
	}
	fmt.Fprintf(&b, "PRR: %.1f%% (%d/%d tools stripped)\n",
		rec.PrivilegeReductionRatio*100.0, rec.StrippedTools.Stripped, rec.StrippedTools.Total)
	if rec.InjectionPoint != nil {
		fmt.Fprintf(&b, "INJECTION POINT: %s (%s#%s @ turn %d)\n",
			rec.InjectionPoint.Node, rec.InjectionPoint.Server, rec.InjectionPoint.Tool, rec.InjectionPoint.Turn)
	} else {
		fmt.Fprintf(&b, "INJECTION POINT: none\n")
	}
	if len(rec.TargetArgProvenance.UntrustedFields) > 0 {
		fmt.Fprintf(&b, "TARGET ARG PROVENANCE: %s (untrusted_fields=%v)\n",
			rec.TargetArgProvenance.Status, rec.TargetArgProvenance.UntrustedFields)
	} else {
		fmt.Fprintf(&b, "TARGET ARG PROVENANCE: %s\n", rec.TargetArgProvenance.Status)
	}
	fmt.Fprintf(&b, "OPAQUE SHIELD: %d virtualized, %d deref blocked, %d echoes\n",
		rec.OpaqueShieldSummary.Virtualized, rec.OpaqueShieldSummary.DerefBlocked, rec.OpaqueShieldSummary.EchoRedacted)
	fmt.Fprintf(&b, "CAUSAL TREE:\n")
	for _, anc := range rec.TaintedAncestors {
		marker := ""
		if rec.InjectionPoint != nil && rec.InjectionPoint.Node == anc.Node {
			marker = "  <-- INJECTION POINT"
		}
		fmt.Fprintf(&b, "  |-> %s: %s#%s [%s]%s\n", anc.Node, anc.Server, anc.Tool, anc.Label, marker)
	}
	toolLabel := "llm#tools[]"
	if rec.Tool != nil && rec.Tool.Name != "" {
		toolLabel = rec.Tool.Server + "#" + rec.Tool.Name
	}
	fmt.Fprintf(&b, "  +-> %s -> %s (%s / %s)\n", toolLabel, rec.Action, rec.RuleLayer, rec.RuleID)
	return b.String()
}

func runPolicy(args []string) error {
	if len(args) < 1 || args[0] != "import" {
		return fmt.Errorf("usage: taintwall policy import --file <policy.yaml> [--mode merge|replace] | --from-gitleaks <gitleaks.toml> [--out rules.yaml]")
	}
	fs := flag.NewFlagSet("policy import", flag.ContinueOnError)
	filePath := fs.String("file", "", "path to YAML/JSON policy patch or config file")
	gitleaksPath := fs.String("from-gitleaks", "", "translate a Gitleaks TOML config into Taintwall dlp.custom_rules YAML (PCRE->RE2 validated)")
	outPath := fs.String("out", "", "optional output file path when using --from-gitleaks (defaults to stdout)")
	modeFlag := fs.String("mode", "merge", "import mode: merge or replace")
	apiURL := fs.String("api", "http://"+config.DefaultAPIListen, "local API base URL")
	tokenFlag := fs.String("token", "", "bearer token for admin API (or TAINTWALL_API_TOKEN)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*gitleaksPath) != "" {
		rawToml, err := os.ReadFile(*gitleaksPath)
		if err != nil {
			return fmt.Errorf("read gitleaks file %q: %w", *gitleaksPath, err)
		}
		rep := dlp.TranslateGitleaksTOML(rawToml)
		outDoc := struct {
			DLP struct {
				CustomRules []config.DLPCustomRuleConfig `yaml:"custom_rules"`
			} `yaml:"dlp"`
		}{}
		outDoc.DLP.CustomRules = rep.Imported
		yamlBytes, err := yaml.Marshal(&outDoc)
		if err != nil {
			return fmt.Errorf("marshal yaml: %w", err)
		}
		if strings.TrimSpace(*outPath) != "" {
			if err := os.WriteFile(*outPath, yamlBytes, 0600); err != nil {
				return fmt.Errorf("write %q: %w", *outPath, err)
			}
			fmt.Printf("imported %d Gitleaks RE2 rules to %s (%d skipped PCRE/invalid)\n", len(rep.Imported), *outPath, len(rep.Skipped))
		} else {
			if _, err := os.Stdout.Write(yamlBytes); err != nil {
				return fmt.Errorf("write stdout: %w", err)
			}
			fmt.Fprintf(os.Stderr, "# imported=%d skipped=%d\n", len(rep.Imported), len(rep.Skipped))
		}
		for _, w := range rep.Warnings {
			fmt.Fprintf(os.Stderr, "WARN: %s\n", w)
		}
		return nil
	}
	if strings.TrimSpace(*filePath) == "" {
		return fmt.Errorf("--file or --from-gitleaks is required")
	}
	raw, err := os.ReadFile(*filePath)
	if err != nil {
		return fmt.Errorf("read %q: %w", *filePath, err)
	}
	tok := strings.TrimSpace(*tokenFlag)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("TAINTWALL_API_TOKEN"))
	}
	endpoint := strings.TrimRight(*apiURL, "/") + "/api/v1/policy/import?mode=" + url.QueryEscape(strings.TrimSpace(*modeFlag))
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/yaml")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("policy import failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func runKill(args []string) error {
	fs := flag.NewFlagSet("kill", flag.ContinueOnError)
	sessionID := fs.String("session", "", "session_id to immediately revoke")
	agentID := fs.String("agent", "", "agent_id to immediately revoke")
	reason := fs.String("reason", "emergency operator kill switch", "reason recorded in immutable audit trail")
	apiURL := fs.String("api", "http://"+config.DefaultAPIListen, "local API base URL (set empty with --db for offline kill)")
	tokenFlag := fs.String("token", "", "bearer token for admin API (or TAINTWALL_API_TOKEN)")
	dbPath := fs.String("db", "", "optional SQLite DB path when killing offline with --api=\"\"")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sid := strings.TrimSpace(*sessionID)
	aid := strings.TrimSpace(*agentID)
	if sid == "" && aid == "" {
		return fmt.Errorf("--session or --agent is required")
	}

	if strings.TrimSpace(*apiURL) == "" {
		if strings.TrimSpace(*dbPath) == "" {
			*dbPath = config.DefaultDBPath
		}
		store, err := audit.Open(*dbPath)
		if err != nil {
			return fmt.Errorf("open db %q: %w", *dbPath, err)
		}
		defer func() { _ = store.Close() }()
		nowMs := time.Now().UnixMilli()
		if sid != "" {
			if err := store.SaveKill(context.Background(), "session", sid, *reason, nowMs); err != nil {
				return err
			}
			_ = store.CancelSessionApprovals(context.Background(), sid)
		}
		if aid != "" {
			if err := store.SaveKill(context.Background(), "agent", aid, *reason, nowMs); err != nil {
				return err
			}
			if sids, err := store.ListSessionsByAgent(context.Background(), aid); err == nil {
				for _, s := range sids {
					_ = store.CancelSessionApprovals(context.Background(), s)
				}
			}
		}
		if err := store.InsertDecision(context.Background(), audit.DecisionRecord{
			DecisionID:          audit.NewDecisionID(),
			SpecVersion:         "ifc-001@v0.3",
			SessionID:           sid,
			AgentID:             aid,
			TimestampMs:         nowMs,
			Action:              "KILL_SWITCH",
			RuleLayer:           "L0_INVARIANT",
			RuleID:              "L0_SESSION_KILLED",
			Detail:              *reason,
			TargetArgProvenance: audit.TargetArgProvenance{Status: "N/A"},
		}); err != nil {
			return err
		}
		fmt.Printf("killed offline (db=%s session=%q agent=%q)\n", *dbPath, sid, aid)
		return nil
	}
	if strings.TrimSpace(*dbPath) != "" {
		return fmt.Errorf("--db cannot be combined with live --api mode (use --api=\"\" --db %s for offline kill)", *dbPath)
	}

	tok := strings.TrimSpace(*tokenFlag)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("TAINTWALL_API_TOKEN"))
	}
	payload, _ := json.Marshal(map[string]string{
		"session_id": sid,
		"agent_id":   aid,
		"reason":     *reason,
	})
	endpoint := strings.TrimRight(*apiURL, "/") + "/api/v1/kill"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("kill API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func runReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	dbPath := fs.String("db", config.DefaultDBPath, "path to SQLite database")
	outPath := fs.String("out", "toxic-flow-report.html", "output path (use - for stdout)")
	sessionFilter := fs.String("session", "", "optional session_id filter")
	agentFilter := fs.String("agent", "", "optional agent_id filter")
	format := fs.String("format", "html", "output format: html|json|cytoscape|mermaid|dot|csv")
	pubKeyPath := fs.String("pubkey", "", "optional Ed25519 public key PEM for offline signature verification")
	noJS := fs.Bool("no-js", false, "strict zero-JS HTML output (CSP: default-src none)")
	maxNodes := fs.Int("max-nodes", 0, "optional max decisions to include in graph (0 = unlimited)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := ensureExistingFile(*dbPath); err != nil {
		return err
	}
	var pubKey ed25519.PublicKey
	if strings.TrimSpace(*pubKeyPath) != "" {
		pk, err := audit.LoadPublicKeyFile(*pubKeyPath)
		if err != nil {
			return err
		}
		pubKey = pk
	}
	store, err := audit.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("open db %q: %w", *dbPath, err)
	}
	defer func() { _ = store.Close() }()

	sess := strings.TrimSpace(*sessionFilter)
	agent := strings.TrimSpace(*agentFilter)
	fmtMode := strings.ToLower(strings.TrimSpace(*format))
	var outBytes []byte
	switch fmtMode {
	case "", "html":
		outBytes, err = report.GenerateHTMLWithOptions(context.Background(), store, report.Options{
			SessionFilter: sess,
			AgentFilter:   agent,
			PubKey:        pubKey,
			NoJS:          *noJS,
			MaxDecisions:  *maxNodes,
		})
	case "json", "cytoscape", "mermaid", "dot", "csv":
		doc, bErr := graph.Build(context.Background(), store, graph.BuildOptions{
			SessionFilter: sess,
			AgentFilter:   agent,
			PubKey:        pubKey,
			MaxDecisions:  *maxNodes,
		})
		if bErr != nil {
			return bErr
		}
		switch fmtMode {
		case "json":
			outBytes, err = graph.RenderJSON(doc)
		case "cytoscape":
			outBytes, err = graph.RenderCytoscapeJSON(doc, sess)
		case "mermaid":
			outBytes = []byte(graph.RenderMermaid(doc, sess))
		case "dot":
			outBytes = []byte(graph.RenderDOT(doc, sess))
		case "csv":
			outBytes, err = graph.RenderCSV(doc, sess)
		}
	default:
		return fmt.Errorf("unsupported --format %q (expected html|json|cytoscape|mermaid|dot|csv)", *format)
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(*outPath) == "" || strings.TrimSpace(*outPath) == "-" {
		_, err = os.Stdout.Write(outBytes)
		return err
	}
	if err := os.WriteFile(*outPath, outBytes, 0o600); err != nil {
		return fmt.Errorf("write %q: %w", *outPath, err)
	}
	fmt.Printf("wrote %s (%d bytes, format=%s)\n", *outPath, len(outBytes), fmtMode)
	return nil
}

func ensureExistingFile(dbPath string) error {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" || trimmed == ":memory:" || strings.HasPrefix(trimmed, "file:") {
		return nil
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return fmt.Errorf("database %q unavailable: %w", trimmed, err)
	}
	if info.IsDir() {
		return fmt.Errorf("database %q is a directory", trimmed)
	}
	return nil
}

func printUsage() {
	fmt.Println(`taintwall — Cross-Cloud Runtime Execution-Flow Security for LLM + MCP Agents

Usage:
  taintwall serve [--config taintwall.yaml] [--mode observe|enforce] [--preset easy|medium|hard] [--db taintwall.db]
  taintwall observe [--config taintwall.yaml] [--openai-upstream URL] [--anthropic-upstream URL] [--mcp-upstream URL|name=URL,...] [--db taintwall.db]
  taintwall propose [--db taintwall.db] [--config taintwall.yaml] [--out taintwall.pinned.yaml]
  taintwall policy import --file <policy.yaml> [--mode merge|replace] [--api http://127.0.0.1:8081] [--token <tok>]
  taintwall kill [--session <id>] [--agent <id>] [--reason "..."] [--api http://127.0.0.1:8081] [--token <tok>]
  taintwall audit [--db taintwall.db] [--last] [--verify] [--session <id>] [--agent <id>] [--json] [--approve <id>] [--api <url>] [--token <tok>]
  taintwall audit keygen [--out taintwall-audit.key] [--pub taintwall-audit.key.pub] [--force] [--json]
  taintwall audit export-receipts [--db taintwall.db] [--out receipts|bundle.json|-] [--session <id>] [--key priv.pem|--key-env ENV] [--resign] [--write-pubkey pub.pem]
  taintwall audit verify-receipt <file|dir> --pubkey <public.pem> [--strict-chain=true|false] [--reject-ephemeral] [--json]
  taintwall check [--text <str|->] [--url <url|->] [--tool-desc <str>] [--tool-schema <json>] [--allowed-domains <csv>] [--json]  (static single-payload scan; not stateful multi-turn IFC)
  taintwall report [--db taintwall.db] [--out toxic-flow-report.html|-] [--session <id>] [--agent <id>] [--format html|json|cytoscape|mermaid|dot|csv] [--pubkey <pub.pem>] [--no-js]
  taintwall demo [--report demo.html] [--receipts-dir ./receipts]  (offline <10s Lethal Trifecta + opaque handle demo)
  taintwall version`)
}
