package main

import (
	"bytes"
	"context"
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
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/propose"
)

const version = "0.2.0"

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
	case "demo":
		if err := runDemo(); err != nil {
			log.Fatalf("taintwall demo: %v", err)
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
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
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

	logger := log.New(os.Stdout, "[taintwall] ", log.LstdFlags|log.LUTC)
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

	rep, err := propose.Generate(context.Background(), store, baseCfg)
	if err != nil {
		return err
	}
	yamlBytes, err := propose.FormatYAML(rep.Config)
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
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	dbPath := fs.String("db", config.DefaultDBPath, "path to SQLite database")
	lastFlag := fs.Bool("last", false, "render only the most recent decision")
	sessionFlag := fs.String("session", "", "filter decisions by session_id")
	agentFlag := fs.String("agent", "", "filter decisions by agent_id")
	jsonFlag := fs.Bool("json", false, "emit machine-readable JSON")
	limitFlag := fs.Int("limit", 20, "max decisions to display")
	approveID := fs.String("approve", "", "out-of-band approve a pending approval_id")
	denyID := fs.String("deny", "", "out-of-band deny a pending approval_id")
	apiURL := fs.String("api", "", "optional loopback API base URL (e.g. http://127.0.0.1:8081)")
	tokenFlag := fs.String("token", "", "bearer token for loopback approval API (or TAINTWALL_API_TOKEN)")
	if err := fs.Parse(args); err != nil {
		return err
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
		return fmt.Errorf("usage: taintwall policy import --file <policy.yaml> [--mode merge|replace] [--api http://127.0.0.1:8081] [--token <tok>]")
	}
	fs := flag.NewFlagSet("policy import", flag.ContinueOnError)
	filePath := fs.String("file", "", "path to YAML/JSON policy patch or config file")
	modeFlag := fs.String("mode", "merge", "import mode: merge or replace")
	apiURL := fs.String("api", "http://"+config.DefaultAPIListen, "local API base URL")
	tokenFlag := fs.String("token", "", "bearer token for admin API (or TAINTWALL_API_TOKEN)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*filePath) == "" {
		return fmt.Errorf("--file is required")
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

func printUsage() {
	fmt.Println(`taintwall — Deterministic Runtime Taint Firewall for LLM + MCP Agents

Usage:
  taintwall serve [--config taintwall.yaml] [--mode observe|enforce] [--preset easy|medium|hard] [--db taintwall.db]
  taintwall observe [--config taintwall.yaml] [--preset easy|medium|hard] [--db taintwall.db]
  taintwall propose [--db taintwall.db] [--config taintwall.yaml] [--out taintwall.pinned.yaml]
  taintwall policy import --file <policy.yaml> [--mode merge|replace] [--api http://127.0.0.1:8081] [--token <tok>]
  taintwall audit [--db taintwall.db] [--last] [--session <id>] [--agent <id>] [--json] [--approve <id>] [--api <url>] [--token <tok>]
  taintwall demo      (offline <10s Lethal Trifecta + opaque handle demo)
  taintwall version`)
}
