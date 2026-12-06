package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sec-company/taintwall/internal/api"
	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/propose"
)

const version = "0.2.0-slice2"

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
	case "audit", "demo":
		fmt.Fprintf(os.Stderr, "taintwall %s: planned in Slices 3-4 (RFC-001 v0.3)\n", os.Args[1])
		os.Exit(2)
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

func printUsage() {
	fmt.Println(`taintwall — Deterministic Runtime Taint Firewall for LLM + MCP Agents

Usage:
  taintwall serve [--config taintwall.yaml] [--mode observe|enforce] [--preset easy|medium|hard] [--db taintwall.db]
  taintwall observe [--config taintwall.yaml] [--preset easy|medium|hard] [--db taintwall.db]
  taintwall propose [--db taintwall.db] [--config taintwall.yaml] [--out taintwall.pinned.yaml]
  taintwall audit     (planned in Slice 3)
  taintwall demo      (planned in Slice 4)
  taintwall version`)
}
