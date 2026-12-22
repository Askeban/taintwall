package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
)

var validEnvVarNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func runAuditKeygen(args []string) error {
	return executeAuditKeygen(args, os.Stdout, os.Stderr)
}

func executeAuditKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	privPath := fs.String("out", "taintwall-audit.key", "output path for Ed25519 PKCS#8 private key (mode 0600)")
	pubPath := fs.String("pub", "", "output path for Ed25519 PKIX public key (default: <out>.pub)")
	force := fs.Bool("force", false, "overwrite existing key files atomically")
	jsonFlag := fs.Bool("json", false, "emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	priv := strings.TrimSpace(*privPath)
	if priv == "" {
		return fmt.Errorf("--out private key path is required")
	}
	pub := strings.TrimSpace(*pubPath)
	if pub == "" {
		pub = priv + ".pub"
	}

	pubKey, privKey, err := audit.WriteKeypairFiles(priv, pub, *force)
	if err != nil {
		return err
	}
	defer clear(privKey)
	kid := audit.KeyID(pubKey)

	if *jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]string{
			"alg":         audit.ReceiptAlg,
			"key_id":      kid,
			"private_key": priv,
			"public_key":  pub,
		})
	}
	fmt.Fprintf(stdout, "generated Ed25519 audit signing keypair\n  private: %s (mode 0600)\n  public:  %s (mode 0644)\n  key_id:  %s\n", priv, pub, kid)
	return nil
}

func runAuditExportReceipts(args []string) error {
	return executeAuditExportReceipts(args, os.Stdout, os.Stderr)
}

func executeAuditExportReceipts(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit export-receipts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", config.DefaultDBPath, "path to SQLite audit database")
	outPath := fs.String("out", "receipts", "output directory, bundle .json file, or - for stdout bundle")
	bundleFlag := fs.Bool("bundle", false, "export as a single ReceiptBundle JSON file even if --out does not end in .json")
	sessionFlag := fs.String("session", "", "optional session_id filter (exports session-scoped receipts)")
	keyPath := fs.String("key", "", "Ed25519 PKCS#8 private key PEM path (mode 0600)")
	keyEnv := fs.String("key-env", "", "environment variable name containing Ed25519 PKCS#8 PEM or base64 DER")
	resignFlag := fs.Bool("resign", false, "re-sign rows that already carry inline signatures")
	writePubPath := fs.String("write-pubkey", "", "optional path to write the matching Ed25519 PKIX public key PEM")
	jsonFlag := fs.Bool("json", false, "emit machine-readable export summary JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	if err := ensureExistingFile(*dbPath); err != nil {
		return err
	}

	signer, err := loadSigningKeyFromSources(*keyPath, *keyEnv)
	if err != nil {
		return err
	}
	defer clear(signer)
	if strings.TrimSpace(*writePubPath) != "" && len(signer) != ed25519.PrivateKeySize {
		return fmt.Errorf("--write-pubkey requires --key or --key-env")
	}

	store, err := audit.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("open db %q: %w", *dbPath, err)
	}
	defer func() { _ = store.Close() }()

	opts := audit.ExportOptions{
		SessionID: strings.TrimSpace(*sessionFlag),
		Signer:    signer,
		Resign:    *resignFlag,
	}

	target := strings.TrimSpace(*outPath)
	if target == "" {
		target = "receipts"
	}
	isBundle := *bundleFlag || target == "-" || strings.HasSuffix(strings.ToLower(target), ".json")

	var bundle audit.ReceiptBundle
	var files []string
	if isBundle {
		if target == "-" {
			bundle, err = audit.ExportReceipts(context.Background(), store, opts)
			if err != nil {
				return err
			}
			raw, mErr := audit.MarshalJSONNoEscape(bundle, true)
			if mErr != nil {
				return fmt.Errorf("marshal receipt bundle: %w", mErr)
			}
			if _, wErr := stdout.Write(raw); wErr != nil {
				return wErr
			}
		} else {
			bundle, err = audit.ExportReceiptsBundle(context.Background(), store, target, opts)
			if err != nil {
				return err
			}
		}
	} else {
		bundle, files, err = audit.ExportReceiptsToDir(context.Background(), store, target, opts)
		if err != nil {
			return err
		}
	}

	if strings.TrimSpace(*writePubPath) != "" {
		pub := signer.Public().(ed25519.PublicKey)
		if err := audit.WritePublicKeyFile(strings.TrimSpace(*writePubPath), pub); err != nil {
			return err
		}
	}

	if target == "-" {
		return nil
	}
	if *jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"mode":          map[bool]string{true: "bundle", false: "directory"}[isBundle],
			"out":           target,
			"scope":         bundle.Scope,
			"session_id":    bundle.SessionID,
			"key_id":        bundle.KeyID,
			"ephemeral_key": bundle.EphemeralKey,
			"count":         bundle.Count,
			"head_seq":      bundle.HeadSeq,
			"head_hash":     bundle.HeadHash,
			"files_written": len(files),
		})
	}
	if isBundle {
		fmt.Fprintf(stdout, "exported %d signed receipt(s) to bundle %s (scope=%s key_id=%s head_seq=%d)\n",
			bundle.Count, target, bundle.Scope, shortHash(bundle.KeyID), bundle.HeadSeq)
		if bundle.Scope == "session" {
			fmt.Fprintf(stderr, "note: session-scoped bundles may have non-contiguous global seqs; verify with --strict-chain=false\n")
		}
	} else {
		fmt.Fprintf(stdout, "exported %d signed receipt(s) to %s (scope=%s key_id=%s head_seq=%d)\n",
			bundle.Count, target, bundle.Scope, shortHash(bundle.KeyID), bundle.HeadSeq)
		if bundle.Scope == "session" {
			fmt.Fprintf(stderr, "note: session-filtered exports may have non-contiguous global seqs; pass --strict-chain=false when verifying (or export --out %s.json)\n",
				filepath.Base(target))
		}
	}
	return nil
}

func runAuditVerifyReceipt(args []string) error {
	return executeAuditVerifyReceipt(args, os.Stdout, os.Stderr)
}

func executeAuditVerifyReceipt(args []string, stdout, stderr io.Writer) error {
	normalized := normalizeInterleavedFlags(args, map[string]bool{
		"h":                true,
		"help":             true,
		"json":             true,
		"strict-chain":     true,
		"reject-ephemeral": true,
	})

	fs := flag.NewFlagSet("audit verify-receipt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inFlag := fs.String("in", "", "path to receipt .json file, bundle .json file, or receipts directory (optional if passed positionally)")
	pubPath := fs.String("pubkey", "", "path to Ed25519 PKIX public key PEM file (required)")
	strictChainFlag := fs.Bool("strict-chain", true, "enforce contiguous chain_seq starting at 1 (default: true for dirs/bundles, false for single receipt)")
	rejectEphemeral := fs.Bool("reject-ephemeral", false, "fail verification if any receipt was signed with an ephemeral demo/test key")
	jsonFlag := fs.Bool("json", false, "emit machine-readable verification summary JSON")
	if err := fs.Parse(normalized); err != nil {
		return err
	}

	target := strings.TrimSpace(*inFlag)
	if fs.NArg() > 1 {
		return fmt.Errorf("expected at most one positional <file|dir> argument, got %d", fs.NArg())
	}
	if fs.NArg() == 1 {
		if target != "" {
			return fmt.Errorf("specify either positional <file|dir> or --in, not both")
		}
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		return fmt.Errorf("usage: taintwall audit verify-receipt <file|dir> --pubkey <public.pem> [--strict-chain=true|false] [--reject-ephemeral] [--json]")
	}
	if strings.TrimSpace(*pubPath) == "" {
		return fmt.Errorf("--pubkey <public.pem> is required")
	}

	var strictPtr *bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "strict-chain" {
			v := *strictChainFlag
			strictPtr = &v
		}
	})

	pub, err := audit.LoadPublicKeyFile(*pubPath)
	if err != nil {
		return err
	}

	summary, verifyErr := audit.VerifyReceiptPath(target, pub, strictPtr)
	if verifyErr == nil && *rejectEphemeral && summary.EphemeralKey {
		verifyErr = fmt.Errorf("receipts signed with ephemeral key rejected (--reject-ephemeral)")
		summary.Valid = false
		summary.Error = verifyErr.Error()
	}

	if *jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		encErr := enc.Encode(summary)
		if verifyErr != nil {
			return verifyErr
		}
		return encErr
	}
	if summary.Valid {
		scopePart := ""
		if summary.Scope != "" {
			scopePart = " | scope=" + summary.Scope
		}
		fmt.Fprintf(stdout, "RECEIPT VERIFIED: %d receipt(s) | mode=%s%s | seq=%d..%d | strict_chain=%v | key_id=%s | head=%s\n",
			summary.VerifiedCount, summary.Mode, scopePart, summary.FirstSeq, summary.HeadSeq, summary.StrictChain, shortHash(summary.KeyID), shortHash(summary.HeadHash))
		if summary.EphemeralKey {
			fmt.Fprintln(stderr, "NOTE: verified against an ephemeral demo/test key (ephemeral_key=true; not for production attestation)")
		}
	} else {
		fmt.Fprintf(stderr, "RECEIPT VERIFICATION FAILED: %s\n", summary.Error)
	}
	return verifyErr
}

func loadSigningKeyFromSources(keyPath, keyEnv string) (ed25519.PrivateKey, error) {
	kp := strings.TrimSpace(keyPath)
	ke := strings.TrimSpace(keyEnv)
	if kp != "" && ke != "" {
		return nil, fmt.Errorf("--key and --key-env are mutually exclusive")
	}
	if kp != "" {
		return audit.LoadPrivateKeyFile(kp)
	}
	if ke != "" {
		// Validate env var identifier strictly so accidentally passing raw PEM/key material
		// via --key-env "$MY_KEY" can NEVER leak key bytes into error logs.
		if !validEnvVarNameRE.MatchString(ke) {
			return nil, fmt.Errorf("invalid --key-env variable name (pass the environment variable name, not key material)")
		}
		raw := os.Getenv(ke)
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("signing key environment variable %q is empty or unset", ke)
		}
		return audit.LoadPrivateKeyFromEnv(raw)
	}
	return nil, nil
}

// normalizeInterleavedFlags reorders flags appearing after positional arguments so
// `taintwall audit verify-receipt ./dir --pubkey pub.pem` parses identically to
// `taintwall audit verify-receipt --pubkey pub.pem ./dir`.
// If a value-taking flag appears dangling at the very end without a value, args are returned
// untouched so flag.FlagSet reports the missing-argument error instead of binding a positional.
func normalizeInterleavedFlags(args []string, boolFlags map[string]bool) []string {
	flags := make([]string, 0, len(args))
	positionals := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			if strings.Contains(arg, "=") {
				flags = append(flags, arg)
				continue
			}
			name := strings.TrimLeft(arg, "-")
			if boolFlags[name] {
				flags = append(flags, arg)
				continue
			}
			if i+1 >= len(args) {
				// Dangling value flag at end of argv: preserve original order so FlagSet fails cleanly.
				return args
			}
			flags = append(flags, arg, args[i+1])
			i++
			continue
		}
		positionals = append(positionals, arg)
	}
	return append(flags, positionals...)
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
