package audit

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ExportOptions controls offline or inline-signed receipt export from SQLite.
type ExportOptions struct {
	SessionID    string
	Signer       ed25519.PrivateKey // optional when all target rows are already inline-signed with one key_id
	Resign       bool               // allow re-signing already inline-signed rows with Signer
	EphemeralKey bool               // marks newly signed receipts as signed with an ephemeral key
}

// ExportReceipts verifies the SQLite decision hash chain inside a single read-only snapshot transaction
// (failing closed on tamper, legacy rows in scope, or mixed signed/unsigned rows) and returns a ReceiptBundle.
func ExportReceipts(ctx context.Context, store *Store, opts ExportOptions) (ReceiptBundle, error) {
	if store == nil || store.db == nil {
		return ReceiptBundle{}, fmt.Errorf("audit store is nil")
	}

	var signerPub ed25519.PublicKey
	var signerKeyID string
	hasSigner := len(opts.Signer) == ed25519.PrivateKeySize
	if len(opts.Signer) > 0 && !hasSigner {
		return ReceiptBundle{}, fmt.Errorf("invalid Ed25519 private key length %d", len(opts.Signer))
	}
	if hasSigner {
		signerPub = opts.Signer.Public().(ed25519.PublicKey)
		signerKeyID = KeyID(signerPub)
	}
	if opts.Resign && !hasSigner {
		return ReceiptBundle{}, fmt.Errorf("--resign requires a signing private key")
	}

	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ReceiptBundle{}, fmt.Errorf("begin read-only snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	chainRes, err := verifyDecisionChainQueryer(ctx, tx)
	if err != nil {
		return ReceiptBundle{}, fmt.Errorf("verify decision chain: %w", err)
	}
	if !chainRes.Valid {
		return ReceiptBundle{}, fmt.Errorf("cannot export receipts from tampered audit chain (seq=%d decision=%s): %s",
			chainRes.BrokenSeq, chainRes.BrokenDecisionID, chainRes.Reason)
	}
	if chainRes.ChainedRows == 0 {
		return ReceiptBundle{}, fmt.Errorf("cannot export receipts: database has zero chained decisions")
	}

	sessionID := strings.TrimSpace(opts.SessionID)
	var legacyInScope int
	if sessionID != "" {
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM decisions WHERE seq <= 0 AND session_id = ?`, sessionID).Scan(&legacyInScope)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM decisions WHERE seq <= 0`).Scan(&legacyInScope)
	}
	if err != nil {
		return ReceiptBundle{}, fmt.Errorf("check legacy decisions in scope: %w", err)
	}
	if legacyInScope > 0 {
		return ReceiptBundle{}, fmt.Errorf("cannot export receipts: found %d legacy unchained decision(s) in scope (seq <= 0)", legacyInScope)
	}

	query := `
SELECT decision_id, session_id, seq, prev_hash, entry_hash, record_json,
       sig_key_id, signed_at_ms, signature_b64
FROM decisions
WHERE seq > 0`
	var args []any
	if sessionID != "" {
		query += ` AND session_id = ?`
		args = append(args, sessionID)
	}
	query += ` ORDER BY seq ASC, rowid ASC`

	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return ReceiptBundle{}, fmt.Errorf("query decisions for receipt export: %w", err)
	}
	defer rows.Close()

	var receipts []SignedReceipt
	var bundleKeyID string
	var bundleEphemeral bool
	ephemeralSet := false
	seenInlineSigned := false
	seenUnsigned := false

	for rows.Next() {
		var decID, rowSess, prevHash, entryHash, rawJSON, sigKeyID, sigB64 string
		var seq, signedAtMs int64
		if err := rows.Scan(&decID, &rowSess, &seq, &prevHash, &entryHash, &rawJSON, &sigKeyID, &signedAtMs, &sigB64); err != nil {
			return ReceiptBundle{}, fmt.Errorf("scan decision row: %w", err)
		}

		hasAnySigField := sigKeyID != "" || sigB64 != "" || signedAtMs != 0
		hasCompleteSig := sigKeyID != "" && sigB64 != "" && signedAtMs > 0
		if hasAnySigField && !hasCompleteSig && !opts.Resign {
			return ReceiptBundle{}, fmt.Errorf("decision seq=%d (%s) has corrupted partial inline signature metadata (pass --key with --resign to re-sign)", seq, decID)
		}
		if hasCompleteSig {
			seenInlineSigned = true
		} else {
			seenUnsigned = true
		}
		// Prevent signature-stripping signing oracle: never silently sign unsigned rows alongside inline-signed rows.
		if seenInlineSigned && seenUnsigned && !opts.Resign {
			return ReceiptBundle{}, fmt.Errorf("mixed inline-signed and unsigned decisions detected at seq=%d (%s) (possible signature stripping; pass --resign only after forensic review)", seq, decID)
		}

		var sr SignedReceipt
		if hasCompleteSig && !opts.Resign {
			if !isLowerHex64(sigKeyID) {
				return ReceiptBundle{}, fmt.Errorf("decision seq=%d (%s) has invalid stored sig_key_id %q", seq, decID, sigKeyID)
			}
			if _, ok := isCanonicalEd25519SigB64(sigB64); !ok {
				return ReceiptBundle{}, fmt.Errorf("decision seq=%d (%s) has invalid stored signature_b64", seq, decID)
			}
			if hasSigner && sigKeyID != signerKeyID {
				return ReceiptBundle{}, fmt.Errorf("decision seq=%d (%s) is already inline-signed with key_id %s (differs from provided key %s; pass --resign to re-sign)",
					seq, decID, sigKeyID, signerKeyID)
			}
			sr = SignedReceipt{
				Payload: ReceiptPayload{
					ReceiptVersion: ReceiptVersion,
					Alg:            ReceiptAlg,
					KeyID:          sigKeyID,
					EphemeralKey:   false,
					ChainSeq:       seq,
					PrevHash:       prevHash,
					EntryHash:      entryHash,
					SignedAtMs:     signedAtMs,
					Decision:       json.RawMessage(rawJSON),
				},
				SignatureB64: sigB64,
			}
			if hasSigner {
				rawCheck, mErr := MarshalJSONNoEscape(sr, false)
				if mErr != nil {
					return ReceiptBundle{}, fmt.Errorf("marshal inline receipt seq=%d: %w", seq, mErr)
				}
				if _, vErr := verifySingleReceiptRaw(rawCheck, signerPub, signerKeyID); vErr != nil {
					return ReceiptBundle{}, fmt.Errorf("stored inline signature invalid at seq=%d (%s): %w", seq, decID, vErr)
				}
			}
		} else {
			if !hasSigner {
				return ReceiptBundle{}, fmt.Errorf("decision seq=%d (%s) is unsigned; provide --key <private.pem> or enable audit_signing_key", seq, decID)
			}
			payload := ReceiptPayload{
				ReceiptVersion: ReceiptVersion,
				Alg:            ReceiptAlg,
				KeyID:          signerKeyID,
				EphemeralKey:   opts.EphemeralKey,
				ChainSeq:       seq,
				PrevHash:       prevHash,
				EntryHash:      entryHash,
				SignedAtMs:     time.Now().UnixMilli(),
				Decision:       json.RawMessage(rawJSON),
			}
			sr, err = SignReceipt(opts.Signer, payload)
			if err != nil {
				return ReceiptBundle{}, fmt.Errorf("sign receipt seq=%d (%s): %w", seq, decID, err)
			}
		}

		if bundleKeyID == "" {
			bundleKeyID = sr.Payload.KeyID
		} else if sr.Payload.KeyID != bundleKeyID {
			return ReceiptBundle{}, fmt.Errorf("mixed signing keys in export (%s vs %s at seq=%d); pass --key with --resign to unify",
				bundleKeyID, sr.Payload.KeyID, seq)
		}
		if !ephemeralSet {
			bundleEphemeral = sr.Payload.EphemeralKey
			ephemeralSet = true
		} else if sr.Payload.EphemeralKey != bundleEphemeral {
			return ReceiptBundle{}, fmt.Errorf("mixed ephemeral_key flags in export at seq=%d", seq)
		}

		receipts = append(receipts, sr)
	}
	if err := rows.Err(); err != nil {
		return ReceiptBundle{}, fmt.Errorf("iterate decisions: %w", err)
	}
	if len(receipts) == 0 {
		if sessionID != "" {
			return ReceiptBundle{}, fmt.Errorf("no chained decisions found for session %q", sessionID)
		}
		return ReceiptBundle{}, fmt.Errorf("no chained decisions found to export")
	}

	scope := "full"
	if sessionID != "" {
		scope = "session"
	}
	last := receipts[len(receipts)-1]
	return ReceiptBundle{
		BundleVersion: ReceiptBundleVersion,
		Scope:         scope,
		SessionID:     sessionID,
		KeyID:         bundleKeyID,
		EphemeralKey:  bundleEphemeral,
		ExportedAtMs:  time.Now().UnixMilli(),
		Count:         len(receipts),
		HeadSeq:       last.Payload.ChainSeq,
		HeadHash:      last.Payload.EntryHash,
		Receipts:      receipts,
	}, nil
}

// ExportReceiptsToDir exports verified signed receipts as individual JSON files (receipt-000001-<decision_id>.json) in dir.
// Fails closed if dir already contains *.json files to prevent stale-receipt collisions across runs/rotations.
func ExportReceiptsToDir(ctx context.Context, store *Store, dir string, opts ExportOptions) (ReceiptBundle, []string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ReceiptBundle{}, nil, fmt.Errorf("output directory is required")
	}
	if existing, err := os.ReadDir(dir); err == nil {
		for _, entry := range existing {
			if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
				return ReceiptBundle{}, nil, fmt.Errorf("output directory %q already contains .json receipt files (use an empty directory or export a single bundle file)", dir)
			}
		}
	} else if !os.IsNotExist(err) {
		return ReceiptBundle{}, nil, fmt.Errorf("inspect receipts dir %q: %w", dir, err)
	}

	bundle, err := ExportReceipts(ctx, store, opts)
	if err != nil {
		return ReceiptBundle{}, nil, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return ReceiptBundle{}, nil, fmt.Errorf("create receipts dir %q: %w", dir, err)
	}
	written := make([]string, 0, len(bundle.Receipts))
	for _, sr := range bundle.Receipts {
		decID := extractReceiptDecisionID(sr.Payload.Decision)
		fname := fmt.Sprintf("receipt-%06d-%s.json", sr.Payload.ChainSeq, sanitizeFilenameToken(decID))
		outPath := filepath.Join(dir, fname)
		raw, err := MarshalJSONNoEscape(sr, true)
		if err != nil {
			return ReceiptBundle{}, written, fmt.Errorf("marshal receipt seq=%d: %w", sr.Payload.ChainSeq, err)
		}
		if err := os.WriteFile(outPath, raw, 0o644); err != nil {
			return ReceiptBundle{}, written, fmt.Errorf("write %q: %w", outPath, err)
		}
		written = append(written, outPath)
	}
	return bundle, written, nil
}

// ExportReceiptsBundle exports a verified ReceiptBundle to outPath (or stdout if outPath == "-").
func ExportReceiptsBundle(ctx context.Context, store *Store, outPath string, opts ExportOptions) (ReceiptBundle, error) {
	bundle, err := ExportReceipts(ctx, store, opts)
	if err != nil {
		return ReceiptBundle{}, err
	}
	raw, err := MarshalJSONNoEscape(bundle, true)
	if err != nil {
		return ReceiptBundle{}, fmt.Errorf("marshal receipt bundle: %w", err)
	}
	outPath = strings.TrimSpace(outPath)
	if outPath == "" || outPath == "-" {
		if _, err := os.Stdout.Write(raw); err != nil {
			return ReceiptBundle{}, err
		}
		return bundle, nil
	}
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return ReceiptBundle{}, fmt.Errorf("create output dir %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		return ReceiptBundle{}, fmt.Errorf("write receipt bundle %q: %w", outPath, err)
	}
	return bundle, nil
}

func extractReceiptDecisionID(raw json.RawMessage) string {
	var head struct {
		DecisionID string `json:"decision_id"`
	}
	_ = json.Unmarshal(raw, &head)
	if head.DecisionID == "" {
		return "decision"
	}
	return head.DecisionID
}

func sanitizeFilenameToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "decision"
	}
	return b.String()
}
