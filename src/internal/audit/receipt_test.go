package audit

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReceiptKeypairFilePermissionsAndLoading(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "audit.key")
	pubPath := filepath.Join(dir, "audit.pub")

	pub, priv, err := WriteKeypairFiles(privPath, pubPath, false)
	if err != nil {
		t.Fatalf("WriteKeypairFiles failed: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("unexpected key sizes pub=%d priv=%d", len(pub), len(priv))
	}

	// Reject relative vs absolute path pointing to same file.
	absPriv, _ := filepath.Abs(privPath)
	if _, _, err := WriteKeypairFiles(privPath, absPriv, true); err == nil {
		t.Fatalf("expected error when privPath and pubPath resolve to same file")
	}

	// Refuse overwrite without force.
	if _, _, err := WriteKeypairFiles(privPath, pubPath, false); err == nil {
		t.Fatalf("expected error overwriting existing keypair without force")
	}

	// Verify 0600 on private key.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(privPath)
		if err != nil {
			t.Fatalf("stat priv: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 private key mode, got %04o", info.Mode().Perm())
		}
	}

	loadedPriv, err := LoadPrivateKeyFile(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKeyFile failed: %v", err)
	}
	loadedPub, err := LoadPublicKeyFile(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKeyFile failed: %v", err)
	}
	if KeyID(loadedPub) != KeyID(loadedPriv.Public().(ed25519.PublicKey)) {
		t.Fatalf("key_id mismatch after round-trip")
	}

	// Reject world/group-readable private key on Unix.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(privPath, 0o644); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if _, err := LoadPrivateKeyFile(privPath); err == nil {
			t.Fatalf("expected LoadPrivateKeyFile to reject 0644 permissions")
		}
		_ = os.Chmod(privPath, 0o600)
	}

	// Trailing PEM bytes rejected.
	rawPub, _ := os.ReadFile(pubPath)
	badPubPath := filepath.Join(dir, "bad.pub")
	_ = os.WriteFile(badPubPath, append(rawPub, []byte("\nTRAILING_GARBAGE")...), 0o644)
	if _, err := LoadPublicKeyFile(badPubPath); err == nil {
		t.Fatalf("expected LoadPublicKeyFile to reject trailing garbage")
	}

	// LoadPrivateKeyFromEnv supports escaped-\n PEM and base64 PKCS#8 DER.
	privPEM, err := MarshalPrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("MarshalPrivateKeyPEM: %v", err)
	}
	escaped := strings.ReplaceAll(string(privPEM), "\n", `\n`)
	envPriv, err := LoadPrivateKeyFromEnv(escaped)
	if err != nil {
		t.Fatalf("LoadPrivateKeyFromEnv escaped PEM failed: %v", err)
	}
	if KeyID(envPriv.Public().(ed25519.PublicKey)) != KeyID(pub) {
		t.Fatalf("env PEM key_id mismatch")
	}

	// Force overwrite atomically works and rotates key.
	pub2, _, err := WriteKeypairFiles(privPath, pubPath, true)
	if err != nil {
		t.Fatalf("WriteKeypairFiles force=true failed: %v", err)
	}
	if KeyID(pub2) == KeyID(pub) {
		t.Fatalf("expected fresh keypair on force overwrite")
	}
}

func TestInlineSignExportAndOfflineVerifyTamperSuite(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "audit.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// SetSigner must fail closed on malformed non-empty key slice.
	if err := st.SetSigner(ed25519.PrivateKey{1, 2, 3}); err == nil {
		t.Fatalf("expected SetSigner to reject wrong-length non-empty key")
	}

	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if err := st.SetSigner(priv); err != nil {
		t.Fatalf("SetSigner: %v", err)
	}

	ctx := context.Background()
	for i, sid := range []string{"sess_a", "sess_b", "sess_a"} {
		err := st.InsertDecision(ctx, DecisionRecord{
			DecisionID:          NewDecisionID(),
			SpecVersion:         "ifc-001@v0.3",
			PolicyVersion:       "pol_v1",
			SessionID:           sid,
			TimestampMs:         1700000000000 + int64(i*1000),
			Turn:                i + 1,
			Action:              "DENY",
			RuleLayer:           "L0_INVARIANT",
			RuleID:              "L0_LETHAL_TRIFECTA",
			Detail:              "blocked <tag> & > redirect",
			TargetArgProvenance: TargetArgProvenance{Status: "UNTRUSTED_D_K"},
		})
		if err != nil {
			t.Fatalf("InsertDecision %d: %v", i, err)
		}
	}

	// 1. Export without passing --key (reuses inline signatures!) into directory.
	receiptsDir := filepath.Join(dir, "receipts")
	bundle, files, err := ExportReceiptsToDir(ctx, st, receiptsDir, ExportOptions{})
	if err != nil {
		t.Fatalf("ExportReceiptsToDir inline failed: %v", err)
	}
	if bundle.Count != 3 || len(files) != 3 {
		t.Fatalf("expected 3 receipts, got count=%d files=%d", bundle.Count, len(files))
	}

	// Exporting into a non-empty directory containing existing .json files fails closed (prevents stale collisions).
	if _, _, err := ExportReceiptsToDir(ctx, st, receiptsDir, ExportOptions{}); err == nil {
		t.Fatalf("expected ExportReceiptsToDir to refuse directory containing existing .json files")
	}

	// Verify directory offline.
	sum, err := VerifyReceiptPath(receiptsDir, pub, nil)
	if err != nil || !sum.Valid || sum.VerifiedCount != 3 || sum.HeadSeq != 3 || !sum.StrictChain {
		t.Fatalf("VerifyReceiptPath dir failed: sum=%+v err=%v", sum, err)
	}
	if sum.EphemeralKey {
		t.Fatalf("expected ephemeral_key=false for inline-signed receipts")
	}

	// 2. Verify wrong pubkey fails.
	otherPub, _, _ := GenerateKeypair()
	if _, err := VerifyReceiptPath(receiptsDir, otherPub, nil); err == nil {
		t.Fatalf("expected verification failure with wrong public key")
	}

	// 3. Session-scoped bundle export + strict_chain downgrade defense (P1 #1).
	sessBundlePath := filepath.Join(dir, "sess_a.json")
	sb, err := ExportReceiptsBundle(ctx, st, sessBundlePath, ExportOptions{SessionID: "sess_a"})
	if err != nil {
		t.Fatalf("ExportReceiptsBundle session failed: %v", err)
	}
	if sb.Scope != "session" || sb.Count != 2 {
		t.Fatalf("unexpected session bundle: scope=%s count=%d", sb.Scope, sb.Count)
	}
	// Default (strictChain=nil) MUST enforce strict_chain=true even for scope=="session" bundles!
	if _, err := VerifyReceiptPath(sessBundlePath, pub, nil); err == nil {
		t.Fatalf("expected default VerifyReceiptPath to reject non-contiguous session bundle (blocks unsigned scope downgrade)")
	}
	strictFalse := false
	sessSum, err := VerifyReceiptPath(sessBundlePath, pub, &strictFalse)
	if err != nil || !sessSum.Valid || sessSum.StrictChain || sessSum.VerifiedCount != 2 {
		t.Fatalf("VerifyReceiptPath session bundle with strict=false failed: sum=%+v err=%v", sessSum, err)
	}

	// 4. Bitflip signature tamper in single receipt fails.
	rawFirst, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("read first receipt: %v", err)
	}
	var sr SignedReceipt
	if err := json.Unmarshal(rawFirst, &sr); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sigBytes, _ := base64.StdEncoding.DecodeString(sr.SignatureB64)
	sigBytes[0] ^= 0x01
	sr.SignatureB64 = base64.StdEncoding.EncodeToString(sigBytes)
	tamperedBytes, _ := MarshalJSONNoEscape(sr, false)
	if _, err := VerifyReceiptBytes(tamperedBytes, pub, nil); err == nil {
		t.Fatalf("expected bitflipped signature to fail verification")
	}

	// 5. Duplicate JSON key smuggling fails.
	dupJSON := strings.Replace(string(rawFirst), `"signature_b64"`, `"signature_b64":"AAAA","signature_b64"`, 1)
	if _, err := VerifyReceiptBytes([]byte(dupJSON), pub, nil); err == nil {
		t.Fatalf("expected duplicate JSON key to fail verification")
	}

	// 6. Case-insensitive outer envelope smuggling ({"PAYLOAD":...,"payload":...}) fails (P2 #6).
	smuggledCase := strings.Replace(string(rawFirst), `"payload":`, `"PAYLOAD":{"decision":{"action":"ALLOW"}},"payload":`, 1)
	if _, err := VerifyReceiptBytes([]byte(smuggledCase), pub, nil); err == nil {
		t.Fatalf("expected case-insensitive PAYLOAD key smuggling to fail verification")
	}

	// 7. Unknown field inside payload fails.
	extraFieldJSON := strings.Replace(string(rawFirst), `"alg":`, `"evil":"x","alg":`, 1)
	if _, err := VerifyReceiptBytes([]byte(extraFieldJSON), pub, nil); err == nil {
		t.Fatalf("expected unknown field in payload to fail verification")
	}

	// 8. Deleting middle receipt from directory triggers strict chain gap failure.
	if err := os.Remove(files[1]); err != nil {
		t.Fatalf("remove middle receipt: %v", err)
	}
	if _, err := VerifyReceiptPath(receiptsDir, pub, nil); err == nil {
		t.Fatalf("expected strict chain failure when middle receipt is deleted")
	}

	// 9. Export refuses different key without --resign, succeeds with --resign.
	_, otherPriv, _ := GenerateKeypair()
	if _, err := ExportReceipts(ctx, st, ExportOptions{Signer: otherPriv}); err == nil {
		t.Fatalf("expected error exporting with mismatched key without --resign")
	}
	resigned, err := ExportReceipts(ctx, st, ExportOptions{Signer: otherPriv, Resign: true})
	if err != nil || resigned.KeyID != KeyID(otherPriv.Public().(ed25519.PublicKey)) {
		t.Fatalf("expected --resign to succeed with new key: err=%v", err)
	}

	// 10. Signature-stripping signing oracle defense (P1 #2):
	// Clearing inline signature columns on seq=2 while seq=1 stays signed MUST fail closed even when Signer is provided (without --resign).
	if _, err := st.DB().Exec(`UPDATE decisions SET sig_key_id = '', signed_at_ms = 0, signature_b64 = '' WHERE seq = 2`); err != nil {
		t.Fatalf("strip inline sig: %v", err)
	}
	if _, err := ExportReceipts(ctx, st, ExportOptions{Signer: priv}); err == nil {
		t.Fatalf("expected ExportReceipts to reject mixed inline-signed and stripped/unsigned rows without --resign")
	}

	// 11. Tampered SQLite record_json causes ExportReceipts to fail closed.
	if _, err := st.DB().Exec(`UPDATE decisions SET action = 'ALLOW' WHERE seq = 1`); err != nil {
		t.Fatalf("tamper SQLite: %v", err)
	}
	if _, err := ExportReceipts(ctx, st, ExportOptions{Signer: priv, Resign: true}); err == nil {
		t.Fatalf("expected ExportReceipts to fail closed on tampered SQLite chain")
	}
}

func TestSignReceiptDirectWithLiteralHTMLCharsAndV05Migration(t *testing.T) {
	// 1. Direct SignReceipt + MarshalJSONNoEscape round-trip with unescaped <, >, & in Decision JSON (Major #1).
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	rawDecision := []byte(`{"decision_id":"dec_html_1","spec_version":"ifc-001@v0.3","session_id":"sess_html","turn":1,"ts_ms":1700000001000,"action":"DENY","rule_layer":"L0","rule_id":"L0_TEST","detail":"<script>&alert(1)</script>","trifecta_legs":{"count":0,"priv":false,"untrusted":false,"egress":false},"privilege_reduction_ratio":0,"stripped_tools":{"stripped":0,"total":0},"injection_point":null,"target_arg_provenance":{"status":"N/A"},"opaque_shield_summary":{"virtualized":0,"deref_blocked":0,"echo_redacted":0},"hijack_confidence":""}`)
	entryHash, err := computeDecisionEntryHash(1, decisionGenesisHash, rawDecision)
	if err != nil {
		t.Fatalf("computeDecisionEntryHash: %v", err)
	}
	sr, err := SignReceipt(priv, ReceiptPayload{
		ChainSeq:   1,
		PrevHash:   decisionGenesisHash,
		EntryHash:  entryHash,
		SignedAtMs: 1700000002000,
		Decision:   json.RawMessage(rawDecision),
	})
	if err != nil {
		t.Fatalf("SignReceipt with literal <,>,&: %v", err)
	}
	encoded, err := MarshalJSONNoEscape(sr, true)
	if err != nil {
		t.Fatalf("MarshalJSONNoEscape: %v", err)
	}
	if sum, err := VerifyReceiptBytes(encoded, pub, nil); err != nil || !sum.Valid {
		t.Fatalf("VerifyReceiptBytes after MarshalJSONNoEscape failed: sum=%+v err=%v", sum, err)
	}

	// 2. Backwards compatibility: v0.5.0 SQLite DB without sig_* columns auto-migrates and exports with --key.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "v05_legacy.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	_, err = rawDB.Exec(`
CREATE TABLE decisions (
    decision_id           TEXT PRIMARY KEY,
    session_id            TEXT NOT NULL,
    agent_id              TEXT NOT NULL DEFAULT '',
    trace_id              TEXT NOT NULL DEFAULT '',
    seq                   INTEGER NOT NULL DEFAULT 0,
    prev_hash             TEXT NOT NULL DEFAULT '',
    entry_hash            TEXT NOT NULL DEFAULT '',
    ts_ms                 INTEGER NOT NULL,
    turn                  INTEGER NOT NULL DEFAULT 0,
    action                TEXT NOT NULL,
    rule_layer            TEXT NOT NULL,
    rule_id               TEXT NOT NULL,
    trifecta_legs         INTEGER NOT NULL DEFAULT 0,
    prr_bps               INTEGER NOT NULL DEFAULT 0,
    target_arg_provenance TEXT NOT NULL DEFAULT 'N/A',
    record_json           TEXT NOT NULL
);`)
	if err != nil {
		t.Fatalf("create v0.5 decisions table: %v", err)
	}
	_, err = rawDB.Exec(`
INSERT INTO decisions (
    decision_id, session_id, seq, prev_hash, entry_hash, ts_ms, turn,
    action, rule_layer, rule_id, trifecta_legs, prr_bps, target_arg_provenance, record_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"dec_html_1", "sess_html", 1, decisionGenesisHash, entryHash, 1700000001000, 1,
		"DENY", "L0", "L0_TEST", 0, 0, "N/A", string(rawDecision))
	if err != nil {
		t.Fatalf("insert v0.5 row: %v", err)
	}
	_ = rawDB.Close()

	migrated, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v0.5 DB: %v", err)
	}
	defer migrated.Close()

	bundlePath := filepath.Join(dir, "v05_exported.json")
	if _, err := ExportReceiptsBundle(context.Background(), migrated, bundlePath, ExportOptions{Signer: priv}); err != nil {
		t.Fatalf("ExportReceiptsBundle on migrated v0.5 DB failed: %v", err)
	}
	if sum, err := VerifyReceiptPath(bundlePath, pub, nil); err != nil || !sum.Valid || sum.VerifiedCount != 1 {
		t.Fatalf("VerifyReceiptPath on migrated v0.5 export failed: sum=%+v err=%v", sum, err)
	}
}
