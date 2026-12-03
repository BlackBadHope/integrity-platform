package gotoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerifyAndConsumeRejectsArbitraryStringsAndForgeries(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)

	ring := NewKeyRing()
	if err := ring.AddPublicKey("witness-k1", pub); err != nil {
		t.Fatalf("AddPublicKey failed: %v", err)
	}
	v := NewVerifier(ring, "", "", nil)
	now := time.Now().UTC()

	// 1. Arbitrary 16+ char string MUST be rejected (no stub bypass!)
	if _, err := v.VerifyAndConsume(context.Background(), "aaaaaaaaaaaaaaaaaaaa", "tenant-acme", "terraform", "terraform apply plan.out", now); err == nil {
		t.Fatal("expected arbitrary string GO-Token to be rejected")
	}

	// 2. Token signed with wrong Ed25519 private key MUST be rejected
	forged, err := Sign(wrongPriv, "witness-k1", Claims{
		TenantID:  "tenant-acme",
		Nonce:     "nonce_forged_1234567890abcdef",
		Category:  "terraform",
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if _, err := v.VerifyAndConsume(context.Background(), forged, "tenant-acme", "terraform", "terraform apply plan.out", now); err == nil {
		t.Fatal("expected forged Ed25519 signature to be rejected")
	}

	// 3. Valid token succeeds once, and 2nd replay MUST fail
	validToken, err := Sign(priv, "witness-k1", Claims{
		TenantID:      "tenant-acme",
		Nonce:         "nonce_valid_1234567890abcdef",
		Category:      "terraform",
		CommandSHA256: CommandSHA256("terraform apply plan.out"),
		IssuedAt:      now.Unix(),
		ExpiresAt:     now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	claims, err := v.VerifyAndConsume(context.Background(), validToken, "tenant-acme", "terraform", "terraform apply plan.out", now)
	if err != nil || claims == nil {
		t.Fatalf("expected valid Ed25519 GO-Token to pass, got err=%v", err)
	}

	// 2nd use MUST be blocked as replay
	if _, err := v.VerifyAndConsume(context.Background(), validToken, "tenant-acme", "terraform", "terraform apply plan.out", now); err == nil {
		t.Fatal("expected 2nd use of same GO-Token nonce to be rejected as replay")
	}

	// 4. Command binding mismatch MUST be rejected
	boundToken, _ := Sign(priv, "witness-k1", Claims{
		TenantID:      "tenant-acme",
		Nonce:         "nonce_bound_1234567890abcdef",
		Category:      "terraform",
		CommandSHA256: CommandSHA256("terraform apply safe.plan"),
		ExpiresAt:     now.Add(5 * time.Minute).Unix(),
	})
	if _, err := v.VerifyAndConsume(context.Background(), boundToken, "tenant-acme", "terraform", "terraform destroy", now); err == nil {
		t.Fatal("expected command_sha256 mismatch to be rejected")
	}
}

func TestVerifyAndConsumeRemoteJWKSAndNonceEndpoint(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	ringForServer := NewKeyRing()
	_ = ringForServer.AddPublicKey("witness-remote-1", pub)
	jwksDoc := ringForServer.ExportJWKS()

	var mu sync.Mutex
	seenNonces := make(map[string]bool)
	var gotTenantHeader string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(jwksDoc)
		case "/api/v2/go/verify-nonce":
			gotTenantHeader = r.Header.Get("X-Integrity-Tenant")
			if r.Header.Get("Authorization") != "Bearer daemon-secret-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var body struct {
				Nonce string `json:"nonce"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			defer mu.Unlock()
			if seenNonces[body.Nonce] {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "NONCE_REPLAY_DETECTED"})
				return
			}
			seenNonces[body.Nonce] = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "consumed": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	now := time.Now().UTC()
	tok, err := Sign(priv, "witness-remote-1", Claims{
		TenantID:  "tenant-corp-prod",
		Nonce:     "nonce_remote_1234567890abcdef",
		Category:  "ssh",
		IssuedTo:  "agent-1",
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Start with an empty local keyring so Verifier fetches JWKS + calls /api/v2/go/verify-nonce
	// Explicit AllowInsecureLoopbackJWKS=true required for local http://127.0.0.1 httptest server.
	v1, err := NewVerifierWithOptions(NewKeyRing(), ts.URL, "daemon-secret-token", ts.Client(), VerifierOptions{
		AllowInsecureLoopbackJWKS: true,
	})
	if err != nil {
		t.Fatalf("NewVerifierWithOptions failed: %v", err)
	}
	if _, err := v1.VerifyAndConsume(context.Background(), tok, "tenant-corp-prod", "ssh", "ssh ops@prod", now); err != nil {
		t.Fatalf("expected remote JWKS + verify-nonce pass, got %v", err)
	}
	if gotTenantHeader != "tenant-corp-prod" {
		t.Fatalf("expected X-Integrity-Tenant=tenant-corp-prod, got %q", gotTenantHeader)
	}

	// Simulate fresh daemon instance (empty local nonce cache): remote TenantDO MUST still block replay with 409!
	v2, err := NewVerifierWithOptions(NewKeyRing(), ts.URL, "daemon-secret-token", ts.Client(), VerifierOptions{
		AllowInsecureLoopbackJWKS: true,
	})
	if err != nil {
		t.Fatalf("NewVerifierWithOptions failed: %v", err)
	}
	if _, err := v2.VerifyAndConsume(context.Background(), tok, "tenant-corp-prod", "ssh", "ssh ops@prod", now); err == nil {
		t.Fatal("expected remote TenantDO 409 to block replay across daemon restarts")
	}
}

func TestPersistentNonceStoreBlocksReplayAcrossRestartsAndBoundsSize(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	ring := NewKeyRing()
	_ = ring.AddPublicKey("witness-persist-1", pub)

	storePath := filepath.Join(t.TempDir(), "state", "consumed_nonces.json")
	now := time.Now().UTC()

	v1, err := NewVerifierWithOptions(ring, "", "", nil, VerifierOptions{
		NonceStorePath:    storePath,
		MaxConsumedNonces: 3,
	})
	if err != nil {
		t.Fatalf("NewVerifierWithOptions failed: %v", err)
	}

	tok1, err := Sign(priv, "witness-persist-1", Claims{
		TenantID:  "tenant-acme",
		Nonce:     "nonce_persist_restart_0001",
		Category:  "terraform",
		ExpiresAt: now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if _, err := v1.VerifyAndConsume(context.Background(), tok1, "tenant-acme", "terraform", "terraform apply", now); err != nil {
		t.Fatalf("first consume failed: %v", err)
	}

	// Simulate full daemon restart: fresh Verifier loading the same storePath MUST reject tok1!
	v2, err := NewVerifierWithOptions(ring, "", "", nil, VerifierOptions{
		NonceStorePath:    storePath,
		MaxConsumedNonces: 3,
	})
	if err != nil {
		t.Fatalf("restarted NewVerifierWithOptions failed: %v", err)
	}
	if _, err := v2.VerifyAndConsume(context.Background(), tok1, "tenant-acme", "terraform", "terraform apply", now); err == nil {
		t.Fatal("expected persistent nonce store to block GO-Token replay after daemon restart")
	}

	// Verify strict MaxConsumedNonces cap prevents unbounded memory/disk growth
	for i := 2; i <= 6; i++ {
		tok, err := Sign(priv, "witness-persist-1", Claims{
			TenantID:  "tenant-acme",
			Nonce:     fmt.Sprintf("nonce_bound_cap_%04d_abcdef", i),
			Category:  "terraform",
			ExpiresAt: now.Add(time.Duration(i+10) * time.Minute).Unix(),
		})
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		if _, err := v2.VerifyAndConsume(context.Background(), tok, "tenant-acme", "terraform", "terraform apply", now); err != nil {
			t.Fatalf("consume %d failed: %v", i, err)
		}
	}
	if got := v2.ConsumedCount(); got != 3 {
		t.Fatalf("expected ConsumedCount capped at 3, got %d", got)
	}
}

func TestJWKSURLSchemeEnforcementAndRefreshCooldown(t *testing.T) {
	// 1. ValidateJWKSURL enforces https:// by default and rejects non-loopback http:// even with opt-in
	if err := ValidateJWKSURL("https://integrityharness.dev/.well-known/jwks.json", false); err != nil {
		t.Fatalf("expected https JWKS URL to pass, got %v", err)
	}
	if err := ValidateJWKSURL("http://127.0.0.1:8787/.well-known/jwks.json", false); err == nil {
		t.Fatal("expected plaintext loopback http:// JWKS URL to be rejected by default")
	}
	if err := ValidateJWKSURL("http://127.0.0.1:8787/.well-known/jwks.json", true); err != nil {
		t.Fatalf("expected loopback http:// JWKS URL to pass when explicitly opted in, got %v", err)
	}
	if err := ValidateJWKSURL("http://evil.example.com/.well-known/jwks.json", true); err == nil {
		t.Fatal("expected non-loopback http:// JWKS URL to ALWAYS be rejected even when loopback opt-in is enabled")
	}

	// 2. Unknown-kid JWKS refreshes MUST be rate-limited by cooldown window
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	serverKeys := NewKeyRing()
	_ = serverKeys.AddPublicKey("witness-real-k1", pub)
	jwksDoc := serverKeys.ExportJWKS()

	var fetchCount atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jwks.json" {
			fetchCount.Add(1)
			_ = json.NewEncoder(w).Encode(jwksDoc)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	// Default verifier (AllowInsecureLoopbackJWKS=false) MUST reject http:// loopback fetch without hitting network
	vStrict := NewVerifier(NewKeyRing(), ts.URL, "tok", ts.Client())
	now := time.Now().UTC()
	unknownTok, _ := Sign(priv, "witness-unknown-kid", Claims{
		TenantID:  "tenant-acme",
		Nonce:     "nonce_unknown_kid_1234567890",
		Category:  "ssh",
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
	})
	if _, err := vStrict.VerifyAndConsume(context.Background(), unknownTok, "tenant-acme", "ssh", "ssh x", now); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected strict verifier to reject plaintext http JWKS URL, got err=%v", err)
	}
	if fetchCount.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests when plaintext JWKS rejected, got %d", fetchCount.Load())
	}

	// Verifier with loopback opt-in + 30s cooldown MUST only hit JWKS once for burst of unknown kids
	vCooldown, err := NewVerifierWithOptions(NewKeyRing(), ts.URL, "tok", ts.Client(), VerifierOptions{
		AllowInsecureLoopbackJWKS: true,
		JWKSRefreshCooldown:       30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewVerifierWithOptions failed: %v", err)
	}
	for i := 0; i < 5; i++ {
		_, _ = vCooldown.VerifyAndConsume(context.Background(), unknownTok, "tenant-acme", "ssh", "ssh x", now.Add(time.Duration(i)*time.Second))
	}
	if got := fetchCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 JWKS fetch within 30s cooldown, got %d", got)
	}
	// After cooldown elapses (31s), next unknown kid is permitted to refresh once more
	_, _ = vCooldown.VerifyAndConsume(context.Background(), unknownTok, "tenant-acme", "ssh", "ssh x", now.Add(31*time.Second))
	if got := fetchCount.Load(); got != 2 {
		t.Fatalf("expected 2nd JWKS fetch after 30s cooldown elapsed, got %d", got)
	}
}
