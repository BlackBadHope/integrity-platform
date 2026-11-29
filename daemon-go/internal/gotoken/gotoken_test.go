package gotoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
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
	v1 := NewVerifier(NewKeyRing(), ts.URL, "daemon-secret-token", ts.Client())
	if _, err := v1.VerifyAndConsume(context.Background(), tok, "tenant-corp-prod", "ssh", "ssh ops@prod", now); err != nil {
		t.Fatalf("expected remote JWKS + verify-nonce pass, got %v", err)
	}
	if gotTenantHeader != "tenant-corp-prod" {
		t.Fatalf("expected X-Integrity-Tenant=tenant-corp-prod, got %q", gotTenantHeader)
	}

	// Simulate fresh daemon instance (empty local nonce cache): remote TenantDO MUST still block replay with 409!
	v2 := NewVerifier(NewKeyRing(), ts.URL, "daemon-secret-token", ts.Client())
	if _, err := v2.VerifyAndConsume(context.Background(), tok, "tenant-corp-prod", "ssh", "ssh ops@prod", now); err == nil {
		t.Fatal("expected remote TenantDO 409 to block replay across daemon restarts")
	}
}
