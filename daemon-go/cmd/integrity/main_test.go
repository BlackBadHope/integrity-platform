package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/gotoken"
)

func TestCLIHelpAndVersionExitZero(t *testing.T) {
	for _, flagArg := range []string{"--help", "-h", "help"} {
		var out, errBuf bytes.Buffer
		if rc := runCLI([]string{flagArg}, &out, &errBuf); rc != 0 {
			t.Fatalf("runCLI(%q) rc=%d, want 0 (stderr=%s)", flagArg, rc, errBuf.String())
		}
		if !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("runCLI(%q) missing Usage output: %q", flagArg, out.String())
		}
	}
	var out, errBuf bytes.Buffer
	if rc := runCLI([]string{"--version"}, &out, &errBuf); rc != 0 {
		t.Fatalf("runCLI(--version) rc=%d, want 0", rc)
	}
	if !strings.Contains(out.String(), "integrity 2.0.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}
}

func TestMintGoTokenSendsCommandSHA256AndTenantHeaders(t *testing.T) {
	var seenAuth, seenTenant string
	var seenBody map[string]any

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/go/issue" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		seenAuth = r.Header.Get("Authorization")
		seenTenant = r.Header.Get("X-Integrity-Tenant")
		if err := json.NewDecoder(r.Body).Decode(&seenBody); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         true,
			"token":      "hdr.payload.sig",
			"nonce":      "go_nonce_0123456789abcdef01234567",
			"category":   seenBody["category"],
			"expires_at": "2026-11-29T20:00:00Z",
		})
	}))
	defer ts.Close()

	cmd := "terraform apply plan.out"
	raw, err := mintGoToken(context.Background(), ts.Client(), goMintConfig{
		ControlPlane: ts.URL,
		TenantID:     "tenant-acme-prod",
		BearerToken:  "intg_v2_operator_secret",
		Category:     "terraform",
		Command:      cmd,
		TTLSeconds:   300,
	})
	if err != nil {
		t.Fatalf("mintGoToken failed: %v", err)
	}
	if seenAuth != "Bearer intg_v2_operator_secret" {
		t.Fatalf("unexpected Authorization header: %q", seenAuth)
	}
	if seenTenant != "tenant-acme-prod" {
		t.Fatalf("unexpected X-Integrity-Tenant header: %q", seenTenant)
	}
	if seenBody["category"] != "terraform" {
		t.Fatalf("unexpected category: %v", seenBody["category"])
	}
	expectedHash := gotoken.CommandSHA256(cmd)
	if seenBody["command_sha256"] != expectedHash {
		t.Fatalf("expected command_sha256=%s, got %v", expectedHash, seenBody["command_sha256"])
	}
	if seenBody["ttl_seconds"] != float64(300) {
		t.Fatalf("expected ttl_seconds=300, got %v", seenBody["ttl_seconds"])
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed["token"] != "hdr.payload.sig" {
		t.Fatalf("unexpected response JSON: %s (err=%v)", string(raw), err)
	}

	// Server error returns non-nil error
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"FORBIDDEN"}`))
	}))
	defer errServer.Close()

	if _, err := mintGoToken(context.Background(), errServer.Client(), goMintConfig{
		ControlPlane: errServer.URL,
		TenantID:     "tenant-acme-prod",
		BearerToken:  "intg_v2_bad",
		Category:     "terraform",
		TTLSeconds:   300,
	}); err == nil {
		t.Fatal("expected error on HTTP 403 from control plane")
	}
}
