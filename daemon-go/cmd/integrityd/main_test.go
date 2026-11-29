package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/gotoken"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/ipc"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/policy"
)

func TestHookEnforcesRealEd25519GoTokenAndSingleUseNonce(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	serverKeys := gotoken.NewKeyRing()
	_ = serverKeys.AddPublicKey("witness-ci-1", pub)
	jwksDoc := serverKeys.ExportJWKS()

	var mu sync.Mutex
	consumedNonces := make(map[string]bool)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(jwksDoc)
		case "/api/v2/go/verify-nonce":
			if r.Header.Get("X-Integrity-Tenant") != "tenant-acme-prod" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var body struct {
				Nonce string `json:"nonce"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			defer mu.Unlock()
			if consumedNonces[body.Nonce] {
				w.WriteHeader(http.StatusConflict)
				return
			}
			consumedNonces[body.Nonce] = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "consumed": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	d, err := NewDaemon("tenant-acme-prod", ts.URL, "intg_v2_test_daemon_token", "", "")
	if err != nil {
		t.Fatalf("NewDaemon failed: %v", err)
	}

	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "main.tf"), []byte("resource \"null\" \"x\" {}\n"), 0o644)

	// Record fresh unit-tests evidence for workDir
	evResp := d.handleIPC(context.Background(), ipc.Request{
		Op:        "evidence",
		CheckName: "unit-tests",
		Command:   "go test ./...",
		Cwd:       workDir,
		ExitCode:  0,
		Actor:     "test",
	})
	if !evResp.OK || !evResp.Allowed {
		t.Fatalf("expected evidence recorded, got %+v", evResp)
	}

	// 1. Arbitrary 24-char garbage GO-Token MUST be REJECTED (proves MAJOR-1 stub is gone!)
	fakeResp := d.handleIPC(context.Background(), ipc.Request{
		Op:      "hook",
		Command: "terraform apply plan.out",
		Cwd:     workDir,
		GoToken: "aaaaaaaaaaaaaaaaaaaaaaaa",
		Actor:   "agent",
	})
	if fakeResp.Allowed || fakeResp.Action != "require_jit_go" || !strings.Contains(fakeResp.Reason, "GO-Token rejected") {
		t.Fatalf("expected arbitrary string GO-Token to be rejected, got %+v", fakeResp)
	}

	// 2. Real Ed25519-signed GO-Token succeeds once, then replay on 2nd call MUST fail!
	tok, err := gotoken.Sign(priv, "witness-ci-1", gotoken.Claims{
		TenantID:      "tenant-acme-prod",
		Nonce:         "nonce_daemon_e2e_1234567890abcdef",
		Category:      "terraform",
		CommandSHA256: gotoken.CommandSHA256("terraform apply plan.out"),
		IssuedAt:      time.Now().UTC().Unix(),
		ExpiresAt:     time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	okResp := d.handleIPC(context.Background(), ipc.Request{
		Op:      "hook",
		Command: "terraform apply plan.out",
		Cwd:     workDir,
		GoToken: tok,
		Actor:   "agent",
	})
	if !okResp.Allowed || okResp.Action != "allow" {
		t.Fatalf("expected valid Ed25519 GO-Token to allow terraform apply, got %+v", okResp)
	}

	replayResp := d.handleIPC(context.Background(), ipc.Request{
		Op:      "hook",
		Command: "terraform apply plan.out",
		Cwd:     workDir,
		GoToken: tok,
		Actor:   "agent",
	})
	if replayResp.Allowed || !strings.Contains(replayResp.Reason, "replay") {
		t.Fatalf("expected replayed GO-Token to be rejected, got %+v", replayResp)
	}
}

func TestSyncKillswitchSendsTenantHeaderAndNeverOverwritesLocalPanic(t *testing.T) {
	var mu sync.Mutex
	cloudState := struct {
		Mode      policy.KillswitchMode `json:"mode"`
		Version   int64                 `json:"version"`
		UpdatedBy string                `json:"updated_by"`
	}{
		Mode:      policy.ModeOpen,
		Version:   1,
		UpdatedBy: "system:bootstrap",
	}
	var seenTenantHeaders []string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/killswitch" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		seenTenantHeaders = append(seenTenantHeaders, r.Header.Get("X-Integrity-Tenant"))
		stateCopy := cloudState
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(stateCopy)
	}))
	defer ts.Close()

	d, err := NewDaemon("tenant-bank-eu", ts.URL, "intg_v2_test_token", "", "")
	if err != nil {
		t.Fatalf("NewDaemon failed: %v", err)
	}

	// 1. Local panic tightens to LOCKDOWN (and also supports explicit --mode KILL)
	panicResp := d.handleIPC(context.Background(), ipc.Request{
		Op:     "panic",
		Mode:   "LOCKDOWN",
		Reason: "local_operator_emergency",
		Actor:  "cli-panic",
	})
	if !panicResp.OK || panicResp.Mode != string(policy.ModeLockdown) {
		t.Fatalf("expected LOCKDOWN after local panic, got %+v", panicResp)
	}

	// 2. Cloud still reports OPEN (v1): syncKillswitchOnce MUST send X-Integrity-Tenant AND keep LOCKDOWN!
	d.syncKillswitchOnce(context.Background(), ts.Client())
	if d.bundle.Killswitch != policy.ModeLockdown {
		t.Fatalf("cloud OPEN must NEVER overwrite local LOCKDOWN panic, got %s", d.bundle.Killswitch)
	}

	mu.Lock()
	if len(seenTenantHeaders) != 1 || seenTenantHeaders[0] != "tenant-bank-eu" {
		t.Fatalf("expected X-Integrity-Tenant=tenant-bank-eu, got %v", seenTenantHeaders)
	}
	// 3. Cloud tightens further to KILL (v2): daemon MUST immediately tighten LOCKDOWN -> KILL
	cloudState.Mode = policy.ModeKill
	cloudState.Version = 2
	cloudState.UpdatedBy = "tenant_owner:ciso"
	mu.Unlock()

	d.syncKillswitchOnce(context.Background(), ts.Client())
	if d.bundle.Killswitch != policy.ModeKill {
		t.Fatalf("expected cloud KILL to tighten daemon to KILL, got %s", d.bundle.Killswitch)
	}

	// 4. Explicit panic --mode KILL when already OPEN tightens straight to KILL
	d2, _ := NewDaemon("tenant-bank-eu", ts.URL, "intg_v2_test_token", "", "")
	killResp := d2.handleIPC(context.Background(), ipc.Request{
		Op:     "panic",
		Mode:   "KILL",
		Reason: "total_halt",
		Actor:  "cli-panic",
	})
	if !killResp.OK || killResp.Mode != string(policy.ModeKill) {
		t.Fatalf("expected panic --mode KILL to set KILL, got %+v", killResp)
	}

	// 5. Invalid panic --mode OPEN MUST be rejected
	badPanic := d2.handleIPC(context.Background(), ipc.Request{
		Op:   "panic",
		Mode: "OPEN",
	})
	if badPanic.OK {
		t.Fatalf("expected panic --mode OPEN to fail, got %+v", badPanic)
	}
}
