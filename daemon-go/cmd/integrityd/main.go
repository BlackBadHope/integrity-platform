package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/evidence"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/gotoken"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/ipc"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/policy"
)

const daemonVersion = "2.0.0"

// LocalEvent represents an immutable security telemetry event on the daemon event bus.
type LocalEvent struct {
	Timestamp string `json:"ts"`
	Kind      string `json:"kind"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Allowed   bool   `json:"allowed"`
	RuleID    string `json:"rule_id,omitempty"`
	Mode      string `json:"mode"`
	Reason    string `json:"reason"`
}

// EventBus fans out local firewall decisions to async witness/SIEM shippers.
type EventBus struct {
	count atomic.Int64
	mu    sync.RWMutex
	ring  []LocalEvent
	cap   int
}

func NewEventBus(capacity int) *EventBus {
	return &EventBus{ring: make([]LocalEvent, 0, capacity), cap: capacity}
}

func (eb *EventBus) Publish(evt LocalEvent) {
	eb.count.Add(1)
	eb.mu.Lock()
	defer eb.mu.Unlock()
	if len(eb.ring) >= eb.cap {
		eb.ring = eb.ring[1:]
	}
	eb.ring = append(eb.ring, evt)
}

func (eb *EventBus) Count() int64 {
	return eb.count.Load()
}

// Daemon is the privileged endpoint security agent (`root` on Linux/macOS, `SYSTEM` on Windows).
type Daemon struct {
	mu                     sync.RWMutex
	bundle                 *policy.Bundle
	evidence               *evidence.Cache
	bus                    *EventBus
	keys                   *gotoken.KeyRing
	verifier               *gotoken.Verifier
	startedAt              time.Time
	controlPlane           string
	bearerToken            string
	hostID                 string
	lastSyncAt             time.Time
	cloudKillswitchVersion int64
	localPanicActive       bool
}

func NewDaemon(tenantID, controlPlane, bearerToken, policyPath, jwksPath string) (*Daemon, error) {
	bundle := policy.DefaultEnterpriseBundle(tenantID)
	if policyPath != "" {
		raw, err := os.ReadFile(policyPath)
		if err != nil {
			return nil, fmt.Errorf("load policy bundle %s: %w", policyPath, err)
		}
		var custom policy.Bundle
		if err := json.Unmarshal(raw, &custom); err != nil {
			return nil, fmt.Errorf("parse policy bundle %s: %w", policyPath, err)
		}
		if err := custom.Compile(); err != nil {
			return nil, err
		}
		bundle = &custom
	}

	keys := gotoken.NewKeyRing()
	if jwksPath != "" {
		if err := keys.LoadJWKSFile(jwksPath); err != nil {
			return nil, fmt.Errorf("load JWKS %s: %w", jwksPath, err)
		}
	}

	cleanCP := strings.TrimRight(strings.TrimSpace(controlPlane), "/")
	cleanToken := strings.TrimSpace(bearerToken)
	httpClient := &http.Client{Timeout: 4 * time.Second}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}

	return &Daemon{
		bundle:       bundle,
		evidence:     evidence.NewCache(),
		bus:          NewEventBus(1024),
		keys:         keys,
		verifier:     gotoken.NewVerifier(keys, cleanCP, cleanToken, httpClient),
		startedAt:    time.Now().UTC(),
		controlPlane: cleanCP,
		bearerToken:  cleanToken,
		hostID:       hostname,
		lastSyncAt:   time.Now().UTC(),
	}, nil
}

func (d *Daemon) handleIPC(ctx context.Context, req ipc.Request) ipc.Response {
	switch req.Op {
	case "status":
		d.mu.RLock()
		b := d.bundle
		d.mu.RUnlock()
		return ipc.Response{
			OK:              true,
			Allowed:         true,
			Action:          "status",
			Mode:            string(b.Killswitch),
			TenantID:        b.TenantID,
			PolicySHA256:    b.DigestSHA256(),
			EventsPublished: d.bus.Count(),
			UptimeSeconds:   int64(time.Since(d.startedAt).Seconds()),
			Reason:          fmt.Sprintf("integrityd %s (%s/%s) active", daemonVersion, runtime.GOOS, runtime.GOARCH),
		}

	case "panic":
		target := policy.ModeLockdown
		if strings.TrimSpace(req.Mode) != "" {
			target = policy.KillswitchMode(strings.ToUpper(strings.TrimSpace(req.Mode)))
		}
		if target != policy.ModeReadOnly && target != policy.ModeLockdown && target != policy.ModeKill {
			return ipc.Response{
				OK:      false,
				Allowed: false,
				Action:  "deny",
				Reason:  fmt.Sprintf("invalid panic mode %q (must tighten to READ_ONLY, LOCKDOWN, or KILL)", req.Mode),
			}
		}

		d.mu.Lock()
		prev := d.bundle.Killswitch
		if policy.CanTighten(prev, target) {
			d.bundle.Killswitch = target
		}
		d.localPanicActive = true
		mode := d.bundle.Killswitch
		tenantID := d.bundle.TenantID
		sha := d.bundle.DigestSHA256()
		d.mu.Unlock()

		d.bus.Publish(LocalEvent{
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			Kind:      "killswitch.local_panic",
			Actor:     req.Actor,
			Action:    "tighten",
			Allowed:   true,
			Mode:      string(mode),
			Reason:    req.Reason,
		})
		return ipc.Response{
			OK:           true,
			Allowed:      true,
			Action:       "panic",
			Mode:         string(mode),
			TenantID:     tenantID,
			PolicySHA256: sha,
			Reason:       fmt.Sprintf("Local killswitch tightened %s -> %s (%s)", prev, mode, req.Reason),
		}

	case "evidence":
		digest := req.WorkspaceDigest
		if digest == "" && req.Cwd != "" {
			digest, _ = evidence.ComputeWorkspaceDigest(req.Cwd)
		}
		checkName := req.CheckName
		if checkName == "" {
			checkName = "unit-tests"
		}
		d.evidence.Record(evidence.Receipt{
			WorkspaceDigest: digest,
			CheckName:       checkName,
			Command:         req.Command,
			ExitCode:        req.ExitCode,
			Passed:          req.ExitCode == 0,
			RecordedAt:      time.Now().UTC(),
		})
		d.mu.RLock()
		mode := d.bundle.Killswitch
		d.mu.RUnlock()
		d.bus.Publish(LocalEvent{
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			Kind:      "evidence.recorded",
			Actor:     req.Actor,
			Action:    checkName,
			Allowed:   req.ExitCode == 0,
			Mode:      string(mode),
			Reason:    fmt.Sprintf("digest=%s exit=%d", digest, req.ExitCode),
		})
		return ipc.Response{
			OK:              true,
			Allowed:         req.ExitCode == 0,
			Action:          "evidence",
			Mode:            string(mode),
			WorkspaceDigest: digest,
			Reason:          "evidence receipt cached",
		}

	case "hook":
		d.mu.RLock()
		b := d.bundle
		d.mu.RUnlock()

		digest := ""
		hasFreshEvidence := false
		if req.Cwd != "" {
			digest, _ = evidence.ComputeWorkspaceDigest(req.Cwd)
			maxAge := time.Duration(b.EvidenceGate.MaxAgeSeconds) * time.Second
			if maxAge <= 0 {
				maxAge = 30 * time.Minute
			}
			hasFreshEvidence, _ = d.evidence.HasFresh(digest, b.EvidenceGate.RequiredChecks, maxAge, time.Now().UTC())
		}

		// Cryptographic Ed25519 JIT GO-Token verification + single-use nonce consumption
		// (only invoked when the command actually reaches a `require_jit_go` gate so nonces are never wasted).
		hasValidGoToken := false
		goErrReason := ""
		if rule, needsGo := b.NeedsGoToken(req.Command, hasFreshEvidence); needsGo && strings.TrimSpace(req.GoToken) != "" {
			if _, err := d.verifier.VerifyAndConsume(ctx, req.GoToken, b.TenantID, rule.Category, req.Command, time.Now().UTC()); err == nil {
				hasValidGoToken = true
			} else {
				goErrReason = err.Error()
			}
		}

		dec := b.EvaluateCommand(req.Command, hasValidGoToken, hasFreshEvidence)
		if !dec.Allowed && goErrReason != "" {
			dec.Reason = fmt.Sprintf("%s (GO-Token rejected: %s)", dec.Reason, goErrReason)
		}

		d.bus.Publish(LocalEvent{
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			Kind:      "hook.evaluate",
			Actor:     req.Actor,
			Action:    dec.Action,
			Allowed:   dec.Allowed,
			RuleID:    dec.RuleID,
			Mode:      string(dec.Mode),
			Reason:    dec.Reason,
		})

		return ipc.Response{
			OK:              true,
			Allowed:         dec.Allowed,
			Action:          dec.Action,
			Mode:            string(dec.Mode),
			TenantID:        b.TenantID,
			PolicySHA256:    b.DigestSHA256(),
			WorkspaceDigest: digest,
			Reason:          dec.Reason,
			RuleID:          dec.RuleID,
			Category:        dec.Category,
			RedactedCommand: dec.RedactedCommand,
			SecretMatches:   dec.SecretMatches,
		}

	default:
		return ipc.Response{
			OK:      false,
			Allowed: false,
			Action:  "deny",
			Reason:  fmt.Sprintf("unsupported IPC operation: %s", req.Op),
		}
	}
}

// runCloudSyncLoop polls TenantDO /api/v2/killswitch and refreshes public JWKS in the background
// so the hot hook path stays <2ms completely off the network for normal commands.
func (d *Daemon) runCloudSyncLoop(ctx context.Context) {
	if d.controlPlane == "" || d.bearerToken == "" {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	_ = d.keys.LoadJWKSFromURL(ctx, client, d.controlPlane+"/.well-known/jwks.json")
	d.syncKillswitchOnce(ctx, client)

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.syncKillswitchOnce(ctx, client)
		}
	}
}

func (d *Daemon) syncKillswitchOnce(ctx context.Context, client *http.Client) {
	d.mu.RLock()
	tenantID := d.bundle.TenantID
	d.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.controlPlane+"/api/v2/killswitch", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+d.bearerToken)
	if tenantID != "" {
		req.Header.Set("X-Integrity-Tenant", tenantID)
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var ks struct {
		Mode      policy.KillswitchMode `json:"mode"`
		Version   int64                 `json:"version"`
		UpdatedBy string                `json:"updated_by"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ks); err != nil {
		return
	}
	if ks.Mode.Severity() < 0 {
		return
	}

	var ignoredLoosen bool
	var currentMode policy.KillswitchMode

	d.mu.Lock()
	currentMode = d.bundle.Killswitch
	now := time.Now().UTC()
	switch {
	case ks.Mode.Severity() > currentMode.Severity():
		// Cloud posture is stricter: always tighten immediately.
		d.bundle.Killswitch = ks.Mode
		if ks.Version > d.cloudKillswitchVersion {
			d.cloudKillswitchVersion = ks.Version
		}
		d.lastSyncAt = now
	case ks.Mode.Severity() < currentMode.Severity():
		// Cloud posture is looser: NEVER overwrite a local panic lockdown, and only allow
		// cloud-originated loosening when verified tenant_owner advances the CAS version.
		if d.localPanicActive {
			ignoredLoosen = true
		} else if ks.Version > d.cloudKillswitchVersion && strings.HasPrefix(ks.UpdatedBy, "tenant_owner:") {
			d.bundle.Killswitch = ks.Mode
			d.cloudKillswitchVersion = ks.Version
			d.lastSyncAt = now
		} else {
			ignoredLoosen = true
		}
	default:
		if ks.Version > d.cloudKillswitchVersion {
			d.cloudKillswitchVersion = ks.Version
		}
		d.lastSyncAt = now
	}
	d.mu.Unlock()

	if ignoredLoosen {
		d.bus.Publish(LocalEvent{
			Timestamp: now.Format(time.RFC3339Nano),
			Kind:      "killswitch.cloud_loosen_ignored",
			Actor:     "cloud-sync",
			Action:    "keep_strict",
			Allowed:   false,
			Mode:      string(currentMode),
			Reason:    fmt.Sprintf("Refused to loosen local mode %s to cloud mode %s (version=%d updated_by=%s)", currentMode, ks.Mode, ks.Version, ks.UpdatedBy),
		})
	}
}

func main() {
	endpoint := flag.String("ipc", ipc.DefaultEndpoint(), "local IPC socket/pipe endpoint")
	tenantID := flag.String("tenant", "tenant-acme-prod", "tenant identifier")
	policyPath := flag.String("policy", "", "optional path to JSON policy bundle")
	jwksPath := flag.String("jwks", os.Getenv("INTEGRITY_JWKS_PATH"), "optional path to Ed25519 JWKS JSON file")
	controlPlane := flag.String("control-plane", os.Getenv("INTEGRITY_CONTROL_PLANE_URL"), "Cloudflare Workers control-plane base URL")
	token := flag.String("token", os.Getenv("INTEGRITY_DAEMON_TOKEN"), "scoped daemon bearer token")
	flag.Parse()

	daemon, err := NewDaemon(*tenantID, *controlPlane, *token, *policyPath, *jwksPath)
	if err != nil {
		log.Fatalf("integrityd startup failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go daemon.runCloudSyncLoop(ctx)

	srv, err := ipc.NewServer(*endpoint, daemon.handleIPC)
	if err != nil {
		log.Fatalf("integrityd IPC bind failed on %s: %v", *endpoint, err)
	}
	defer srv.Close()
	log.Printf("integrityd %s listening on %s (%s) tenant=%s policy_sha256=%s",
		daemonVersion, srv.Addr(), ipc.TransportName(), daemon.bundle.TenantID, daemon.bundle.DigestSHA256()[:12])

	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("integrityd serve error: %v", err)
	}
	log.Println("integrityd shut down cleanly")
}
