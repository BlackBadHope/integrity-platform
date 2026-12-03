package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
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

const daemonVersion = "2.0.0-alpha.2"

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
	count  atomic.Int64
	mu     sync.RWMutex
	ring   []LocalEvent
	cap    int
	subs   map[uint64]chan LocalEvent
	nextID uint64
}

func NewEventBus(capacity int) *EventBus {
	if capacity <= 0 {
		capacity = 1024
	}
	return &EventBus{
		ring: make([]LocalEvent, 0, capacity),
		cap:  capacity,
		subs: make(map[uint64]chan LocalEvent),
	}
}

// Subscribe registers a buffered non-blocking channel subscriber and returns an unsubscribe cleanup func.
func (eb *EventBus) Subscribe(buffer int) (<-chan LocalEvent, func()) {
	if buffer <= 0 {
		buffer = 128
	}
	ch := make(chan LocalEvent, buffer)
	eb.mu.Lock()
	eb.nextID++
	id := eb.nextID
	eb.subs[id] = ch
	eb.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			eb.mu.Lock()
			if existing, ok := eb.subs[id]; ok {
				delete(eb.subs, id)
				close(existing)
			}
			eb.mu.Unlock()
		})
	}
	return ch, unsub
}

// SubscriberCount returns the number of active subscribers on the event bus.
func (eb *EventBus) SubscriberCount() int {
	eb.mu.RLock()
	n := len(eb.subs)
	eb.mu.RUnlock()
	return n
}

func (eb *EventBus) Publish(evt LocalEvent) {
	eb.count.Add(1)
	eb.mu.Lock()
	defer eb.mu.Unlock()
	if len(eb.ring) >= eb.cap {
		eb.ring = eb.ring[1:]
	}
	eb.ring = append(eb.ring, evt)
	for _, ch := range eb.subs {
		select {
		case ch <- evt:
		default:
			// Non-blocking: hot hook path must never stall if an async shipper lags.
		}
	}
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
	leaseTTL                  time.Duration
	cloudKillswitchVersion    int64
	localPanicActive          bool
	allowInsecureLoopbackJWKS bool
}

func NewDaemon(tenantID, controlPlane, bearerToken, policyPath, jwksPath string) (*Daemon, error) {
	noncePath := gotoken.DefaultNonceStorePath()
	if envVal, exists := os.LookupEnv("INTEGRITY_NONCE_STORE_PATH"); exists {
		noncePath = strings.TrimSpace(envVal)
	}
	allowLoopback := strings.EqualFold(strings.TrimSpace(os.Getenv("INTEGRITY_ALLOW_INSECURE_LOOPBACK_JWKS")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("INTEGRITY_ALLOW_INSECURE_LOOPBACK_JWKS")), "true")
	return NewDaemonWithOptions(tenantID, controlPlane, bearerToken, policyPath, jwksPath, noncePath, allowLoopback)
}

func NewDaemonWithOptions(
	tenantID, controlPlane, bearerToken, policyPath, jwksPath, nonceStorePath string,
	allowInsecureLoopbackJWKS bool,
) (*Daemon, error) {
	bundle := policy.DefaultEnterpriseBundle(tenantID)
	if policyPath != "" {
		raw, err := os.ReadFile(policyPath)
		if err != nil {
			return nil, fmt.Errorf("load policy bundle %s: %w", policyPath, err)
		}
		loaded, err := policy.LoadBundleBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("parse policy bundle %s: %w", policyPath, err)
		}
		bundle = loaded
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

	verifier, err := gotoken.NewVerifierWithOptions(keys, cleanCP, cleanToken, httpClient, gotoken.VerifierOptions{
		NonceStorePath:            nonceStorePath,
		AllowInsecureLoopbackJWKS: allowInsecureLoopbackJWKS,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize GO-Token verifier: %w", err)
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}

	leaseTTL := 300 * time.Second
	if bundle.LeaseTTLSeconds > 0 {
		leaseTTL = time.Duration(bundle.LeaseTTLSeconds) * time.Second
	}

	now := time.Now().UTC()
	return &Daemon{
		bundle:                    bundle,
		evidence:                  evidence.NewCache(),
		bus:                       NewEventBus(1024),
		keys:                      keys,
		verifier:                  verifier,
		startedAt:                 now,
		controlPlane:              cleanCP,
		bearerToken:               cleanToken,
		hostID:                    hostname,
		lastSyncAt:                now,
		leaseTTL:                  leaseTTL,
		allowInsecureLoopbackJWKS: allowInsecureLoopbackJWKS,
	}, nil
}

// SetLeaseTTL updates the offline control-plane sync lease TTL watchdog duration.
func (d *Daemon) SetLeaseTTL(ttl time.Duration) {
	d.mu.Lock()
	d.leaseTTL = ttl
	d.mu.Unlock()
}

// effectiveModeLocked returns the active killswitch posture, tightening to at least
// READ_ONLY (or the bundle's offline_fallback_mode if stricter) when controlPlane is
// configured and the offline lease TTL has expired. Caller must hold d.mu.
func (d *Daemon) effectiveModeLocked(now time.Time) (policy.KillswitchMode, bool) {
	mode := d.bundle.Killswitch
	if d.controlPlane != "" && d.leaseTTL > 0 && now.Sub(d.lastSyncAt) > d.leaseTTL {
		fallback := d.bundle.OfflineFallbackMode
		if fallback.Severity() < policy.ModeReadOnly.Severity() {
			fallback = policy.ModeReadOnly
		}
		if policy.CanTighten(mode, fallback) {
			return fallback, true
		}
		return mode, true
	}
	return mode, false
}

func (d *Daemon) handleIPC(ctx context.Context, req ipc.Request) ipc.Response {
	switch req.Op {
	case "status":
		d.mu.RLock()
		effMode, leaseExpired := d.effectiveModeLocked(time.Now().UTC())
		tenantID := d.bundle.TenantID
		sha := d.bundle.DigestSHA256()
		d.mu.RUnlock()

		reason := fmt.Sprintf("integrityd %s (%s/%s) active", daemonVersion, runtime.GOOS, runtime.GOARCH)
		if leaseExpired {
			reason = fmt.Sprintf("%s (offline lease expired; fail-closed %s)", reason, effMode)
		}
		return ipc.Response{
			OK:              true,
			Allowed:         true,
			Action:          "status",
			Mode:            string(effMode),
			TenantID:        tenantID,
			PolicySHA256:    sha,
			EventsPublished: d.bus.Count(),
			UptimeSeconds:   int64(time.Since(d.startedAt).Seconds()),
			Reason:          reason,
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
		mode, _ := d.effectiveModeLocked(time.Now().UTC())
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
		mode, _ := d.effectiveModeLocked(time.Now().UTC())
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
		now := time.Now().UTC()
		d.mu.RLock()
		evalBundle := *d.bundle
		policySHA := d.bundle.DigestSHA256()
		baseMode := d.bundle.Killswitch
		effMode, leaseExpired := d.effectiveModeLocked(now)
		d.mu.RUnlock()
		evalBundle.Killswitch = effMode

		digest := ""
		hasFreshEvidence := false
		dirtyTreeReason := ""
		if req.Cwd != "" {
			digest, _ = evidence.ComputeWorkspaceDigest(req.Cwd)
			maxAge := time.Duration(evalBundle.EvidenceGate.MaxAgeSeconds) * time.Second
			if maxAge <= 0 {
				maxAge = 30 * time.Minute
			}
			hasFreshEvidence, _ = d.evidence.HasFresh(digest, evalBundle.EvidenceGate.RequiredChecks, maxAge, now)
			if hasFreshEvidence && evalBundle.EvidenceGate.Enabled && evalBundle.EvidenceGate.FailClosedOnDirtyTree {
				dirty, dirtyErr := evidence.IsGitWorktreeDirty(req.Cwd)
				if dirtyErr != nil {
					hasFreshEvidence = false
					dirtyTreeReason = fmt.Sprintf("git worktree check failed (fail-closed): %v", dirtyErr)
				} else if dirty {
					hasFreshEvidence = false
					dirtyTreeReason = "git worktree is dirty (fail_closed_on_dirty_tree)"
				}
			}
		}

		// Cryptographic Ed25519 JIT GO-Token verification + single-use nonce consumption
		// (only invoked when the command actually reaches a `require_jit_go` gate so nonces are never wasted).
		hasValidGoToken := false
		goErrReason := ""
		if rule, needsGo := evalBundle.NeedsGoToken(req.Command, hasFreshEvidence); needsGo && strings.TrimSpace(req.GoToken) != "" {
			if _, err := d.verifier.VerifyAndConsume(ctx, req.GoToken, evalBundle.TenantID, rule.Category, req.Command, now); err == nil {
				hasValidGoToken = true
			} else {
				goErrReason = err.Error()
			}
		}

		dec := evalBundle.EvaluateCommand(req.Command, hasValidGoToken, hasFreshEvidence)
		if !dec.Allowed && goErrReason != "" {
			dec.Reason = fmt.Sprintf("%s (GO-Token rejected: %s)", dec.Reason, goErrReason)
		}
		if !dec.Allowed && dirtyTreeReason != "" && dec.Action == "require_evidence" {
			dec.Reason = fmt.Sprintf("%s (%s)", dec.Reason, dirtyTreeReason)
		}
		if !dec.Allowed && leaseExpired && effMode != baseMode {
			dec.Reason = fmt.Sprintf("%s (offline control-plane lease expired)", dec.Reason)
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
			TenantID:        evalBundle.TenantID,
			PolicySHA256:    policySHA,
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
	_ = d.keys.LoadJWKSFromURLWithOptions(ctx, client, d.controlPlane+"/.well-known/jwks.json", d.allowInsecureLoopbackJWKS)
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

// runHeartbeatLoop sends periodic host heartbeats to TenantDO on startup and every 30s.
func (d *Daemon) runHeartbeatLoop(ctx context.Context) {
	if d.controlPlane == "" || d.bearerToken == "" {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	_ = d.sendHeartbeatOnce(ctx, client)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = d.sendHeartbeatOnce(ctx, client)
		}
	}
}

// sendHeartbeatOnce posts host metadata and active policy digest to POST /api/v2/hosts/heartbeat.
func (d *Daemon) sendHeartbeatOnce(ctx context.Context, client *http.Client) error {
	if d.controlPlane == "" || d.bearerToken == "" {
		return nil
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	d.mu.RLock()
	tenantID := d.bundle.TenantID
	policySHA := d.bundle.DigestSHA256()
	hostID := d.hostID
	d.mu.RUnlock()

	payload := map[string]any{
		"host_id":        hostID,
		"hostname":       hostID,
		"os":             runtime.GOOS,
		"arch":           runtime.GOARCH,
		"daemon_version": daemonVersion,
		"policy_sha256":  policySHA,
		"status":         "online",
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal heartbeat payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.controlPlane+"/api/v2/hosts/heartbeat", bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("build heartbeat request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.bearerToken)
	if tenantID != "" {
		req.Header.Set("X-Integrity-Tenant", tenantID)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send heartbeat: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func shouldNotarizeEvent(evt LocalEvent) bool {
	if evt.Kind == "hook.evaluate" && !evt.Allowed {
		return true
	}
	return evt.Kind == "killswitch.local_panic"
}

// shipWitnessLoop subscribes to the daemon EventBus and asynchronously notarizes
// blocked hooks and local panic events as SHA-256 hashes (zero raw code egress).
func (d *Daemon) shipWitnessLoop(ctx context.Context, client *http.Client) {
	if d.controlPlane == "" || d.bearerToken == "" {
		return
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	ch, unsub := d.bus.Subscribe(256)
	defer unsub()

	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-ch:
			if !ok {
				return
			}
			if !shouldNotarizeEvent(evt) {
				continue
			}
			_ = d.notarizeEventOnce(ctx, client, evt)
		}
	}
}

func (d *Daemon) notarizeEventOnce(ctx context.Context, client *http.Client, evt LocalEvent) error {
	rawEvent, err := json.Marshal(evt)
	if err != nil {
		return fmt.Errorf("marshal witness event: %w", err)
	}
	sum := sha256.Sum256(rawEvent)
	eventSHA := hex.EncodeToString(sum[:])

	d.mu.RLock()
	tenantID := d.bundle.TenantID
	hostID := d.hostID
	d.mu.RUnlock()

	bodyBytes, err := json.Marshal(map[string]any{
		"host_id":      hostID,
		"event_sha256": eventSHA,
	})
	if err != nil {
		return fmt.Errorf("marshal witness request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.controlPlane+"/api/v2/witness/notarize", bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("build witness request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.bearerToken)
	if tenantID != "" {
		req.Header.Set("X-Integrity-Tenant", tenantID)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("witness notarize request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("witness notarize returned HTTP %d", resp.StatusCode)
	}
	return nil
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
	d.lastSyncAt = now
	switch {
	case ks.Mode.Severity() > currentMode.Severity():
		// Cloud posture is stricter: always tighten immediately.
		d.bundle.Killswitch = ks.Mode
		if ks.Version > d.cloudKillswitchVersion {
			d.cloudKillswitchVersion = ks.Version
		}
	case ks.Mode.Severity() < currentMode.Severity():
		// Cloud posture is looser: NEVER overwrite a local panic lockdown, and only allow
		// cloud-originated loosening when verified tenant_owner advances the CAS version.
		if d.localPanicActive {
			ignoredLoosen = true
		} else if ks.Version > d.cloudKillswitchVersion && strings.HasPrefix(ks.UpdatedBy, "tenant_owner:") {
			d.bundle.Killswitch = ks.Mode
			d.cloudKillswitchVersion = ks.Version
		} else {
			ignoredLoosen = true
		}
	default:
		if ks.Version > d.cloudKillswitchVersion {
			d.cloudKillswitchVersion = ks.Version
		}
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
	defaultAllowLoopback := strings.EqualFold(strings.TrimSpace(os.Getenv("INTEGRITY_ALLOW_INSECURE_LOOPBACK_JWKS")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("INTEGRITY_ALLOW_INSECURE_LOOPBACK_JWKS")), "true")
	nonceStore := flag.String("nonce-store", gotoken.DefaultNonceStorePath(), "path to persistent GO-Token nonce replay store (empty disables disk persistence)")
	allowInsecureLoopback := flag.Bool("allow-insecure-loopback-jwks", defaultAllowLoopback, "allow plaintext http:// JWKS only for 127.0.0.1/localhost testing")
	leaseTTL := flag.Duration("lease-ttl", 300*time.Second, "offline control-plane sync lease TTL before tightening to READ_ONLY")
	flag.Parse()

	daemon, err := NewDaemonWithOptions(*tenantID, *controlPlane, *token, *policyPath, *jwksPath, *nonceStore, *allowInsecureLoopback)
	if err != nil {
		log.Fatalf("integrityd startup failed: %v", err)
	}

	leaseExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "lease-ttl" {
			leaseExplicit = true
		}
	})
	if leaseExplicit || daemon.bundle.LeaseTTLSeconds <= 0 {
		daemon.SetLeaseTTL(*leaseTTL)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go daemon.runCloudSyncLoop(ctx)
	go daemon.runHeartbeatLoop(ctx)
	go daemon.shipWitnessLoop(ctx, nil)

	srv, err := ipc.NewServer(*endpoint, daemon.handleIPC)
	if err != nil {
		log.Fatalf("integrityd IPC bind failed on %s: %v", *endpoint, err)
	}
	defer srv.Close()

	daemon.mu.RLock()
	activeTenant := daemon.bundle.TenantID
	policySHA := daemon.bundle.DigestSHA256()
	activeLeaseTTL := daemon.leaseTTL
	daemon.mu.RUnlock()

	log.Printf("integrityd %s listening on %s (%s) tenant=%s policy_sha256=%s lease_ttl=%s",
		daemonVersion, srv.Addr(), ipc.TransportName(), activeTenant, policySHA[:12], activeLeaseTTL)

	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("integrityd serve error: %v", err)
	}
	log.Println("integrityd shut down cleanly")
}
