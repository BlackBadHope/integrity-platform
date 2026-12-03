package gotoken

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxConsumedNonces caps the bounded nonce replay store to prevent memory/disk DoS.
	DefaultMaxConsumedNonces = 10000
	// DefaultJWKSRefreshCooldown rate-limits unknown-kid JWKS network fetches.
	DefaultJWKSRefreshCooldown = 30 * time.Second
)

// JWK represents an Ed25519 public key entry from `GET /.well-known/jwks.json`.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	X   string `json:"x"`
}

// JWKS represents a JSON Web Key Set document.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// Header is the EdDSA JWS protected header for JIT GO-Tokens.
type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid"`
}

// Claims holds the signed payload of a single-use JIT GO-Token.
type Claims struct {
	TenantID      string `json:"tenant_id"`
	Nonce         string `json:"nonce"`
	Category      string `json:"category,omitempty"`
	CommandSHA256 string `json:"command_sha256,omitempty"`
	IssuedTo      string `json:"issued_to,omitempty"`
	IssuedAt      int64  `json:"iat,omitempty"`
	ExpiresAt     int64  `json:"exp"`
}

// KeyRing stores trusted Ed25519 public keys keyed by `kid`.
type KeyRing struct {
	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey
}

// NewKeyRing creates an empty Ed25519 public keyring.
func NewKeyRing() *KeyRing {
	return &KeyRing{keys: make(map[string]ed25519.PublicKey)}
}

// AddPublicKey registers one Ed25519 public key under `kid`.
func (kr *KeyRing) AddPublicKey(kid string, pub ed25519.PublicKey) error {
	if strings.TrimSpace(kid) == "" {
		return errors.New("kid is required")
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key size: %d", len(pub))
	}
	cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(cp, pub)

	kr.mu.Lock()
	kr.keys[kid] = cp
	kr.mu.Unlock()
	return nil
}

// LoadJWKSBytes parses a JWKS JSON document and loads all valid Ed25519 public keys.
func (kr *KeyRing) LoadJWKSBytes(raw []byte) error {
	var doc JWKS
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse JWKS JSON: %w", err)
	}
	loaded := make(map[string]ed25519.PublicKey)
	for _, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || strings.TrimSpace(k.Kid) == "" || strings.TrimSpace(k.X) == "" {
			continue
		}
		pubBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			continue
		}
		loaded[k.Kid] = ed25519.PublicKey(pubBytes)
	}
	if len(loaded) == 0 {
		return errors.New("JWKS contained zero valid Ed25519 keys")
	}

	kr.mu.Lock()
	for kid, pub := range loaded {
		kr.keys[kid] = pub
	}
	kr.mu.Unlock()
	return nil
}

// LoadJWKSFile loads Ed25519 public keys from a local JWKS JSON file.
func (kr *KeyRing) LoadJWKSFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read JWKS file %s: %w", path, err)
	}
	return kr.LoadJWKSBytes(raw)
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateJWKSURL enforces HTTPS for JWKS discovery to prevent MITM key injection.
// Plaintext HTTP is rejected unless allowInsecureLoopback is explicitly true AND the host is loopback.
func ValidateJWKSURL(jwksURL string, allowInsecureLoopback bool) error {
	trimmed := strings.TrimSpace(jwksURL)
	if trimmed == "" {
		return errors.New("JWKS URL is empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid JWKS URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := parsed.Hostname()
	if host == "" {
		return errors.New("JWKS URL missing host")
	}
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && allowInsecureLoopback && isLoopbackHost(host) {
		return nil
	}
	return fmt.Errorf("refusing insecure JWKS URL %q: https:// scheme is required", trimmed)
}

// LoadJWKSFromURL fetches and loads public Ed25519 keys from an HTTPS `/.well-known/jwks.json` endpoint.
func (kr *KeyRing) LoadJWKSFromURL(ctx context.Context, client *http.Client, jwksURL string) error {
	return kr.LoadJWKSFromURLWithOptions(ctx, client, jwksURL, false)
}

// LoadJWKSFromURLWithOptions fetches and loads public Ed25519 keys from `/.well-known/jwks.json`,
// enforcing HTTPS unless allowInsecureLoopback is explicitly enabled for local loopback tests.
func (kr *KeyRing) LoadJWKSFromURLWithOptions(ctx context.Context, client *http.Client, jwksURL string, allowInsecureLoopback bool) error {
	if err := ValidateJWKSURL(jwksURL, allowInsecureLoopback); err != nil {
		return err
	}
	var safeClient http.Client
	if client == nil {
		safeClient = http.Client{Timeout: 4 * time.Second}
	} else {
		safeClient = *client
	}
	origRedirect := safeClient.CheckRedirect
	safeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := ValidateJWKSURL(req.URL.String(), allowInsecureLoopback); err != nil {
			return fmt.Errorf("blocked JWKS redirect: %w", err)
		}
		if origRedirect != nil {
			return origRedirect(req, via)
		}
		if len(via) >= 5 {
			return errors.New("stopped after 5 JWKS redirects")
		}
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := safeClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS fetch returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return err
	}
	return kr.LoadJWKSBytes(raw)
}

// Get retrieves an Ed25519 public key by `kid`.
func (kr *KeyRing) Get(kid string) (ed25519.PublicKey, bool) {
	kr.mu.RLock()
	pub, ok := kr.keys[kid]
	kr.mu.RUnlock()
	return pub, ok
}

// Count returns the number of loaded public keys.
func (kr *KeyRing) Count() int {
	kr.mu.RLock()
	n := len(kr.keys)
	kr.mu.RUnlock()
	return n
}

// ExportJWKS exports all public keys in standard JWKS JSON format.
func (kr *KeyRing) ExportJWKS() JWKS {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	out := JWKS{Keys: make([]JWK, 0, len(kr.keys))}
	for kid, pub := range kr.keys {
		out.Keys = append(out.Keys, JWK{
			Kty: "OKP",
			Crv: "Ed25519",
			Kid: kid,
			Use: "sig",
			Alg: "EdDSA",
			X:   base64.RawURLEncoding.EncodeToString(pub),
		})
	}
	return out
}

// Sign mints a compact EdDSA JWS JIT GO-Token (`b64u(header).b64u(claims).b64u(sig)`).
func Sign(priv ed25519.PrivateKey, kid string, claims Claims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Ed25519 private key")
	}
	if strings.TrimSpace(kid) == "" {
		return "", errors.New("kid is required")
	}
	if strings.TrimSpace(claims.TenantID) == "" {
		return "", errors.New("claims.tenant_id is required")
	}
	if len(strings.TrimSpace(claims.Nonce)) < 16 {
		return "", errors.New("claims.nonce must be at least 16 characters")
	}
	if claims.ExpiresAt <= 0 {
		return "", errors.New("claims.exp is required")
	}

	hdrBytes, err := json.Marshal(Header{Alg: "EdDSA", Typ: "IGOT+jwt", Kid: kid})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// CommandSHA256 computes the canonical lowercase SHA-256 hex digest of a trimmed command string.
func CommandSHA256(command string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(command)))
	return hex.EncodeToString(sum[:])
}

// DefaultNonceStorePath returns the default per-user persistent nonce replay store path.
func DefaultNonceStorePath() string {
	if env := strings.TrimSpace(os.Getenv("INTEGRITY_NONCE_STORE_PATH")); env != "" {
		return env
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "integrityd", "consumed_nonces.json")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".integrity", "state", "consumed_nonces.json")
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		return filepath.Join(cacheDir, "integrityd", "consumed_nonces.json")
	}
	return filepath.Join(os.TempDir(), "integrityd-consumed-nonces.json")
}

// VerifierOptions configures persistent nonce replay protection and JWKS fetch hardening.
type VerifierOptions struct {
	NonceStorePath            string
	MaxConsumedNonces         int
	AllowInsecureLoopbackJWKS bool
	JWKSRefreshCooldown       time.Duration
}

type persistedNonceStore struct {
	Version int              `json:"version"`
	Nonces  map[string]int64 `json:"nonces"`
}

// Verifier performs fail-closed Ed25519 signature verification and single-use nonce consumption.
type Verifier struct {
	keys                      *KeyRing
	controlPlane              string
	bearerToken               string
	client                    *http.Client
	allowInsecureLoopbackJWKS bool
	jwksRefreshCooldown       time.Duration
	nonceStorePath            string
	maxConsumedNonces         int

	mu              sync.Mutex
	consumed        map[string]time.Time
	lastJWKSRefresh time.Time
}

// NewVerifier creates a JIT GO-Token verifier backed by a public JWKS keyring and optional TenantDO control plane.
func NewVerifier(keys *KeyRing, controlPlane, bearerToken string, client *http.Client) *Verifier {
	v, _ := NewVerifierWithOptions(keys, controlPlane, bearerToken, client, VerifierOptions{})
	return v
}

// NewVerifierWithOptions creates a hardened JIT GO-Token verifier with optional persistent nonce storage,
// strict max-entries cap, HTTPS-pinned JWKS enforcement, and unknown-kid refresh rate limiting.
func NewVerifierWithOptions(
	keys *KeyRing,
	controlPlane string,
	bearerToken string,
	client *http.Client,
	opts VerifierOptions,
) (*Verifier, error) {
	if keys == nil {
		keys = NewKeyRing()
	}
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}
	maxNonces := opts.MaxConsumedNonces
	if maxNonces <= 0 {
		maxNonces = DefaultMaxConsumedNonces
	}
	cooldown := opts.JWKSRefreshCooldown
	if cooldown <= 0 {
		cooldown = DefaultJWKSRefreshCooldown
	}
	v := &Verifier{
		keys:                      keys,
		controlPlane:              strings.TrimRight(strings.TrimSpace(controlPlane), "/"),
		bearerToken:               strings.TrimSpace(bearerToken),
		client:                    client,
		allowInsecureLoopbackJWKS: opts.AllowInsecureLoopbackJWKS,
		jwksRefreshCooldown:       cooldown,
		nonceStorePath:            strings.TrimSpace(opts.NonceStorePath),
		maxConsumedNonces:         maxNonces,
		consumed:                  make(map[string]time.Time),
	}
	if v.nonceStorePath != "" {
		if err := v.loadNonceStoreLocked(time.Now().UTC()); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// SetAllowInsecureLoopbackJWKS toggles explicit loopback-only HTTP JWKS allowance (intended for tests).
func (v *Verifier) SetAllowInsecureLoopbackJWKS(allow bool) {
	v.mu.Lock()
	v.allowInsecureLoopbackJWKS = allow
	v.mu.Unlock()
}

// SetJWKSRefreshCooldown sets the minimum cooldown interval between unknown-kid JWKS refreshes.
func (v *Verifier) SetJWKSRefreshCooldown(d time.Duration) {
	if d <= 0 {
		d = DefaultJWKSRefreshCooldown
	}
	v.mu.Lock()
	v.jwksRefreshCooldown = d
	v.mu.Unlock()
}

// SetMaxConsumedNonces updates the strict entry cap of the consumed nonce store.
func (v *Verifier) SetMaxConsumedNonces(maxEntries int) {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxConsumedNonces
	}
	v.mu.Lock()
	v.maxConsumedNonces = maxEntries
	v.pruneAndBoundLocked(time.Now().UTC())
	v.mu.Unlock()
}

// SetNonceStorePath configures (or clears when empty) the persistent nonce store file and loads existing entries.
func (v *Verifier) SetNonceStorePath(path string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.nonceStorePath = strings.TrimSpace(path)
	if v.nonceStorePath == "" {
		return nil
	}
	return v.loadNonceStoreLocked(time.Now().UTC())
}

// ConsumedCount returns the number of active nonces tracked in the verifier store.
func (v *Verifier) ConsumedCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.consumed)
}

func (v *Verifier) loadNonceStoreLocked(now time.Time) error {
	raw, err := os.ReadFile(v.nonceStorePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read nonce store %s: %w", v.nonceStorePath, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var doc persistedNonceStore
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse nonce store %s: %w", v.nonceStorePath, err)
	}
	for n, expUnix := range doc.Nonces {
		clean := strings.TrimSpace(n)
		if clean == "" || expUnix <= 0 {
			continue
		}
		v.consumed[clean] = time.Unix(expUnix, 0).UTC()
	}
	v.pruneAndBoundLocked(now)
	return nil
}

func (v *Verifier) pruneAndBoundLocked(now time.Time) {
	cutoff := now.Add(-5 * time.Minute)
	for n, exp := range v.consumed {
		if exp.Before(cutoff) {
			delete(v.consumed, n)
		}
	}
	if len(v.consumed) <= v.maxConsumedNonces {
		return
	}
	type entry struct {
		nonce string
		exp   time.Time
	}
	all := make([]entry, 0, len(v.consumed))
	for n, exp := range v.consumed {
		all = append(all, entry{nonce: n, exp: exp})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].exp.Equal(all[j].exp) {
			return all[i].nonce < all[j].nonce
		}
		return all[i].exp.Before(all[j].exp)
	})
	excess := len(all) - v.maxConsumedNonces
	for i := 0; i < excess; i++ {
		delete(v.consumed, all[i].nonce)
	}
}

func (v *Verifier) persistNonceStoreLocked() error {
	if v.nonceStorePath == "" {
		return nil
	}
	dir := filepath.Dir(v.nonceStorePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create nonce store directory %s: %w", dir, err)
	}
	doc := persistedNonceStore{
		Version: 1,
		Nonces:  make(map[string]int64, len(v.consumed)),
	}
	for n, exp := range v.consumed {
		doc.Nonces[n] = exp.UTC().Unix()
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("marshal nonce store: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".nonces-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp nonce store file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp nonce store file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp nonce store file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp nonce store file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp nonce store file: %w", err)
	}
	if err := os.Rename(tmpPath, v.nonceStorePath); err != nil {
		return fmt.Errorf("atomic rename nonce store file: %w", err)
	}
	cleanup = false
	return nil
}

// VerifyAndConsume validates the Ed25519 JWS signature, tenant/category/command binding,
// expiration, and single-use nonce replay protection (both local and via TenantDO /api/v2/go/verify-nonce).
func (v *Verifier) VerifyAndConsume(
	ctx context.Context,
	rawToken string,
	expectedTenantID string,
	expectedCategory string,
	command string,
	now time.Time,
) (*Claims, error) {
	token := strings.TrimSpace(rawToken)
	if token == "" {
		return nil, errors.New("missing JIT GO-Token")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JIT GO-Token: expected EdDSA JWS (header.payload.signature)")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid GO-Token header encoding")
	}
	var hdr Header
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("invalid GO-Token header JSON")
	}
	if hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("unsupported GO-Token alg %q (required: EdDSA)", hdr.Alg)
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return nil, errors.New("missing GO-Token kid")
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	pub, ok := v.keys.Get(hdr.Kid)
	if !ok && v.controlPlane != "" {
		jwksURL := v.controlPlane + "/.well-known/jwks.json"
		v.mu.Lock()
		allowLoopback := v.allowInsecureLoopbackJWKS
		shouldRefresh := v.lastJWKSRefresh.IsZero() || now.Sub(v.lastJWKSRefresh) >= v.jwksRefreshCooldown
		if shouldRefresh {
			v.lastJWKSRefresh = now
		}
		v.mu.Unlock()

		if shouldRefresh {
			if err := v.keys.LoadJWKSFromURLWithOptions(ctx, v.client, jwksURL, allowLoopback); err != nil {
				if urlErr := ValidateJWKSURL(jwksURL, allowLoopback); urlErr != nil {
					return nil, fmt.Errorf("JWKS refresh blocked: %w", urlErr)
				}
			}
			pub, ok = v.keys.Get(hdr.Kid)
		}
	}
	if !ok {
		return nil, fmt.Errorf("untrusted or unknown GO-Token kid %q", hdr.Kid)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("invalid Ed25519 GO-Token signature encoding")
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pub, signingInput, sigBytes) {
		return nil, errors.New("Ed25519 GO-Token signature verification failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid GO-Token payload encoding")
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("invalid GO-Token payload JSON")
	}

	if expectedTenantID != "" && claims.TenantID != expectedTenantID {
		return nil, fmt.Errorf("GO-Token tenant_id %q does not match active tenant %q", claims.TenantID, expectedTenantID)
	}
	cleanNonce := strings.TrimSpace(claims.Nonce)
	if len(cleanNonce) < 16 || len(cleanNonce) > 256 {
		return nil, errors.New("GO-Token nonce must be between 16 and 256 characters")
	}

	nowUnix := now.Unix()
	if claims.ExpiresAt <= nowUnix {
		return nil, errors.New("GO-Token is expired")
	}
	if claims.IssuedAt > nowUnix+60 {
		return nil, errors.New("GO-Token issued_at is in the future")
	}

	if claims.Category != "" && claims.Category != "*" && expectedCategory != "" {
		if !strings.EqualFold(claims.Category, expectedCategory) {
			return nil, fmt.Errorf("GO-Token category %q does not authorize %q", claims.Category, expectedCategory)
		}
	}
	if claims.CommandSHA256 != "" {
		actualHash := CommandSHA256(command)
		if !strings.EqualFold(claims.CommandSHA256, actualHash) {
			return nil, errors.New("GO-Token command_sha256 binding mismatch")
		}
	}

	// Single-use nonce replay guard (bounded persistent local store + remote TenantDO SQLite)
	expTime := time.Unix(claims.ExpiresAt, 0).UTC()
	v.mu.Lock()
	v.pruneAndBoundLocked(now)
	if _, alreadyUsed := v.consumed[cleanNonce]; alreadyUsed {
		v.mu.Unlock()
		return nil, errors.New("GO-Token nonce replay detected (local store)")
	}
	v.mu.Unlock()

	if v.controlPlane != "" {
		if err := v.consumeRemoteNonce(ctx, expectedTenantID, cleanNonce, expTime, claims.IssuedTo, expectedCategory); err != nil {
			return nil, err
		}
	}

	v.mu.Lock()
	if _, alreadyUsed := v.consumed[cleanNonce]; alreadyUsed {
		v.mu.Unlock()
		return nil, errors.New("GO-Token nonce replay detected (concurrent use)")
	}
	v.consumed[cleanNonce] = expTime
	v.pruneAndBoundLocked(now)
	if err := v.persistNonceStoreLocked(); err != nil {
		delete(v.consumed, cleanNonce)
		v.mu.Unlock()
		return nil, fmt.Errorf("persist consumed GO-Token nonce (fail-closed): %w", err)
	}
	v.mu.Unlock()

	return &claims, nil
}

func (v *Verifier) consumeRemoteNonce(
	ctx context.Context,
	tenantID string,
	nonce string,
	expiresAt time.Time,
	issuedTo string,
	scope string,
) error {
	if v.bearerToken == "" {
		return errors.New("control plane configured without bearer token for /api/v2/go/verify-nonce (fail-closed)")
	}
	bodyBytes, err := json.Marshal(map[string]any{
		"nonce":     nonce,
		"expiresAt": expiresAt.Format(time.RFC3339),
		"issuedTo":  issuedTo,
		"scope":     scope,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.controlPlane+"/api/v2/go/verify-nonce", bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+v.bearerToken)
	req.Header.Set("Content-Type", "application/json")
	if tenantID != "" {
		req.Header.Set("X-Integrity-Tenant", tenantID)
	}

	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("control-plane /api/v2/go/verify-nonce unreachable (fail-closed): %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusConflict {
		return errors.New("GO-Token nonce replay blocked by control plane (409)")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("control-plane /api/v2/go/verify-nonce rejected token (HTTP %d)", resp.StatusCode)
	}

	var result struct {
		OK       bool `json:"ok"`
		Consumed bool `json:"consumed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&result); err != nil {
		return fmt.Errorf("invalid /api/v2/go/verify-nonce response: %w", err)
	}
	if !result.OK || !result.Consumed {
		return errors.New("control-plane did not confirm single-use nonce consumption")
	}
	return nil
}
