package ipc

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Request is the compact JSON-line RPC payload sent from the thin `integrity` CLI shim to `integrityd`.
type Request struct {
	Op              string `json:"op"` // hook | status | panic | evidence
	Format          string `json:"format,omitempty"`
	Command         string `json:"command,omitempty"`
	Cwd             string `json:"cwd,omitempty"`
	Mode            string `json:"mode,omitempty"`
	Reason          string `json:"reason,omitempty"`
	GoToken         string `json:"go_token,omitempty"`
	CheckName       string `json:"check_name,omitempty"`
	WorkspaceDigest string `json:"workspace_digest,omitempty"`
	ExitCode        int    `json:"exit_code,omitempty"`
	Actor           string `json:"actor,omitempty"`
	AuthToken       string `json:"auth_token,omitempty"`
}

// Response is returned by `integrityd` in <2ms over Unix Domain Socket / authenticated Windows loopback IPC.
type Response struct {
	OK              bool     `json:"ok"`
	Allowed         bool     `json:"allowed"`
	Action          string   `json:"action,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	TenantID        string   `json:"tenant_id,omitempty"`
	PolicySHA256    string   `json:"policy_sha256,omitempty"`
	WorkspaceDigest string   `json:"workspace_digest,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	RuleID          string   `json:"rule_id,omitempty"`
	Category        string   `json:"category,omitempty"`
	RedactedCommand string   `json:"redacted_command,omitempty"`
	SecretMatches   []string `json:"secret_matches,omitempty"`
	EventsPublished int64    `json:"events_published,omitempty"`
	UptimeSeconds   int64    `json:"uptime_seconds,omitempty"`
	LatencyMicros   int64    `json:"latency_micros,omitempty"`
	Transport       string   `json:"transport,omitempty"`
}

// Handler processes one decoded IPC Request and returns a Response.
type Handler func(ctx context.Context, req Request) Response

// Server accepts newline-delimited JSON RPC calls over local IPC.
type Server struct {
	listener  net.Listener
	handler   Handler
	mu        sync.RWMutex
	authToken string
	tokenFile string
}

// TokenPathForAddr returns the OS-private per-endpoint IPC auth token file path.
func TokenPathForAddr(addr string) string {
	baseDir, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(baseDir) == "" {
		baseDir = os.TempDir()
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(addr)))
	return filepath.Join(baseDir, "integrity-ipc", "token-"+hex.EncodeToString(sum[:8])+".key")
}

func generateRandomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func persistTokenFile(addr, token string) (string, error) {
	p := TokenPathForAddr(addr)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(p, []byte(token+"\n"), 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// ListenAndServe starts the local IPC server until ctx is cancelled.
func ListenAndServe(ctx context.Context, addr string, handler Handler) error {
	s, err := NewServer(addr, handler)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Serve(ctx)
}

// NewServer binds the local IPC listener so callers can inspect the resolved address before serving.
// On Windows (or whenever INTEGRITYD_IPC_TOKEN is set), NewServer automatically enables
// constant-time shared-token authentication to prevent unauthenticated localhost IPC access.
func NewServer(addr string, handler Handler) (*Server, error) {
	ln, err := listenLocal(addr)
	if err != nil {
		return nil, err
	}
	s := &Server{listener: ln, handler: handler}

	token := strings.TrimSpace(os.Getenv("INTEGRITYD_IPC_TOKEN"))
	if token == "" && requiresTokenAuth() {
		gen, genErr := generateRandomToken()
		if genErr != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("generate IPC auth token: %w", genErr)
		}
		token = gen
	}
	if token != "" {
		if err := s.SetAuthToken(token); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("persist IPC auth token: %w", err)
		}
	}
	return s, nil
}

// SetAuthToken configures constant-time token authentication on the IPC server and writes
// the secret to the per-endpoint private token file.
func (s *Server) SetAuthToken(token string) error {
	clean := strings.TrimSpace(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authToken = clean
	if clean == "" {
		if s.tokenFile != "" {
			_ = os.Remove(s.tokenFile)
			s.tokenFile = ""
		}
		return nil
	}
	p, err := persistTokenFile(s.listener.Addr().String(), clean)
	if err != nil {
		return err
	}
	s.tokenFile = p
	return nil
}

// AuthToken returns the active IPC authentication token (empty when running unauthenticated Unix socket mode).
func (s *Server) AuthToken() string {
	s.mu.RLock()
	tok := s.authToken
	s.mu.RUnlock()
	return tok
}

// Addr returns the bound listener address string.
func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

// Close closes the underlying listener and removes any ephemeral IPC token file.
func (s *Server) Close() error {
	s.mu.Lock()
	tf := s.tokenFile
	s.tokenFile = ""
	s.mu.Unlock()
	if tf != "" {
		_ = os.Remove(tf)
	}
	return s.listener.Close()
}

// Serve processes incoming IPC connections until ctx is cancelled or listener is closed.
func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if !scanner.Scan() {
		return
	}

	start := time.Now()
	var req Request
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		resp := Response{OK: false, Allowed: false, Action: "deny", Reason: "invalid IPC JSON request"}
		writeResponse(conn, resp)
		return
	}

	expectedToken := s.AuthToken()
	if expectedToken != "" {
		if len(req.AuthToken) != len(expectedToken) || subtle.ConstantTimeCompare([]byte(req.AuthToken), []byte(expectedToken)) != 1 {
			resp := Response{
				OK:            false,
				Allowed:       false,
				Action:        "deny",
				Reason:        "unauthorized IPC client: invalid or missing auth_token",
				LatencyMicros: time.Since(start).Microseconds(),
				Transport:     TransportName(),
			}
			writeResponse(conn, resp)
			return
		}
	}

	resp := s.handler(ctx, req)
	resp.LatencyMicros = time.Since(start).Microseconds()
	resp.Transport = TransportName()
	writeResponse(conn, resp)
}

func writeResponse(conn net.Conn, resp Response) {
	raw, err := json.Marshal(resp)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	_, _ = conn.Write(raw)
}

// Call dials the local integrityd IPC endpoint, sends one Request, and decodes the Response.
func Call(ctx context.Context, addr string, req Request) (Response, error) {
	resolved := resolveDialAddr(addr)
	if req.AuthToken == "" {
		if envTok := strings.TrimSpace(os.Getenv("INTEGRITYD_IPC_TOKEN")); envTok != "" {
			req.AuthToken = envTok
		} else if rawTok, err := os.ReadFile(TokenPathForAddr(resolved)); err == nil {
			req.AuthToken = strings.TrimSpace(string(rawTok))
		}
	}

	conn, err := dialLocal(ctx, addr)
	if err != nil {
		return Response{}, fmt.Errorf("dial integrityd (%s): %w", addr, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	payload, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return Response{}, err
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return Response{}, err
		}
		return Response{}, fmt.Errorf("empty response from integrityd")
	}

	var resp Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}
