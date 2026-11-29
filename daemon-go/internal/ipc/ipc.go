package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// Request is the compact JSON-line RPC payload sent from the thin `integrity` CLI shim to `integrityd`.
type Request struct {
	Op              string `json:"op"` // hook | status | panic | evidence
	Format          string `json:"format,omitempty"`
	Command         string `json:"command,omitempty"`
	Cwd             string `json:"cwd,omitempty"`
	Reason          string `json:"reason,omitempty"`
	GoToken         string `json:"go_token,omitempty"`
	CheckName       string `json:"check_name,omitempty"`
	WorkspaceDigest string `json:"workspace_digest,omitempty"`
	ExitCode        int    `json:"exit_code,omitempty"`
	Actor           string `json:"actor,omitempty"`
}

// Response is returned by `integrityd` in <2ms over Unix Domain Socket / Windows Named Pipe IPC.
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
	listener net.Listener
	handler  Handler
}

// ListenAndServe starts the local IPC server until ctx is cancelled.
func ListenAndServe(ctx context.Context, addr string, handler Handler) error {
	ln, err := listenLocal(addr)
	if err != nil {
		return err
	}
	s := &Server{listener: ln, handler: handler}
	return s.Serve(ctx)
}

// NewServer binds the local IPC listener so callers can inspect the resolved address before serving.
func NewServer(addr string, handler Handler) (*Server, error) {
	ln, err := listenLocal(addr)
	if err != nil {
		return nil, err
	}
	return &Server{listener: ln, handler: handler}, nil
}

// Addr returns the bound listener address string.
func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

// Close closes the underlying listener.
func (s *Server) Close() error {
	return s.listener.Close()
}

// Serve processes incoming IPC connections until ctx is cancelled or listener is closed.
func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.listener.Close()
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
