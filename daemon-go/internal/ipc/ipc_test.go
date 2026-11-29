package ipc

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRoundTripIPC(t *testing.T) {
	addr := "127.0.0.1:0"
	if runtime.GOOS != "windows" {
		addr = filepath.Join(t.TempDir(), "test-integrityd.sock")
	}

	srv, err := NewServer(addr, func(_ context.Context, req Request) Response {
		return Response{
			OK:      true,
			Allowed: req.Op == "status",
			Action:  "allow",
			Mode:    "OPEN",
			Reason:  "ok:" + req.Op,
		}
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = srv.Serve(ctx)
	}()

	callCtx, callCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer callCancel()

	resp, err := Call(callCtx, srv.Addr(), Request{Op: "status"})
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if !resp.OK || !resp.Allowed || resp.Mode != "OPEN" {
		t.Fatalf("unexpected IPC response: %+v", resp)
	}
}

func TestIPCAuthRejectsInvalidAndMissingToken(t *testing.T) {
	addr := "127.0.0.1:0"
	if runtime.GOOS != "windows" {
		addr = filepath.Join(t.TempDir(), "test-auth-integrityd.sock")
	}

	var handlerCalled atomic.Bool
	srv, err := NewServer(addr, func(_ context.Context, req Request) Response {
		handlerCalled.Store(true)
		return Response{OK: true, Allowed: true, Action: "allow", Mode: "OPEN"}
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := srv.SetAuthToken(secret); err != nil {
		t.Fatalf("SetAuthToken failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = srv.Serve(ctx)
	}()

	callCtx, callCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer callCancel()

	// Wrong token MUST be rejected before handler is ever invoked
	badResp, err := Call(callCtx, srv.Addr(), Request{Op: "panic", AuthToken: "wrong-token"})
	if err != nil {
		t.Fatalf("Call with wrong token errored: %v", err)
	}
	if badResp.OK || badResp.Allowed || !strings.Contains(badResp.Reason, "unauthorized IPC client") {
		t.Fatalf("expected unauthorized rejection, got %+v", badResp)
	}
	if handlerCalled.Load() {
		t.Fatal("handler must NOT be called when IPC auth token is invalid")
	}

	// Valid token (auto-loaded from per-endpoint token file) MUST succeed
	okResp, err := Call(callCtx, srv.Addr(), Request{Op: "status"})
	if err != nil {
		t.Fatalf("Call with auto-loaded token failed: %v", err)
	}
	if !okResp.OK || !okResp.Allowed || !handlerCalled.Load() {
		t.Fatalf("expected authenticated call to succeed, got %+v", okResp)
	}
}
