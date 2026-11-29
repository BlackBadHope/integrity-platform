package ipc

import (
	"context"
	"path/filepath"
	"runtime"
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
