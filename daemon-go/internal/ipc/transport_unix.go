//go:build !windows

package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"time"
)

// DefaultEndpoint returns the default Unix Domain Socket path for integrityd.
func DefaultEndpoint() string {
	if env := os.Getenv("INTEGRITYD_IPC"); env != "" {
		return env
	}
	if os.Geteuid() == 0 {
		return "/var/run/integrityd.sock"
	}
	return filepath.Join(os.TempDir(), "integrityd.sock")
}

// TransportName identifies the active OS-native IPC mechanism.
func TransportName() string {
	return "unix-domain-socket"
}

func listenLocal(addr string) (net.Listener, error) {
	if addr == "" {
		addr = DefaultEndpoint()
	}
	_ = os.Remove(addr)
	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, err
	}
	// Restrict socket access to root/daemon owner and authorized local group.
	_ = os.Chmod(addr, 0o660)
	return ln, nil
}

func dialLocal(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		addr = DefaultEndpoint()
	}
	var d net.Dialer
	d.Timeout = 1 * time.Second
	return d.DialContext(ctx, "unix", addr)
}
