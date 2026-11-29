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

func requiresTokenAuth() bool {
	return false
}

func resolveDialAddr(addr string) string {
	if addr == "" {
		return DefaultEndpoint()
	}
	return addr
}

func listenLocal(addr string) (net.Listener, error) {
	addr = resolveDialAddr(addr)
	_ = os.Remove(addr)
	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, err
	}
	// Restrict socket access to daemon owner (0600 for non-root, 0660 for root/authorized group).
	if os.Geteuid() == 0 {
		_ = os.Chmod(addr, 0o660)
	} else {
		_ = os.Chmod(addr, 0o600)
	}
	return ln, nil
}

func dialLocal(ctx context.Context, addr string) (net.Conn, error) {
	addr = resolveDialAddr(addr)
	var d net.Dialer
	d.Timeout = 1 * time.Second
	return d.DialContext(ctx, "unix", addr)
}
