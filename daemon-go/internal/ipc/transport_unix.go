//go:build !windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultEndpoint returns the default Unix Domain Socket path for integrityd inside
// a private per-user runtime directory (never world-writable /tmp/integrityd.sock).
func DefaultEndpoint() string {
	if env := strings.TrimSpace(os.Getenv("INTEGRITYD_IPC")); env != "" {
		return env
	}
	if os.Geteuid() == 0 {
		return "/run/integrityd/integrityd.sock"
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		return filepath.Join(xdg, "integrityd", "integrityd.sock")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".integrity", "run", "integrityd.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("integrityd-%d", os.Geteuid()), "integrityd.sock")
}

// TransportName identifies the active OS-native IPC mechanism.
func TransportName() string {
	return "unix-domain-socket"
}

// requiresTokenAuth always returns true: Unix domain sockets enforce constant-time
// shared-token authentication in addition to 0700 directory + 0600 socket permissions.
func requiresTokenAuth() bool {
	return true
}

func resolveDialAddr(addr string) string {
	if addr == "" {
		return DefaultEndpoint()
	}
	return addr
}

func listenLocal(addr string) (net.Listener, error) {
	addr = resolveDialAddr(addr)
	dir := filepath.Dir(addr)
	// Create and lock down parent directory (0700) BEFORE net.Listen to eliminate Listen-then-Chmod TOCTOU.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create private IPC socket directory %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("restrict IPC socket directory %s: %w", dir, err)
	}

	if info, err := os.Lstat(addr); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to remove symlink at IPC socket path %s", addr)
		}
		if err := os.Remove(addr); err != nil {
			return nil, fmt.Errorf("remove stale IPC socket %s: %w", addr, err)
		}
	}

	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(addr, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(addr)
		return nil, fmt.Errorf("restrict IPC socket permissions %s: %w", addr, err)
	}
	return ln, nil
}

func dialLocal(ctx context.Context, addr string) (net.Conn, error) {
	addr = resolveDialAddr(addr)
	var d net.Dialer
	d.Timeout = 1 * time.Second
	return d.DialContext(ctx, "unix", addr)
}
