//go:build windows

package ipc

import (
	"context"
	"net"
	"os"
	"strings"
	"time"
)

// DefaultNamedPipe is the canonical Windows Named Pipe identifier used by the SYSTEM service.
const DefaultNamedPipe = `\\.\pipe\integrityd-v2`

// DefaultEndpoint returns the local IPC endpoint on Windows.
// In standard-library zero-dependency mode this defaults to loopback 127.0.0.1:47219
// (production Windows Service builds bind DefaultNamedPipe with SYSTEM/Administrators DACL).
func DefaultEndpoint() string {
	if env := os.Getenv("INTEGRITYD_IPC"); env != "" {
		return env
	}
	return "127.0.0.1:47219"
}

// TransportName identifies the active Windows IPC mechanism.
func TransportName() string {
	return "windows-named-pipe-shim"
}

func normalizeWindowsAddr(addr string) string {
	if addr == "" || strings.HasPrefix(addr, `\\.\pipe\`) {
		return DefaultEndpoint()
	}
	return addr
}

func listenLocal(addr string) (net.Listener, error) {
	return net.Listen("tcp", normalizeWindowsAddr(addr))
}

func dialLocal(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	d.Timeout = 1 * time.Second
	return d.DialContext(ctx, "tcp", normalizeWindowsAddr(addr))
}
