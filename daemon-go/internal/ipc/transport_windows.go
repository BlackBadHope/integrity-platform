//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// DefaultEndpoint returns the local authenticated loopback IPC endpoint on Windows.
// Every request is authenticated with a per-user/SYSTEM 256-bit shared token checked in constant time.
func DefaultEndpoint() string {
	if env := os.Getenv("INTEGRITYD_IPC"); env != "" {
		return env
	}
	return "127.0.0.1:47219"
}

// TransportName identifies the active Windows IPC mechanism.
func TransportName() string {
	return "windows-loopback-token-ipc"
}

func requiresTokenAuth() bool {
	return true
}

func normalizeWindowsAddr(addr string) string {
	if addr == "" || strings.HasPrefix(addr, `\\.\pipe\`) {
		return DefaultEndpoint()
	}
	return addr
}

func resolveDialAddr(addr string) string {
	return normalizeWindowsAddr(addr)
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func listenLocal(addr string) (net.Listener, error) {
	norm := normalizeWindowsAddr(addr)
	host, _, err := net.SplitHostPort(norm)
	if err != nil {
		return nil, fmt.Errorf("invalid Windows IPC address %q: %w", norm, err)
	}
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("refusing to bind Windows IPC on non-loopback host %q", host)
	}
	return net.Listen("tcp", norm)
}

func dialLocal(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	d.Timeout = 1 * time.Second
	return d.DialContext(ctx, "tcp", normalizeWindowsAddr(addr))
}
