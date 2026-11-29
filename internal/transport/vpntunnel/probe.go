// Package vpntunnel implements protocol operations for Mac USB proxy upstreams.
package vpntunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"
)

// Probe checks the RFC 1928 method selection exchange. It sends no relay request.
func Probe(ctx context.Context, conn net.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("VPN_SOCKS_HANDSHAKE_FAILED: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return fmt.Errorf("VPN_SOCKS_HANDSHAKE_FAILED: %w", err)
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return fmt.Errorf("VPN_SOCKS_HANDSHAKE_FAILED: %w", err)
	}
	if response[0] != 5 {
		return fmt.Errorf("VPN_SOCKS_PROTOCOL_INVALID")
	}
	if response[1] != 0 {
		return fmt.Errorf("VPN_SOCKS_AUTH_UNSUPPORTED")
	}
	return ctx.Err()
}
