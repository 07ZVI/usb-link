package vpntunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// ProbeSS verifies a matching, authenticated DNS reply over the SS TCP relay.
// SIP004 has no separate authentication acknowledgment.
func ProbeSS(ctx context.Context, dial Dial, server, password string) error {
	return NewShadowsocks(dial, server, password).Probe(ctx)
}

func (s Shadowsocks) Probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := s.Connect(ctx, defaultDNS)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return errSSConnect
	}
	var nonce [2]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errSSFrame
	}
	// DNS A/IN question for example.com, with a per-probe transaction ID.
	question := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	packet := append([]byte{nonce[0], nonce[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
	stream := DNSStream{Conn: conn}
	if _, err := stream.Write(packet); err != nil {
		return errSSConnect
	}
	var response [4096]byte
	n, err := stream.Read(response[:])
	if errors.Is(err, errSSAuth) {
		return errSSAuth
	}
	if err != nil {
		// A server with a different password may close silently or time out.
		return fmt.Errorf("VPN_SS_PROBE_FAILED: %w", err)
	}
	if n < 12+len(question) || !bytes.Equal(response[:2], nonce[:]) ||
		response[2]&0xf8 != 0x80 || binary.BigEndian.Uint16(response[4:6]) != 1 ||
		!bytes.Equal(response[12:12+len(question)], question) {
		return errSSFrame
	}
	return nil
}
