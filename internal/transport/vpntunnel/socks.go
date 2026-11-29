package vpntunnel

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

type Dial func(context.Context, string, string) (net.Conn, error)

type SOCKS struct {
	Dial   Dial
	Server netip.AddrPort
}

func ipv4Address(addr netip.AddrPort) []byte {
	ip := addr.Addr().As4()
	return binary.BigEndian.AppendUint16([]byte{1, ip[0], ip[1], ip[2], ip[3]}, addr.Port())
}

func (s SOCKS) open(ctx context.Context, command byte, target netip.AddrPort) (net.Conn, netip.AddrPort, error) {
	if !s.Server.Addr().Is4() || s.Server.Port() == 0 || !target.Addr().Is4() || s.Dial == nil {
		return nil, netip.AddrPort{}, fmt.Errorf("VPN_SOCKS_PROTOCOL_INVALID")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp4", s.Server.String())
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	success := false
	defer func() {
		if !success {
			conn.Close()
		}
	}()
	if err := Probe(ctx, conn); err != nil {
		return nil, netip.AddrPort{}, err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, netip.AddrPort{}, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err := conn.Write(append([]byte{5, command, 0}, ipv4Address(target)...)); err != nil {
		return nil, netip.AddrPort{}, err
	}
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return nil, netip.AddrPort{}, err
	}
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		return nil, netip.AddrPort{}, fmt.Errorf("VPN_SOCKS_RELAY_REJECTED")
	}
	var address netip.AddrPort
	switch reply[3] {
	case 1:
		var tail [6]byte
		if _, err := io.ReadFull(conn, tail[:]); err != nil {
			return nil, netip.AddrPort{}, err
		}
		address = netip.AddrPortFrom(netip.AddrFrom4([4]byte(tail[:4])), binary.BigEndian.Uint16(tail[4:]))
	case 3, 4:
		length := 16
		if reply[3] == 3 {
			var size [1]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return nil, netip.AddrPort{}, err
			}
			length = int(size[0])
		}
		if _, err := io.CopyN(io.Discard, conn, int64(length+2)); err != nil {
			return nil, netip.AddrPort{}, err
		}
	default:
		return nil, netip.AddrPort{}, fmt.Errorf("VPN_SOCKS_PROTOCOL_INVALID")
	}
	if !stop() || ctx.Err() != nil {
		return nil, netip.AddrPort{}, ctx.Err()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, netip.AddrPort{}, err
	}
	success = true
	return conn, address, nil
}

func (s SOCKS) Connect(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	conn, _, err := s.open(ctx, 1, target)
	return conn, err
}

func (s SOCKS) Associate(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	control, relay, err := s.open(ctx, 3, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	if err != nil {
		return nil, err
	}
	// The relay must be on the same authenticated-by-interface USB peer.
	if relay.Port() == 0 || (relay.Addr() != netip.IPv4Unspecified() && relay.Addr() != s.Server.Addr()) {
		control.Close()
		return nil, fmt.Errorf("VPN_SOCKS_RELAY_ADDRESS_INVALID")
	}
	socket, err := s.Dial(ctx, "udp4", netip.AddrPortFrom(s.Server.Addr(), relay.Port()).String())
	if err != nil {
		control.Close()
		return nil, err
	}
	session := &socksDatagrams{Conn: socket, control: control, target: target, input: make([]byte, 65535)}
	go func() {
		// RFC 1928 ties relay lifetime to the TCP control socket.
		var b [1]byte
		_, _ = control.Read(b[:])
		session.Close()
	}()
	return session, nil
}

type socksDatagrams struct {
	net.Conn
	control net.Conn
	target  netip.AddrPort
	input   []byte
}

func (s *socksDatagrams) Close() error {
	_ = s.control.Close()
	return s.Conn.Close()
}

func (s *socksDatagrams) Write(p []byte) (int, error) {
	frame := append([]byte{0, 0, 0}, ipv4Address(s.target)...)
	if _, err := s.Conn.Write(append(frame, p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *socksDatagrams) Read(p []byte) (int, error) {
	for {
		n, err := s.Conn.Read(s.input)
		if err != nil {
			return 0, err
		}
		if n < 10 || s.input[0] != 0 || s.input[1] != 0 || s.input[2] != 0 || s.input[3] != 1 {
			continue
		}
		source := netip.AddrPortFrom(netip.AddrFrom4([4]byte(s.input[4:8])), binary.BigEndian.Uint16(s.input[8:10]))
		if source == s.target {
			return copy(p, s.input[10:n]), nil
		}
	}
}
