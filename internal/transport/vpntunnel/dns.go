package vpntunnel

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
)

// DNSStream transports DNS datagrams as RFC 1035 length-prefixed queries.
// The underlying stream remains inside the same proxy connection.
type DNSStream struct{ net.Conn }

func (s DNSStream) Write(packet []byte) (int, error) {
	if len(packet) < 12 || len(packet) > 65535 {
		return 0, fmt.Errorf("VPN_DNS_PACKET_INVALID")
	}
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, len(packet)+2), uint16(len(packet)))
	if _, err := s.Conn.Write(append(frame, packet...)); err != nil {
		return 0, err
	}
	return len(packet), nil
}

func (s DNSStream) Read(packet []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(s.Conn, header[:]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	if length < 12 || length > len(packet) {
		return 0, fmt.Errorf("VPN_DNS_PACKET_INVALID")
	}
	return io.ReadFull(s.Conn, packet[:length])
}

const (
	UpstreamSS       = "ss"
	UpstreamSOCKS5   = "socks5"
	MacUSBIP         = "10.6.9.2"
	WindowsUSBIP     = "10.6.9.1"
	TunnelDNSAddress = "10.6.11.2"
)

var (
	defaultDNS = netip.MustParseAddrPort("1.1.1.1:53")
	tunnelDNS  = netip.MustParseAddr(TunnelDNSAddress)
)

func DNSDestination(flow Flow) (netip.AddrPort, bool) {
	if flow.Remote.Port() == 53 && flow.Remote.Addr() == tunnelDNS {
		return defaultDNS, true
	}
	return flow.Remote, false
}
