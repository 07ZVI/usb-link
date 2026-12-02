package vpntunnel

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildUDP6Row(addr [16]byte, port uint16, pid uint32) []byte {
	row := make([]byte, udp6RowStride)
	copy(row[0:16], addr[:])
	binary.BigEndian.PutUint16(row[20:22], port)
	row[22], row[23] = 0xaa, 0xbb // upper 16 bits of dwLocalPort may contain non-zero kernel bytes
	binary.LittleEndian.PutUint32(row[24:28], pid)
	return row
}

func buildTCP6Row(local, remote [16]byte, localPort, remotePort uint16, state, pid uint32) []byte {
	row := make([]byte, tcp6RowStride)
	copy(row[0:16], local[:])
	binary.BigEndian.PutUint16(row[20:22], localPort)
	copy(row[24:40], remote[:])
	binary.BigEndian.PutUint16(row[44:46], remotePort)
	binary.LittleEndian.PutUint32(row[48:52], state)
	binary.LittleEndian.PutUint32(row[52:56], pid)
	return row
}

func mappedV4(a, b, c, d byte) [16]byte {
	var out [16]byte
	out[10], out[11] = 0xff, 0xff
	out[12], out[13], out[14], out[15] = a, b, c, d
	return out
}

func TestMatchOwnerV6DualStackUDPAndTCP(t *testing.T) {
	udpFlow := Flow{
		Protocol: "udp",
		Local:    netip.MustParseAddrPort("10.6.11.1:54321"),
		Remote:   netip.MustParseAddrPort("1.1.1.1:443"),
	}
	// Wildcard dual-stack [::]:54321 matches, while loopback [::1]:54321 on another PID is ignored.
	loopback6 := [16]byte{15: 1}
	table := append(buildUDP6Row(loopback6, 54321, 999), buildUDP6Row([16]byte{}, 54321, 4242)...)
	pid, err := matchOwnerV6(table, udpFlow, udp6RowStride)
	if err != nil || pid != 4242 {
		t.Fatalf("wildcard dual-stack UDP got pid=%d err=%v, want 4242", pid, err)
	}

	// IPv4-mapped ::ffff:10.6.11.1:54321 matches.
	mappedLocal := mappedV4(10, 6, 11, 1)
	pid, err = matchOwnerV6(buildUDP6Row(mappedLocal, 54321, 7777), udpFlow, udp6RowStride)
	if err != nil || pid != 7777 {
		t.Fatalf("mapped dual-stack UDP got pid=%d err=%v, want 7777", pid, err)
	}

	// Conflicting distinct PIDs fail closed.
	conflict := append(buildUDP6Row([16]byte{}, 54321, 1001), buildUDP6Row(mappedLocal, 54321, 1002)...)
	if _, err := matchOwnerV6(conflict, udpFlow, udp6RowStride); err == nil {
		t.Fatal("expected conflicting dual-stack UDP PIDs to fail closed")
	}

	// Same PID across AF_INET and AF_INET6 merges cleanly; distinct PIDs fail closed.
	if merged, err := mergeOwnerCandidate(4242, 4242); err != nil || merged != 4242 {
		t.Fatalf("same-PID merge failed: %d, %v", merged, err)
	}
	if _, err := mergeOwnerCandidate(4242, 4243); err == nil {
		t.Fatal("distinct-PID cross-family merge must fail closed")
	}

	// Dual-stack IPv4-mapped TCP ESTABLISHED (state=5) matches; TIME_WAIT (state=11) is ignored.
	tcpFlow := Flow{
		Protocol: "tcp",
		Local:    netip.MustParseAddrPort("10.6.11.1:55000"),
		Remote:   netip.MustParseAddrPort("8.8.8.8:443"),
	}
	mappedRemote := mappedV4(8, 8, 8, 8)
	tcpTable := append(
		buildTCP6Row(mappedLocal, mappedRemote, 55000, 443, 11, 8888),
		buildTCP6Row(mappedLocal, mappedRemote, 55000, 443, 5, 31337)...,
	)
	pid, err = matchOwnerV6(tcpTable, tcpFlow, tcp6RowStride)
	if err != nil || pid != 31337 {
		t.Fatalf("dual-stack TCP got pid=%d err=%v, want 31337", pid, err)
	}
}
