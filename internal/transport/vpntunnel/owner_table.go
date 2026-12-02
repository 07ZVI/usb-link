package vpntunnel

import (
	"encoding/binary"
	"fmt"
)

const (
	tcp4RowStride = 24
	udp4RowStride = 12
	tcp6RowStride = 56
	udp6RowStride = 28
)

func matchOwnerV4(table []byte, flow Flow, stride int) (uint32, error) {
	local, remote := flow.Local.Addr().As4(), flow.Remote.Addr().As4()
	var pid uint32
	for len(table) >= stride {
		row := table[:stride]
		table = table[stride:]
		offset := 0
		if stride == tcp4RowStride {
			// Exclude listeners, closed/deleted endpoints and old TIME_WAIT rows.
			state := binary.LittleEndian.Uint32(row[:4])
			if state < 3 || state >= 11 || [4]byte(row[12:16]) != remote || binary.BigEndian.Uint16(row[16:18]) != flow.Remote.Port() {
				continue
			}
			offset = 4
		}
		address := [4]byte(row[offset : offset+4])
		if (address != local && (stride != udp4RowStride || address != [4]byte{})) || binary.BigEndian.Uint16(row[offset+4:offset+6]) != flow.Local.Port() {
			continue
		}
		var err error
		pid, err = mergeOwnerCandidate(pid, binary.LittleEndian.Uint32(row[stride-4:]))
		if err != nil {
			return 0, err
		}
	}
	return pid, nil
}

// matchOwnerV6 inspects MIB_TCP6ROW_OWNER_PID (56 bytes) or MIB_UDP6ROW_OWNER_PID (28 bytes)
// for dual-stack AF_INET6 sockets (IPV6_V6ONLY=0) transmitting IPv4 packets through Wintun.
func matchOwnerV6(table []byte, flow Flow, stride int) (uint32, error) {
	local, remote := flow.Local.Addr().As4(), flow.Remote.Addr().As4()
	var pid uint32
	for len(table) >= stride {
		row := table[:stride]
		table = table[stride:]
		if binary.BigEndian.Uint16(row[20:22]) != flow.Local.Port() {
			continue
		}
		if stride == tcp6RowStride {
			state := binary.LittleEndian.Uint32(row[48:52])
			localV4, localOK := ipv4Mapped16(row[0:16])
			remoteV4, remoteOK := ipv4Mapped16(row[24:40])
			if state < 3 || state >= 11 || !localOK || localV4 != local || !remoteOK || remoteV4 != remote || binary.BigEndian.Uint16(row[44:46]) != flow.Remote.Port() {
				continue
			}
		} else {
			addr6 := [16]byte(row[0:16])
			localV4, mapped := ipv4Mapped16(row[0:16])
			if addr6 != ([16]byte{}) && (!mapped || localV4 != local) {
				continue
			}
		}
		var err error
		pid, err = mergeOwnerCandidate(pid, binary.LittleEndian.Uint32(row[stride-4:]))
		if err != nil {
			return 0, err
		}
	}
	return pid, nil
}

func ipv4Mapped16(b []byte) ([4]byte, bool) {
	if len(b) != 16 {
		return [4]byte{}, false
	}
	for i := 0; i < 10; i++ {
		if b[i] != 0 {
			return [4]byte{}, false
		}
	}
	if b[10] != 0xff || b[11] != 0xff {
		return [4]byte{}, false
	}
	return [4]byte(b[12:16]), true
}

func mergeOwnerCandidate(current, candidate uint32) (uint32, error) {
	if candidate == 0 || (current != 0 && current != candidate) {
		return 0, fmt.Errorf("VPN_OWNER_UNAVAILABLE")
	}
	return candidate, nil
}
