package vpntunnel

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestDNSDatagramOverStream(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	_ = server.SetDeadline(time.Now().Add(time.Second))
	query := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	reply := []byte{1, 2, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	go func() {
		var frame [14]byte
		if _, err := io.ReadFull(server, frame[:]); err == nil && bytes.Equal(frame[:], append([]byte{0, 12}, query...)) {
			_, _ = server.Write(append([]byte{0, 12}, reply...))
		}
	}()
	dns := DNSStream{Conn: client}
	if n, err := dns.Write(query); n != len(query) || err != nil {
		t.Fatalf("query write = %d, %v", n, err)
	}
	answer := make([]byte, 64)
	if n, err := dns.Read(answer); err != nil || !bytes.Equal(answer[:n], reply) {
		t.Fatalf("response = %x, %v", answer[:n], err)
	}
}
