package vpntunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
)

func TestSOCKS5Probe(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response []byte
		want     string
	}{
		{"ready", []byte{5, 0}, ""},
		{"auth rejected", []byte{5, 255}, "VPN_SOCKS_AUTH_UNSUPPORTED"},
		{"unexpected method", []byte{5, 2}, "VPN_SOCKS_AUTH_UNSUPPORTED"},
		{"other protocol", []byte("HT"), "VPN_SOCKS_PROTOCOL_INVALID"},
		{"truncated", []byte{5}, "VPN_SOCKS_HANDSHAKE_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			greeting := make(chan []byte, 1)
			go func() {
				defer server.Close()
				got := make([]byte, 3)
				_, _ = io.ReadFull(server, got)
				greeting <- got
				for _, b := range tc.response {
					_, _ = server.Write([]byte{b})
				}
			}()
			err := Probe(context.Background(), client)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("probe returned %v, want %q", err, tc.want)
			}
			if got := <-greeting; !bytes.Equal(got, []byte{5, 1, 0}) {
				t.Fatalf("unexpected greeting %v", got)
			}
		})
	}
}
