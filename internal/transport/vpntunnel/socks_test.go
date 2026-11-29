package vpntunnel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestSOCKSConnectAndUDPAssociate(t *testing.T) {
	server := netip.MustParseAddrPort("10.6.9.2:1080")
	remote := netip.MustParseAddrPort("203.0.113.7:443")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, command := range []byte{1, 3} {
		t.Run(fmt.Sprint(command), func(t *testing.T) {
			control, peer := net.Pipe()
			datagrams, relay := net.Pipe()
			defer control.Close()
			defer peer.Close()
			defer datagrams.Close()
			defer relay.Close()
			done := make(chan error, 1)
			go func() {
				var method [3]byte
				if _, err := io.ReadFull(peer, method[:]); err != nil || method != [3]byte{5, 1, 0} {
					done <- fmt.Errorf("unexpected method exchange %v: %v", method, err)
					return
				}
				if _, err := peer.Write([]byte{5, 0}); err != nil {
					done <- err
					return
				}
				var request [10]byte
				if _, err := io.ReadFull(peer, request[:]); err != nil {
					done <- err
					return
				}
				addr := remote
				if command == 3 {
					addr = netip.MustParseAddrPort("0.0.0.0:0")
				}
				if !bytes.Equal(request[:], append([]byte{5, command, 0}, ipv4Address(addr)...)) {
					done <- fmt.Errorf("bad request %v", request)
					return
				}
				_, err := peer.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0x20, 0x00})
				done <- err
			}()
			proxy := SOCKS{Server: server, Dial: func(_ context.Context, protocol, address string) (net.Conn, error) {
				if protocol == "tcp4" && address == server.String() {
					return control, nil
				}
				if protocol == "udp4" && address == "10.6.9.2:8192" {
					return datagrams, nil
				}
				return nil, fmt.Errorf("unexpected dial %s %s", protocol, address)
			}}
			peerResult := make(chan error, 1)
			var conn net.Conn
			var err error
			if command == 1 {
				conn, err = proxy.Connect(ctx, remote)
				go func() { _, err := peer.Write([]byte("remote")); peerResult <- err }()
			} else {
				conn, err = proxy.Associate(ctx, remote)
				go func() {
					frame := append([]byte{0, 0, 0}, ipv4Address(remote)...)
					contents := make([]byte, len(frame)+3)
					_, err := io.ReadFull(relay, contents)
					if err == nil && !bytes.Equal(contents, append(frame, []byte("out")...)) {
						err = fmt.Errorf("unexpected UDP frame %v", contents)
					}
					if err == nil {
						_, err = relay.Write(append(frame, []byte("remote")...))
					}
					peerResult <- err
				}()
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if command == 3 {
				if _, err := conn.Write([]byte("out")); err != nil {
					t.Fatal(err)
				}
			}
			var reply [6]byte
			if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "remote" {
				t.Fatalf("reply = %q, %v", reply, err)
			}
			if err := <-peerResult; err != nil {
				t.Fatal(err)
			}
		})
	}
}
