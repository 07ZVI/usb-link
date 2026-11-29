package vpntunnel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const ssTestPassword = "sensitive-test-password"
const ssTestServer = "10.6.9.2:8889"

var ssTestSalt = []byte("0123456789abcdef")

// Independent SIP004 peer. The master digest and first HKDF block are computed
// here so sender and receiver cannot accidentally share the same framing bug.
func testSSAead(password string, salt []byte) cipher.AEAD {
	master := md5.Sum([]byte(password))
	extract := hmac.New(sha1.New, salt)
	extract.Write(master[:])
	expand := hmac.New(sha1.New, extract.Sum(nil))
	expand.Write([]byte("ss-subkey\x01"))
	block, _ := aes.NewCipher(expand.Sum(nil)[:16])
	aead, _ := cipher.NewGCM(block)
	return aead
}

func testSSNonce(counter uint64) []byte {
	return binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint64(nil, counter), 0)
}

func testSSChunk(aead cipher.AEAD, counter uint64, payload []byte) []byte {
	length := binary.BigEndian.AppendUint16(nil, uint16(len(payload)))
	header := aead.Seal(nil, testSSNonce(counter), length, nil)
	return aead.Seal(header, testSSNonce(counter+1), payload, nil)
}

func readTestSSChunk(r io.Reader, aead cipher.AEAD, counter uint64) ([]byte, error) {
	header := make([]byte, 18)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	length, err := aead.Open(nil, testSSNonce(counter), header, nil)
	if err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(length)
	if n > 0x3fff {
		return nil, errors.New("oversize chunk")
	}
	body := make([]byte, int(n)+16)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return aead.Open(nil, testSSNonce(counter+1), body, nil)
}

func readTestSSSalt(r io.Reader, password string) (cipher.AEAD, error) {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, err
	}
	return testSSAead(password, salt), nil
}

func ssTestPipe(t *testing.T, network string, server func(net.Conn) error) Dial {
	t.Helper()
	client, peer := net.Pipe()
	t.Cleanup(func() { client.Close(); peer.Close() })
	_ = peer.SetDeadline(time.Now().Add(4 * time.Second))
	result := make(chan error, 1)
	go func() {
		defer peer.Close()
		result <- server(peer)
	}()
	t.Cleanup(func() {
		client.Close()
		if err := <-result; err != nil {
			t.Errorf("mock SIP004 server: %v", err)
		}
	})
	return func(_ context.Context, nw, addr string) (net.Conn, error) {
		if nw != network || addr != ssTestServer {
			return nil, fmt.Errorf("wrong dial destination: %s %s", nw, addr)
		}
		return client, nil
	}
}

func TestShadowsocksTCPStream(t *testing.T) {
	payload := bytes.Repeat([]byte{0xf7, 0x11, 0xa3}, 12000)
	dial := ssTestPipe(t, "tcp4", func(peer net.Conn) error {
		aead, err := readTestSSSalt(peer, ssTestPassword)
		if err != nil {
			return err
		}
		target, err := readTestSSChunk(peer, aead, 0)
		if err != nil || !bytes.Equal(target, []byte{3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g', 1, 187}) {
			return fmt.Errorf("bad domain target %x: %w", target, err)
		}
		var received []byte
		for i, size := range []int{0x3fff, 0x3fff, len(payload) - 2*0x3fff} {
			chunk, err := readTestSSChunk(peer, aead, uint64(2+2*i))
			if err != nil || len(chunk) != size {
				return fmt.Errorf("chunk %d has size %d, expected %d: %w", i, len(chunk), size, err)
			}
			received = append(received, chunk...)
		}
		if !bytes.Equal(received, payload) {
			return errors.New("payload mismatch")
		}
		reply := testSSAead(ssTestPassword, ssTestSalt)
		if _, err := peer.Write(ssTestSalt); err != nil {
			return err
		}
		// Reply sizes exercise short application reads and nonce carry at 256.
		for i := range 130 {
			if _, err := peer.Write(testSSChunk(reply, uint64(i*2), []byte{byte(i), 0xaa})); err != nil {
				return err
			}
		}
		return nil
	})
	client, err := DialSS(t.Context(), dial, ssTestServer, ssTestPassword, "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if n, err := client.Write(payload); n != len(payload) || err != nil {
		t.Fatalf("write returned %d, %v", n, err)
	}
	for i := range 130 {
		for _, want := range []byte{byte(i), 0xaa} {
			var b [1]byte
			if _, err := io.ReadFull(client, b[:]); err != nil || b[0] != want {
				t.Fatalf("response %d: got %x, want %x (%v)", i, b[0], want, err)
			}
		}
	}
}

type testPacketPeer struct{ net.Conn }

func (p testPacketPeer) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, err := p.Read(buf) // net.Pipe delivers each Write as one read with this buffer size.
	return n, p.RemoteAddr(), err
}

func (p testPacketPeer) WriteTo(buf []byte, _ net.Addr) (int, error) { return p.Write(buf) }

func TestShadowsocksUDPPackets(t *testing.T) {
	targets := []ssEndpoint{"1.1.1.1:53", "[2001:db8::1]:9000"}
	headers := [][]byte{
		{1, 1, 1, 1, 1, 0, 53},
		{4, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x23, 0x28},
	}
	dial := ssTestPipe(t, "udp4", func(pipe net.Conn) error {
		var peer net.PacketConn = testPacketPeer{pipe}
		frame := make([]byte, 65507)
		var lastSalt []byte
		for i, header := range headers {
			n, addr, err := peer.ReadFrom(frame)
			if err != nil || n < 32 {
				return fmt.Errorf("short datagram: %d, %w", n, err)
			}
			salt := frame[:16]
			if bytes.Equal(salt, lastSalt) {
				return errors.New("reused UDP salt")
			}
			lastSalt = bytes.Clone(salt)
			plain, err := testSSAead(ssTestPassword, salt).Open(nil, make([]byte, 12), frame[16:n], nil)
			if err != nil || !bytes.Equal(plain, append(bytes.Clone(header), []byte("query")...)) {
				return fmt.Errorf("unexpected datagram: %x, %w", plain, err)
			}
			// The client should discard an invalid tag and read the next datagram.
			salt = append(bytes.Clone(ssTestSalt[:15]), byte(i))
			reply := testSSAead(ssTestPassword, salt).Seal(bytes.Clone(salt), make([]byte, 12), append(bytes.Clone(header), []byte("reply")...), nil)
			bad := bytes.Clone(reply)
			bad[len(bad)-1] ^= 1
			if _, err := peer.WriteTo(bad, addr); err != nil {
				return err
			}
			if _, err := peer.WriteTo(reply, addr); err != nil {
				return err
			}
		}
		return nil
	})
	packets, err := NewShadowsocks(dial, ssTestServer, ssTestPassword).ListenPacket(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer packets.Close()
	for _, target := range targets {
		if n, err := packets.WriteTo([]byte("query"), target); err != nil || n != 5 {
			t.Fatalf("UDP write: %d, %v", n, err)
		}
		var b [64]byte
		n, from, err := packets.ReadFrom(b[:])
		if err != nil || from.String() != target.String() || string(b[:n]) != "reply" {
			t.Fatalf("UDP read from %v: %q, %v", from, b[:n], err)
		}
	}
}

func TestShadowsocksWrongPasswordAndProbeRedaction(t *testing.T) {
	dial := ssTestPipe(t, "tcp4", func(peer net.Conn) error {
		// Deliberately read the destination frame without decoding it. Reply
		// with the other key to exercise client-side AEAD failure specifically.
		if _, err := io.CopyN(io.Discard, peer, 16+18+7+16); err != nil {
			return err
		}
		if _, err := io.CopyN(io.Discard, peer, 18+1+16); err != nil {
			return err
		}
		_, err := peer.Write(append(bytes.Clone(ssTestSalt), testSSChunk(testSSAead("different", ssTestSalt), 0, []byte{1})...))
		if errors.Is(err, io.ErrClosedPipe) {
			return nil
		}
		return err
	})
	client, err := DialSS(t.Context(), dial, ssTestServer, ssTestPassword, "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// Wait until the peer has received the destination before emitting its reply.
	if _, err := client.Write([]byte{1}); err == nil {
		var b [1]byte
		_, err = client.Read(b[:])
		if !errors.Is(err, errSSAuth) || strings.Contains(err.Error(), ssTestPassword) {
			t.Fatal("invalid server key was accepted or the error revealed credentials")
		}
	} else {
		t.Fatal(err)
	}

	for _, password := range []string{"wrong-secret", ssTestPassword} {
		err := ProbeSS(t.Context(), func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New(password)
		}, ssTestServer, password)
		if !errors.Is(err, errSSConnect) || strings.Contains(err.Error(), password) {
			t.Fatal("probe exposed dial error content or accepted a failed dial")
		}
	}
}

func TestShadowsocksProbeAuthenticatesDNSResponse(t *testing.T) {
	for _, password := range []string{ssTestPassword, "wrong-secret"} {
		t.Run(map[bool]string{true: "valid", false: "wrong_key"}[password == ssTestPassword], func(t *testing.T) {
			dial := ssTestPipe(t, "tcp4", func(peer net.Conn) error {
				aead, err := readTestSSSalt(peer, ssTestPassword)
				if err != nil {
					return err
				}
				target, err := readTestSSChunk(peer, aead, 0)
				if err != nil && password != ssTestPassword {
					return nil // Real servers usually close silently.
				}
				if err != nil || !bytes.Equal(target, []byte{1, 1, 1, 1, 1, 0, 53}) {
					return fmt.Errorf("unexpected DNS destination: %x, %w", target, err)
				}
				query, err := readTestSSChunk(peer, aead, 2)
				if err != nil || len(query) < 14 || int(binary.BigEndian.Uint16(query)) != len(query)-2 {
					return fmt.Errorf("invalid DNS query: %w", err)
				}
				query[4] |= 0x80 // Set the DNS QR bit.
				_, err = peer.Write(append(bytes.Clone(ssTestSalt), testSSChunk(testSSAead(ssTestPassword, ssTestSalt), 0, query)...))
				return err
			})
			err := ProbeSS(t.Context(), dial, ssTestServer, password)
			if password == ssTestPassword && err != nil || password != ssTestPassword && (err == nil || strings.Contains(err.Error(), password)) {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestVPNDNSDestination(t *testing.T) {
	for _, test := range []struct {
		address, target string
		system          bool
	}{
		{"10.6.11.2:53", "1.1.1.1:53", true},
		{"9.9.9.9:53", "9.9.9.9:53", false},
		{"10.6.11.2:443", "10.6.11.2:443", false},
	} {
		target, system := DNSDestination(Flow{Remote: netip.MustParseAddrPort(test.address)})
		if target.String() != test.target || system != test.system {
			t.Fatalf("%s resolved to %s (system=%t)", test.address, target, system)
		}
	}
}
