package vpntunnel

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	ssSaltSize = 16
	ssChunkMax = 0x3fff
	ssTagSize  = 16
	ssUDPMax   = 65507
)

var (
	errSSAuth    = errors.New("VPN_SS_AUTH_FAILED")
	errSSFrame   = errors.New("VPN_SS_PROTOCOL_INVALID")
	errSSConnect = errors.New("VPN_SS_UNREACHABLE")
)

// Upstream opens a TCP stream or a connected UDP relay for one captured flow.
type Upstream interface {
	Connect(context.Context, netip.AddrPort) (net.Conn, error)
	Associate(context.Context, netip.AddrPort) (net.Conn, error)
}

type Shadowsocks struct {
	Dial   Dial
	Server string
	key    [ssSaltSize]byte
	valid  bool
}

func NewShadowsocks(dial Dial, server, password string) Shadowsocks {
	// EVP_BytesToKey with MD5 needs one digest for the AES-128 master key.
	return Shadowsocks{Dial: dial, Server: server, key: md5.Sum([]byte(password)), valid: password != ""}
}

func ssCipher(key [ssSaltSize]byte, salt []byte) (cipher.AEAD, error) {
	var subkey [ssSaltSize]byte
	if _, err := io.ReadFull(hkdf.New(sha1.New, key[:], salt, []byte("ss-subkey")), subkey[:]); err != nil {
		return nil, errSSFrame
	}
	block, err := aes.NewCipher(subkey[:])
	if err != nil {
		return nil, errSSFrame
	}
	return cipher.NewGCM(block)
}

func ssAddress(target string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, errSSFrame
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || len(host) == 0 || len(host) > 255 {
		return nil, errSSFrame
	}
	var header []byte
	if ip, err := netip.ParseAddr(host); err == nil {
		switch ip = ip.Unmap(); {
		case ip.Is4():
			header = ipv4Address(netip.AddrPortFrom(ip, uint16(port)))
			return header, nil
		case ip.Zone() == "":
			header = append([]byte{4}, ip.AsSlice()...)
		default:
			return nil, errSSFrame
		}
	} else {
		header = append([]byte{3, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(header, uint16(port)), nil
}

type ssEndpoint string

func (e ssEndpoint) Network() string { return "udp" }
func (e ssEndpoint) String() string  { return string(e) }

func ssSplitAddress(frame []byte) (ssEndpoint, []byte, error) {
	if len(frame) == 0 {
		return "", nil, errSSFrame
	}
	start, size := 1, 0
	switch frame[0] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if len(frame) < 2 || frame[1] == 0 {
			return "", nil, errSSFrame
		}
		start, size = 2, int(frame[1])
	default:
		return "", nil, errSSFrame
	}
	end := start + size
	if len(frame) < end+2 {
		return "", nil, errSSFrame
	}
	host := string(frame[start:end])
	if start == 1 {
		ip, _ := netip.AddrFromSlice(frame[start:end])
		host = ip.Unmap().String()
	}
	port := binary.BigEndian.Uint16(frame[end : end+2])
	if port == 0 {
		return "", nil, errSSFrame
	}
	return ssEndpoint(net.JoinHostPort(host, strconv.Itoa(int(port)))), frame[end+2:], nil
}

func DialSS(ctx context.Context, dial Dial, server, password, target string) (net.Conn, error) {
	return NewShadowsocks(dial, server, password).connect(ctx, target)
}

func (s Shadowsocks) Connect(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	return s.connect(ctx, target.String())
}

func (s Shadowsocks) connect(ctx context.Context, target string) (net.Conn, error) {
	if !s.valid {
		return nil, errors.New("VPN_SS_PASSWORD_REQUIRED")
	}
	if s.Dial == nil {
		return nil, errSSConnect
	}
	address, err := ssAddress(target)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp4", s.Server)
	if err != nil {
		return nil, errSSConnect
	}
	success := false
	defer func() {
		if !success {
			conn.Close()
		}
	}()
	var salt [ssSaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, errSSFrame
	}
	send, err := ssCipher(s.key, salt[:])
	if err != nil {
		return nil, err
	}
	stream := &ssStreamConn{Conn: conn, key: s.key, send: send}
	deadline, _ := ctx.Deadline()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return nil, errSSConnect
	}
	if err := ssWriteFull(conn, stream.sealChunk(salt[:], address)); err != nil {
		return nil, errSSConnect
	}
	if !stop() || ctx.Err() != nil {
		return nil, errSSConnect
	}
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		return nil, errSSConnect
	}
	success = true
	return stream, nil
}

func ssWriteFull(w io.Writer, p []byte) error {
	for len(p) != 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

type ssStreamConn struct {
	net.Conn
	key                   [ssSaltSize]byte
	readMu, writeMu       sync.Mutex
	send, receive         cipher.AEAD
	sendNonce, recvNonce  [12]byte
	pending               []byte
	readFrame, writeFrame []byte
}

func nextSSNonce(nonce *[12]byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

func (s *ssStreamConn) sealChunk(frame, p []byte) []byte {
	length := [2]byte{byte(len(p) >> 8), byte(len(p))}
	frame = s.send.Seal(frame, s.sendNonce[:], length[:], nil)
	nextSSNonce(&s.sendNonce)
	frame = s.send.Seal(frame, s.sendNonce[:], p, nil)
	nextSSNonce(&s.sendNonce)
	return frame
}

func (s *ssStreamConn) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeFrame == nil {
		s.writeFrame = make([]byte, 0, 2+ssChunkMax+2*ssTagSize)
	}
	written := 0
	for len(p) > 0 {
		n := min(len(p), ssChunkMax)
		s.writeFrame = s.sealChunk(s.writeFrame[:0], p[:n])
		if err := ssWriteFull(s.Conn, s.writeFrame); err != nil {
			s.Conn.Close()
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (s *ssStreamConn) readChunk() error {
	if s.receive == nil {
		var salt [ssSaltSize]byte
		if _, err := io.ReadFull(s.Conn, salt[:]); err != nil {
			return err
		}
		aead, err := ssCipher(s.key, salt[:])
		if err != nil {
			return err
		}
		s.receive = aead
		s.readFrame = make([]byte, ssChunkMax+ssTagSize)
	}
	var length [2 + ssTagSize]byte
	if _, err := io.ReadFull(s.Conn, length[:]); err != nil {
		return err
	}
	cleartext, err := s.receive.Open(length[:0], s.recvNonce[:], length[:], nil)
	if err != nil {
		return errSSAuth
	}
	nextSSNonce(&s.recvNonce)
	size := int(binary.BigEndian.Uint16(cleartext))
	if size == 0 || size > ssChunkMax {
		return errSSFrame
	}
	frame := s.readFrame[:size+ssTagSize]
	if _, err := io.ReadFull(s.Conn, frame); err != nil {
		if err == io.EOF {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	s.pending, err = s.receive.Open(frame[:0], s.recvNonce[:], frame, nil)
	if err != nil {
		return errSSAuth
	}
	nextSSNonce(&s.recvNonce)
	return nil
}

func (s *ssStreamConn) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for len(p) != 0 && len(s.pending) == 0 {
		if err := s.readChunk(); err != nil {
			if err != io.EOF {
				s.Conn.Close()
			}
			return 0, err
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *ssStreamConn) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if conn, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return s.Conn.Close()
}

// ListenPacket opens a connected UDP socket to the server. ReadFrom and
// WriteTo expose the encrypted frame's logical peer, rather than the server.
func (s Shadowsocks) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	if !s.valid {
		return nil, errors.New("VPN_SS_PASSWORD_REQUIRED")
	}
	if s.Dial == nil {
		return nil, errSSConnect
	}
	conn, err := s.Dial(ctx, "udp4", s.Server)
	if err != nil {
		return nil, errSSConnect
	}
	return &ssPacketConn{Conn: conn, key: s.key, input: make([]byte, ssUDPMax)}, nil
}

func (s Shadowsocks) Associate(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	address, err := ssAddress(target.String())
	if err != nil {
		return nil, err
	}
	packets, err := s.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	return &ssDatagrams{ssPacketConn: packets.(*ssPacketConn), target: ssEndpoint(target.String()), address: address}, nil
}

type ssPacketConn struct {
	net.Conn
	key    [ssSaltSize]byte
	readMu sync.Mutex
	input  []byte
}

func (s *ssPacketConn) WriteTo(p []byte, target net.Addr) (int, error) {
	if target == nil {
		return 0, errSSFrame
	}
	address, err := ssAddress(target.String())
	if err != nil {
		return 0, err
	}
	return s.writePacket(p, address)
}

func (s *ssPacketConn) writePacket(p, address []byte) (int, error) {
	if len(p) > ssUDPMax-ssSaltSize-ssTagSize-len(address) {
		return 0, errSSFrame
	}
	frame := make([]byte, ssSaltSize, ssSaltSize+len(address)+len(p)+ssTagSize)
	if _, err := rand.Read(frame); err != nil {
		return 0, errSSFrame
	}
	aead, err := ssCipher(s.key, frame)
	if err != nil {
		return 0, err
	}
	plain := append(append(frame[ssSaltSize:], address...), p...)
	var nonce [12]byte
	frame = aead.Seal(frame, nonce[:], plain, nil)
	n, err := s.Conn.Write(frame)
	if err != nil {
		return 0, err
	}
	if n != len(frame) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (s *ssPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for {
		n, err := s.Conn.Read(s.input)
		if err != nil {
			return 0, nil, err
		}
		if n < ssSaltSize+ssTagSize {
			continue
		}
		aead, err := ssCipher(s.key, s.input[:ssSaltSize])
		if err != nil {
			return 0, nil, err
		}
		var nonce [12]byte
		body := s.input[ssSaltSize:n]
		plain, err := aead.Open(body[:0], nonce[:], body, nil)
		if err != nil {
			continue
		}
		source, data, err := ssSplitAddress(plain)
		if err == nil {
			return copy(p, data), source, nil
		}
	}
}

type ssDatagrams struct {
	*ssPacketConn
	target  ssEndpoint
	address []byte
}

func (s *ssDatagrams) Read(p []byte) (int, error) {
	for {
		n, source, err := s.ReadFrom(p)
		if err != nil || source == s.target {
			return n, err
		}
	}
}

func (s *ssDatagrams) Write(p []byte) (int, error) {
	return s.writePacket(p, s.address)
}
