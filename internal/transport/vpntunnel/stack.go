package vpntunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	ModeVPN      = "vpn-allow"
	ModeDirect   = "direct"
	ModeBlock    = "block"
	datagramIdle = 45 * time.Second
)

type Flow struct {
	Protocol      string
	Local, Remote netip.AddrPort
}

type Stack struct {
	ctx                context.Context
	cancel             context.CancelFunc
	ip                 *stack.Stack
	link               *channel.Endpoint
	mu                 sync.Mutex
	flows              sync.WaitGroup
	tcpSlots, udpSlots chan struct{}
}

func NewStack(dial func(context.Context, Flow) (net.Conn, error)) (*Stack, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Stack{ctx: ctx, cancel: cancel, link: channel.New(256, 1500, ""),
		ip: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		}),
		tcpSlots: make(chan struct{}, 256), udpSlots: make(chan struct{}, 128)}
	const nic = 1
	if e := s.ip.CreateNIC(nic, s.link); e != nil {
		s.Close()
		return nil, fmt.Errorf("VPN_STACK_INIT: %s", e)
	}
	if e := s.ip.SetPromiscuousMode(nic, true); e != nil {
		s.Close()
		return nil, fmt.Errorf("VPN_STACK_INIT: %s", e)
	}
	if e := s.ip.SetSpoofing(nic, true); e != nil {
		s.Close()
		return nil, fmt.Errorf("VPN_STACK_INIT: %s", e)
	}
	s.ip.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	t := tcp.NewForwarder(s.ip, 0, cap(s.tcpSlots), func(r *tcp.ForwarderRequest) {
		if !s.acquire(s.tcpSlots) {
			r.Complete(true)
			return
		}
		defer s.release(s.tcpSlots)
		reset := true
		defer func() {
			if reset {
				r.Complete(true)
			}
		}()
		upstream, err := dial(ctx, packetFlow("tcp", r.ID()))
		if err != nil {
			return
		}
		defer upstream.Close()
		if ctx.Err() != nil {
			return
		}
		var queue waiter.Queue
		endpoint, e := r.CreateEndpoint(&queue)
		if e != nil {
			return
		}
		r.Complete(false)
		reset = false
		client := gonet.NewTCPConn(&queue, endpoint)
		relay(ctx, client, upstream, false)
	})
	u := udp.NewForwarder(s.ip, func(r *udp.ForwarderRequest) bool {
		if !s.acquire(s.udpSlots) {
			return false
		}
		var queue waiter.Queue
		endpoint, e := r.CreateEndpoint(&queue)
		if e != nil {
			s.release(s.udpSlots)
			return false
		}
		client := gonet.NewUDPConn(&queue, endpoint)
		go func() {
			defer s.release(s.udpSlots)
			defer client.Close()
			upstream, err := dial(ctx, packetFlow("udp", r.ID()))
			if err == nil {
				relay(ctx, client, upstream, true)
			}
		}()
		return true
	})
	s.ip.SetTransportProtocolHandler(tcp.ProtocolNumber, t.HandlePacket)
	s.ip.SetTransportProtocolHandler(udp.ProtocolNumber, u.HandlePacket)
	return s, nil
}

func packetFlow(protocol string, id stack.TransportEndpointID) Flow {
	return Flow{Protocol: protocol,
		Local:  netip.AddrPortFrom(netip.AddrFrom4(id.RemoteAddress.As4()), id.RemotePort),
		Remote: netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)}
}

func (s *Stack) acquire(slots chan struct{}) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return false
	}
	select {
	case slots <- struct{}{}:
		s.flows.Add(1)
		return true
	default:
		return false
	}
}

func (s *Stack) release(slots chan struct{}) {
	<-slots
	s.flows.Done()
}

func (s *Stack) Inject(data []byte) {
	if len(data) < 20 || data[0]>>4 != 4 {
		return
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	defer packet.DecRef()
	s.link.InjectInbound(ipv4.ProtocolNumber, packet)
}

func (s *Stack) Read(ctx context.Context) []byte {
	packet := s.link.ReadContext(ctx)
	if packet == nil {
		return nil
	}
	defer packet.DecRef()
	data := packet.ToBuffer()
	defer data.Release()
	return data.Flatten()
}

func (s *Stack) Close() {
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	s.ip.Close()
	s.flows.Wait()
	s.ip.Wait()
	s.link.Close()
}

func relay(ctx context.Context, client, upstream net.Conn, udp bool) {
	closeBoth := func() {
		client.Close()
		upstream.Close()
	}
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	if udp {
		relayDatagrams(client, upstream)
		return
	}
	done := make(chan struct{})
	copyHalf := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if half, ok := dst.(interface{ CloseWrite() error }); err == nil && ok {
			_ = half.CloseWrite()
		} else {
			closeBoth()
		}
	}
	go func() {
		defer close(done)
		copyHalf(upstream, client)
	}()
	copyHalf(client, upstream)
	<-done
}

func relayDatagrams(client, upstream net.Conn) {
	var activity atomic.Int64
	activity.Store(time.Now().UnixNano())
	done := make(chan struct{})
	copyPackets := func(dst, src net.Conn) {
		buf := make([]byte, 65535)
		for {
			deadline := time.Unix(0, activity.Load()).Add(datagramIdle)
			_ = src.SetReadDeadline(deadline)
			n, err := src.Read(buf)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() && time.Since(time.Unix(0, activity.Load())) < datagramIdle {
					continue
				}
				return
			}
			now := time.Now()
			activity.Store(now.UnixNano())
			_ = dst.SetWriteDeadline(now.Add(datagramIdle))
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		defer close(done)
		copyPackets(upstream, client)
		_ = upstream.Close()
	}()
	copyPackets(client, upstream)
	_ = client.Close()
	<-done
}
