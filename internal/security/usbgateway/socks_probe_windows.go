//go:build windows && amd64

package usbgateway

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/transport/vpntunnel"
)

func (config VPNConfig) proxyEndpoint() netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(config.proxyHost()), config.Port)
}

func (m *Manager) VPNUpstreamError(config VPNConfig) error {
	m.mu.Lock()
	config = config.withSavedUpstream(m.conf.VPN)
	m.mu.Unlock()
	return config.ValidateUpstream()
}

func (m *Manager) ProbeVPN(ctx context.Context, config VPNConfig) error {
	m.mu.Lock()
	config = config.withSavedUpstream(m.conf.VPN)
	m.mu.Unlock()
	return m.probeVPN(ctx, config)
}

func (m *Manager) probeVPN(ctx context.Context, config VPNConfig) error {
	if err := config.ValidateUpstream(); err != nil {
		return err
	}
	if config.UpstreamMode == vpntunnel.UpstreamSS {
		return vpntunnel.ProbeSS(ctx, m.dialVPNPeer, config.proxyEndpoint().String(), config.Password)
	}
	return m.probeSOCKS5(ctx, config)
}

func (m *Manager) ProbeMacSOCKS5(ctx context.Context, port uint16) error {
	return m.probeSOCKS5(ctx, (VPNConfig{UpstreamMode: vpntunnel.UpstreamSOCKS5, Port: port}).normalized())
}

func (m *Manager) probeSOCKS5(ctx context.Context, config VPNConfig) error {
	if err := config.ValidateUpstream(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := m.dialVPNPeer(ctx, "tcp4", config.proxyEndpoint().String())
	if err != nil {
		return fmt.Errorf("VPN_SOCKS_UNREACHABLE: %w", err)
	}
	defer conn.Close()
	if err := vpntunnel.Probe(ctx, conn); err != nil {
		return err
	}
	return nil
}

func (m *Manager) dialVPNPeer(ctx context.Context, network, target string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil || (host != AppNetworkMacIP && host != ipadProxyHost) {
		return nil, fmt.Errorf("VPN_MAC_INTERFACE_UNAVAILABLE")
	}
	m.mu.Lock()
	peer, err := m.attachedVPNPeer(host)
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	row := windows.MibIfRow2{InterfaceLuid: peer.luid}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
		return nil, err
	}
	if row.InterfaceIndex == 0 || row.InterfaceLuid != peer.luid {
		return nil, fmt.Errorf("VPN_MAC_INTERFACE_UNAVAILABLE")
	}
	dialer := vpntunnel.InterfaceDialer(row.InterfaceIndex)
	localIP := net.ParseIP(vpntunnel.WindowsUSBIP)
	switch network {
	case "tcp4":
		dialer.LocalAddr = &net.TCPAddr{IP: localIP}
	case "udp4":
		dialer.LocalAddr = &net.UDPAddr{IP: localIP}
	default:
		return nil, fmt.Errorf("VPN_MAC_INTERFACE_UNAVAILABLE")
	}
	conn, err := dialer.DialContext(ctx, network, target)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.links[peer.luid] != peer {
		conn.Close()
		if host == ipadProxyHost {
			return nil, fmt.Errorf("VPN_IPAD_NOT_ATTACHED")
		}
		return nil, fmt.Errorf("APP_NETWORK_MAC_NOT_ATTACHED")
	}
	return conn, nil
}
