# Windows → Mac gateway

For Windows applications using the Mac and Quantumult X as their upstream, see [Mac SS firewall setup](MAC-SS-FIREWALL.md).

The first backend uses WinNAT, the existing USB bridge and exact WFP forward permits. It handles IPv4 and one currently authorized Mac. The host address `10.6.9.1`, Mac `10.6.9.2` and iPad `10.6.9.3` stay unchanged. Sharing is off after launch/recovery and requires a new manual enable for the current attachment.

Preflight detects WinNAT availability, other NAT/ICS configurations and current non-USB default-route candidates. It does not enable Hyper-V, replace someone else's NAT, rewrite Windows default routes or take over ICS. The selected upstream must be Windows' effective default Internet route; selecting another adapter shows `INTERNET_SELECTED_UPSTREAM_NOT_DEFAULT` until the Windows routing configuration makes it eligible. The UI can select among detected routes, but this first WinNAT implementation does not supply independent per-peer policy routing.

Before mutation the core records the selected interface index/LUID, original forwarding state, exact NAT name and live attachment identity. It checks the existing USB topology/address-conflict contract, creates only its nonce-named `USBLink-…` NAT for `10.6.9.0/24`, verifies it, enables and reads back selected-upstream forwarding, adds journaled WFP filters to the existing USB sublayer and starts scoped DNS.

DHCP option 3 (gateway) and 6 (DNS) are offered only while a prepared live core lease exists. Existing leases may need manual renewal in macOS Network settings; enabling sharing does not pretend that the Mac has already accepted those options. State becomes `waiting_client`, then `ready` only after an ACK was sent and this epoch has observed outward and return public traffic. This observation is operational evidence; it does not replace hardware testing or prove the macOS UI's displayed route configuration.

Public routing excludes private, CGNAT, loopback, link-local, documentation, benchmarking, multicast/reserved ranges and every observed on-link network, including publicly addressed LANs. IPv6 is not admitted. WFP permits require exact USB and selected upstream LUIDs, exact Mac peer IP and the computed public IPv4 prefixes. Other USB peers are never permitted by these Internet rules. Return forwarding traverses WinNAT's connection state; no static inbound mapping is created. The existing local authorization rules still protect host services.

DNS binds only `10.6.9.1:53`, accepts only the Mac peer address and forwards UDP/TCP to the selected interface's observed DNS servers. Outbound sockets bind the selected interface with `IP_UNICAST_IF`. Work is bounded and has deadlines. Nonce-named Defender Firewall exceptions are also limited to the verified core executable, exact USB interface aliases, local/peer addresses and DNS TCP/UDP port 53. They are journaled before creation, read back, and removed only after exact ownership verification. DNS is the explicit local relay needed for Internet name resolution; it does not open general upstream LAN forwarding.

Core monitoring rechecks live authorization, host/upstream identity, NAT, effective route, DNS and on-link networks. Changes stop sharing. A five-second lease expires at each packet boundary if the core disappears. Normal close disables packet admission, stops DNS, deletes Internet WFP keys, removes only the recorded NAT and restores the original upstream forwarding setting. Failed removal keeps the journal and shows recovery required. Startup replays cleanup; it never silently reenables sharing. Recovery refuses changed/reused interface identities.

See [Microsoft's WinNAT capabilities and limits](https://techcommunity.microsoft.com/blog/virtualization/windows-nat-winnat----capabilities-and-limitations/382303). Unavailable WinNAT or existing NAT/ICS conflict leaves the original local USB/file functions available.

## Mac → Windows via Quantumult X

The Windows core has an opt-in application policy for a Quantumult X HTTP
proxy on the Mac's USB address, `10.6.9.2`. It reuses the authorized USB
attachment and Windows Filtering Platform. Configure the HTTP proxy in
Quantumult X on a version that accepts LAN connections and select a proxy
node. The explicit proxy receives the connection itself, so macOS Internet
Sharing and IP forwarding are unnecessary. Quantumult X controls the actual
exit policy. Its Windows-side status does not verify node egress or DNS.

The frontend can join policy rows to the existing Task Manager by the
case-insensitive executable path. Apply sends a complete policy in one core
action. Omitted executables keep their normal Windows access, with access to the
configured USB proxy endpoint reserved for selected applications.

```json
{
  "action": "app-network-apply",
  "request_id": "0123456789abcdef0123456789abcdef",
  "port": 8080,
  "applications": [
    {"path": "C:\\Program Files\\Browser\\browser.exe", "mode": "proxy"},
    {"path": "C:\\Tools\\other.exe", "mode": "block"}
  ]
}
```

- `proxy` allows the executable to open TCP only to the configured Mac USB
  proxy endpoint. The application must use that HTTP proxy. If it uses
  another executable as a network helper, that helper needs its own policy.
- `block` denies the executable's IPv4 and IPv6 connections. Set `port` to
  zero for a block-only policy, or keep a port with an empty application list
  to reserve the proxy endpoint with nobody allowed.
- `app-network-refresh` and `app-network-clear` take only the action and
  request ID. Clear removes this feature's rules and restores the prior
  Windows policy. Like other desktop core actions, replies use the existing
  `ui-result-read` polling and `ui-result-ack` acknowledgement when needed.
- The `app-network` event includes `proxy_host`, `proxy_protocol`, `problem`
  and `status` with `proxy_port`, `applications` and `state`. States are
  `off`, `blocked`, `proxy-guarded` (no proxy applications selected),
  `proxy-configured` (WFP rules read back), `proxy-disconnected` and `error`.
  A Mac detach revokes proxy permits while retaining the blocks. Apply again
  to use a new USB attachment. The policy is per core session and is removed
  by startup recovery or uninstall.

The backend currently covers applications that support an explicit HTTP
proxy. Transparent per-program redirection, shared Windows DNS-client traffic
and UDP proxying are outside this implementation. End-to-end acceptance
requires an isolated Windows host, a supported Quantumult X version, and
observing the node's exit plus the behavior after stopping the proxy or node.

### Other approaches

| Route | Compatibility and UDP | Permissions / dependencies | First-install constraint |
| --- | --- | --- | --- |
| macOS system Internet Sharing / NAT | OS routing for TCP/UDP and applications; interface support depends on the actual USB network device | Administrator approval and macOS sharing/firewall policy; should preserve other sharing settings | Cannot download initial Windows external dependencies without an already usable USB/network path |
| HTTP CONNECT / SOCKS proxy on Mac | Application/proxy-aware clients; UDP needs SOCKS UDP support and is often unsupported by clients | A trusted Mac proxy and per-application configuration; system proxy does not cover every app | Can bootstrap HTTP downloads after the USB path exists, but cannot replace missing Windows USB drivers |
| User-space tunnel over USB | Potential application-transparent IP, TCP/UDP with explicit transport design | Privileged Windows adapter/routing and Mac networking; bounded tunnel protocol and strict peer authorization needed | Requires adapter/driver preparation first; adds its own licensing, bootstrap and recovery requirements |

Apple's [Internet Sharing documentation](https://support.apple.com/en-ie/guide/mac-help/mchlp1540/27/mac/27) describes the OS route. Actual Mac interface compatibility and coexistence need separate device evaluation.
