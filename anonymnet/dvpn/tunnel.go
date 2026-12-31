package dvpn

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// DefaultMTU is the tunnel MTU used when Config.Interface.MTU is 0:
// the usual WireGuard value for a 1500-byte path.
const DefaultMTU = 1420

// Tunnel is a real, embedded userspace WireGuard tunnel:
// wireguard-go (Noise handshake, ChaCha20-Poly1305 data plane)
// over a UDP bind (see newBind), with a gVisor netstack TUN instead of
// a kernel TUN device. It needs no root and installs no routes;
// traffic enters and leaves the tunnel only through Dial,
// DialContext and Listen, addressed by tunnel IPs (or hostnames
// resolved through the config's DNS servers, inside the tunnel).
type Tunnel struct {
	dev       *device.Device
	tnet      *netstack.Net
	addresses []string

	mu     sync.Mutex
	closed bool
}

// StartTunnel brings up a userspace WireGuard tunnel from cfg
// (built directly, via PairConfigs, or parsed with ParseConfig /
// LoadConfigFile) and returns it ready for Dial/Listen. The
// handshake with a peer happens on first traffic (or on
// PersistentKeepalive), as with any WireGuard interface.
//
// Interface.Address entries may be CIDR ("10.99.0.1/32") or bare
// IPs; the IP part becomes a local tunnel address. Interface.DNS
// entries that are IP addresses become the tunnel's DNS servers;
// non-IP entries (wg-quick search domains) are ignored, as the
// netstack resolver has no search-domain concept. MTU defaults to
// DefaultMTU. A peer Endpoint may be a hostname:port; it is
// resolved by the UDP bind when the device is configured.
func StartTunnel(cfg Config) (*Tunnel, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	localAddrs := make([]netip.Addr, 0, len(cfg.Interface.Address))
	addrStrings := make([]string, 0, len(cfg.Interface.Address))
	for _, a := range cfg.Interface.Address {
		ip, err := parseAddress(a)
		if err != nil {
			return nil, fmt.Errorf("dvpn: bad Address %q: %w", a, err)
		}
		localAddrs = append(localAddrs, ip)
		addrStrings = append(addrStrings, ip.String())
	}
	var dnsServers []netip.Addr
	for _, d := range cfg.Interface.DNS {
		if ip, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
			dnsServers = append(dnsServers, ip)
		}
		// Non-IP DNS entries are wg-quick search domains; see doc.
	}
	mtu := cfg.Interface.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsServers, mtu)
	if err != nil {
		return nil, fmt.Errorf("dvpn: create netstack TUN: %w", err)
	}
	// newBind is conn.NewDefaultBind where its sendmmsg/recvmmsg
	// path works, with a plain UDP fallback where it does not
	// (see bind.go).
	dev := device.NewDevice(tunDev, newBind(),
		device.NewLogger(device.LogLevelError, "dvpn: "))

	if err := dev.IpcSet(ipcConfig(cfg)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("dvpn: configure WireGuard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("dvpn: bring WireGuard device up: %w", err)
	}
	return &Tunnel{dev: dev, tnet: tnet, addresses: addrStrings}, nil
}

// ipcConfig renders cfg in the WireGuard UAPI (IpcSet) format:
// hex keys, one key=value per line.
func ipcConfig(cfg Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(cfg.Interface.PrivateKey[:]))
	if cfg.Interface.ListenPort != 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", cfg.Interface.ListenPort)
	}
	b.WriteString("replace_peers=true\n")
	for _, p := range cfg.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(p.PublicKey[:]))
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(p.PresharedKey[:]))
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		if p.PersistentKeepalive != 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", strings.TrimSpace(a))
		}
	}
	return b.String()
}

// Dial opens a connection through the tunnel. network is "tcp",
// "tcp4", "tcp6", "udp", "udp4", "udp6", or "ping"/"ping4"/"ping6"
// (ICMP echo, addr is a bare tunnel IP); addr is host:port, where
// host is a tunnel IP or a name resolved via the tunnel's DNS.
func (t *Tunnel) Dial(network, addr string) (net.Conn, error) {
	return t.DialContext(context.Background(), network, addr)
}

// DialContext is Dial with a context for resolution and connect.
func (t *Tunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("dvpn: nil context")
	}
	if err := t.checkOpen(); err != nil {
		return nil, err
	}
	return t.tnet.DialContext(ctx, network, addr)
}

// Listen listens for connections arriving through the tunnel.
// network is "tcp", "tcp4", "tcp6" (returns a net.Listener) or
// "udp", "udp4", "udp6" (returns a packet listener wrapped as a
// net.Listener whose Accept yields the UDP socket itself, once).
// addr is host:port; host may be a tunnel IP or empty (the first
// tunnel address), and port may be 0 for an ephemeral port (read
// it back from Listener.Addr).
func (t *Tunnel) Listen(network, addr string) (net.Listener, error) {
	if err := t.checkOpen(); err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dvpn: listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("dvpn: listen address %q: bad port", addr)
	}
	var ip netip.Addr
	if host == "" {
		ip, _ = netip.ParseAddr(t.addresses[0])
	} else {
		ip, err = netip.ParseAddr(host)
		if err != nil {
			return nil, fmt.Errorf("dvpn: listen address %q: host must be a tunnel IP: %w", addr, err)
		}
	}
	addrPort := netip.AddrPortFrom(ip, uint16(port))

	switch network {
	case "tcp", "tcp4", "tcp6":
		return t.tnet.ListenTCPAddrPort(addrPort)
	case "udp", "udp4", "udp6":
		pc, err := t.tnet.ListenUDPAddrPort(addrPort)
		if err != nil {
			return nil, err
		}
		return &udpListener{conn: pc}, nil
	default:
		return nil, &net.OpError{Op: "listen", Err: net.UnknownNetworkError(network)}
	}
}

// Addresses returns the tunnel's local IP addresses (without CIDR
// prefix), in config order.
func (t *Tunnel) Addresses() []string {
	return append([]string(nil), t.addresses...)
}

// ListenPort returns the UDP port the WireGuard device is actually
// listening on (useful when Config.Interface.ListenPort was 0 and
// a random port was picked), or 0 if it cannot be determined.
func (t *Tunnel) ListenPort() int {
	if err := t.checkOpen(); err != nil {
		return 0
	}
	out, err := t.dev.IpcGet()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
	}
	return 0
}

// Close tears the tunnel down: peers, UDP bind and netstack TUN.
// It is idempotent. Connections and listeners obtained from the
// tunnel stop working.
func (t *Tunnel) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()
	t.dev.Close()
	return nil
}

func (t *Tunnel) checkOpen() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("dvpn: tunnel closed")
	}
	return nil
}

// udpListener adapts a UDP socket to net.Listener: Accept returns
// the socket itself the first time and blocks/errors after that,
// mirroring how a connected-less UDP "listener" is used (ReadFrom /
// WriteTo on the accepted conn).
type udpListener struct {
	// conn is the netstack UDP socket; it also implements
	// net.PacketConn (ReadFrom/WriteTo).
	conn net.Conn

	mu       sync.Mutex
	accepted bool
	closed   bool
}

func (l *udpListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, errors.New("dvpn: listener closed")
	}
	if l.accepted {
		return nil, errors.New("dvpn: UDP listener accepts only once; use the accepted conn's ReadFrom/WriteTo")
	}
	l.accepted = true
	return l.conn, nil
}

func (l *udpListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return l.conn.Close()
}

func (l *udpListener) Addr() net.Addr { return l.conn.LocalAddr() }
