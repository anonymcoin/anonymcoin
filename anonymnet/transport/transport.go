// Package transport builds the daemon's outbound peer dialer from the
// operator's Tor / I2P / SOCKS5 / DVPN choices.
//
// Honest scope: Tor and I2P are NOT embedded here. Dialing through them
// means dialing through the SOCKS5 proxy of an external Tor daemon
// (default 127.0.0.1:9050) or an external I2P router (default
// 127.0.0.1:4447); those programs provide whatever anonymity exists.
// DVPN means a userspace WireGuard tunnel started by anonymnet/dvpn
// from an operator-supplied config file.
//
// Fail-closed rule: when a proxy (Tor, I2P or a legacy SOCKS5 proxy) is
// configured, every dial goes through that proxy or fails. There is
// deliberately no direct-connection fallback anywhere in this package:
// silently falling back to clearnet would expose the node's real IP
// address exactly when the operator asked for it to be hidden. The same
// applies to DVPN: if the tunnel cannot start, Build fails instead of
// dialing directly.
//
// Combining DVPN with a proxy: the connection to the proxy itself is
// routed through the DVPN tunnel when the proxy address is not
// loopback (a remote proxy must not be reached over clearnet). When
// the proxy is loopback it is the operator's local Tor/I2P daemon, so
// it is connected to locally -- a loopback address is meaningless
// inside the tunnel -- while peer traffic still exits via Tor/I2P,
// which is the anonymity layer the operator asked for.
package transport

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/deroproject/derosuite/anonymnet/dvpn"
	"github.com/deroproject/derosuite/anonymnet/i2p"
	"github.com/deroproject/derosuite/anonymnet/socks5"
	"github.com/deroproject/derosuite/anonymnet/tor"
)

// Default proxy addresses, taken from the tor/i2p packages so there is
// a single source of truth.
const (
	DefaultTorProxy = tor.DefaultProxyAddr // 127.0.0.1:9050
	DefaultI2PProxy = i2p.DefaultSOCKSAddr // 127.0.0.1:4447
)

// directDialTimeout bounds a direct (clearnet or DVPN-only) TCP dial.
// The vendored proxy.Direct used 5s; 15s is a little more forgiving of
// slow peers while still failing a dead endpoint reasonably quickly.
// Proxy dials use the socks5 package default (30s), because Tor/I2P
// circuit/tunnel building happens inside the SOCKS5 CONNECT.
const directDialTimeout = 15 * time.Second

// probeTimeout bounds the startup proxy reachability probe.
const probeTimeout = 3 * time.Second

// Config is the operator's transport selection. The zero value is a
// direct clearnet dialer.
type Config struct {
	Tor      bool
	TorOnly  bool   // Tor, plus: no inbound P2P listener (see Built.Only)
	TorProxy string // host:port; empty means DefaultTorProxy when Tor is on
	I2P      bool
	I2POnly  bool   // I2P, plus: no inbound P2P listener (see Built.Only)
	I2PProxy string // host:port; empty means DefaultI2PProxy when I2P is on

	// SocksProxy is the legacy generic SOCKS5 proxy (host:port, no
	// authentication). It cannot be combined with Tor or I2P: those
	// already select a SOCKS5 proxy, and guessing which one the
	// operator meant could silently route traffic the wrong way.
	SocksProxy string

	DVPN       bool
	DVPNConfig string // path to a WireGuard config file; required when DVPN is on
}

// FromArguments builds a Config from a docopt argument map. Keys are
// the daemon flags: --tor, --tor-only, --tor-proxy, --i2p, --i2p-only,
// --i2p-proxy, --socks-proxy, --dvpn, --dvpn-config.
//
// Missing keys and nil values are tolerated (other binaries sharing
// globals.Initialize, e.g. the wallet CLI, do not define all of these
// flags). A key present with the wrong type, or a value flag present
// with an empty value, is an error: misconfiguration must be loud,
// never silently ignored.
func FromArguments(args map[string]interface{}) (Config, error) {
	var c Config
	var err error
	if c.Tor, err = boolArg(args, "--tor"); err != nil {
		return Config{}, err
	}
	if c.TorOnly, err = boolArg(args, "--tor-only"); err != nil {
		return Config{}, err
	}
	if c.TorProxy, err = stringArg(args, "--tor-proxy"); err != nil {
		return Config{}, err
	}
	if c.I2P, err = boolArg(args, "--i2p"); err != nil {
		return Config{}, err
	}
	if c.I2POnly, err = boolArg(args, "--i2p-only"); err != nil {
		return Config{}, err
	}
	if c.I2PProxy, err = stringArg(args, "--i2p-proxy"); err != nil {
		return Config{}, err
	}
	if c.SocksProxy, err = stringArg(args, "--socks-proxy"); err != nil {
		return Config{}, err
	}
	if c.DVPN, err = boolArg(args, "--dvpn"); err != nil {
		return Config{}, err
	}
	if c.DVPNConfig, err = stringArg(args, "--dvpn-config"); err != nil {
		return Config{}, err
	}
	return c.normalize()
}

func boolArg(args map[string]interface{}, key string) (bool, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("transport: argument %s has unexpected type %T, want bool", key, v)
	}
	return b, nil
}

func stringArg(args map[string]interface{}, key string) (string, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("transport: argument %s has unexpected type %T, want string", key, v)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("transport: argument %s requires a non-empty value", key)
	}
	return s, nil
}

// normalize applies the implication rules, fills in defaults and
// validates the combination. It is used by both FromArguments and
// Build, so a hand-constructed Config gets exactly the same checks.
//
// Implications: a Tor proxy address or TorOnly implies Tor; an I2P
// proxy address or I2POnly implies I2P; a DVPN config path implies
// DVPN.
//
// Conflicts are hard errors, never silently resolved: Tor and I2P
// together (one dialer cannot exit through both), a legacy SOCKS5
// proxy combined with Tor or I2P, and DVPN enabled without a config
// path.
func (c Config) normalize() (Config, error) {
	c.TorProxy = strings.TrimSpace(c.TorProxy)
	c.I2PProxy = strings.TrimSpace(c.I2PProxy)
	c.SocksProxy = strings.TrimSpace(c.SocksProxy)
	c.DVPNConfig = strings.TrimSpace(c.DVPNConfig)

	if c.TorProxy != "" || c.TorOnly {
		c.Tor = true
	}
	if c.I2PProxy != "" || c.I2POnly {
		c.I2P = true
	}
	if c.DVPNConfig != "" {
		c.DVPN = true
	}

	if c.Tor && c.I2P {
		return Config{}, fmt.Errorf("transport: Tor and I2P cannot be enabled together; choose one outbound anonymity network")
	}
	if c.SocksProxy != "" && c.Tor {
		return Config{}, fmt.Errorf("transport: a generic SOCKS5 proxy cannot be combined with Tor; use the Tor proxy address option instead")
	}
	if c.SocksProxy != "" && c.I2P {
		return Config{}, fmt.Errorf("transport: a generic SOCKS5 proxy cannot be combined with I2P; use the I2P proxy address option instead")
	}
	if c.DVPN && c.DVPNConfig == "" {
		return Config{}, fmt.Errorf("transport: DVPN is enabled but no WireGuard config file was given; refusing to fall back to a direct connection")
	}

	if c.Tor {
		if c.TorProxy == "" {
			c.TorProxy = DefaultTorProxy
		}
		if err := validateProxyAddr("Tor", c.TorProxy); err != nil {
			return Config{}, err
		}
	}
	if c.I2P {
		if c.I2PProxy == "" {
			c.I2PProxy = DefaultI2PProxy
		}
		if err := validateProxyAddr("I2P", c.I2PProxy); err != nil {
			return Config{}, err
		}
	}
	if c.SocksProxy != "" {
		if err := validateProxyAddr("SOCKS5", c.SocksProxy); err != nil {
			return Config{}, err
		}
	}
	return c, nil
}

// validateProxyAddr checks that addr is a plain host:port. A scheme
// ("socks5://...") or userinfo ("user:pass@host:port") is rejected:
// the proxy address options take host:port only, and proxy
// authentication is not supported by this transport.
func validateProxyAddr(name, addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("transport: %s proxy address %q is not host:port: %w", name, addr, err)
	}
	if host == "" {
		return fmt.Errorf("transport: %s proxy address %q has an empty host", name, addr)
	}
	if strings.ContainsAny(host, "/@ \t") {
		return fmt.Errorf("transport: %s proxy address %q must be a plain host:port without scheme or credentials", name, addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("transport: %s proxy address %q has an invalid port %q", name, addr, portStr)
	}
	return nil
}

// proxySelection returns the chosen proxy's display name and address,
// or ("", "") when no proxy is configured. c must be normalized.
func (c Config) proxySelection() (name, addr string) {
	switch {
	case c.Tor:
		return "Tor", c.TorProxy
	case c.I2P:
		return "I2P", c.I2PProxy
	case c.SocksProxy != "":
		return "SOCKS5", c.SocksProxy
	default:
		return "", ""
	}
}

// Built is a ready-to-use outbound transport.
type Built struct {
	// Dialer dials peer endpoints ("host:port"; the host may be an IP
	// literal, a hostname, a .onion address or a .b32.i2p address).
	// Name resolution happens wherever the selected transport
	// resolves names -- inside Tor/I2P for proxy modes -- never via a
	// local resolver first. When a proxy or DVPN is configured the
	// dialer fails closed: an unreachable proxy/tunnel is an error,
	// never a direct connection.
	Dialer proxy.Dialer

	// Description is a human-readable summary for the startup log.
	Description string

	// Only is true in TorOnly/I2POnly mode: the daemon must not open
	// an inbound clearnet P2P listener, which would expose the
	// node's real IP address and defeat the point of routing
	// outbound connections through Tor/I2P.
	Only bool

	// Config is the normalized configuration this was built from.
	Config Config

	tunnel         *dvpn.Tunnel
	proxyName      string
	proxyAddr      string
	proxyViaTunnel bool

	closeOnce sync.Once
	closeErr  error
}

// Build validates the config and constructs the dialer, starting the
// DVPN tunnel first when DVPN is enabled. A tunnel that cannot start
// is a hard error: the daemon must not run with a direct dialer the
// operator did not ask for.
func (c Config) Build() (*Built, error) {
	cfg, err := c.normalize()
	if err != nil {
		return nil, err
	}

	b := &Built{
		Only:   cfg.TorOnly || cfg.I2POnly,
		Config: cfg,
	}

	if cfg.DVPN {
		wgConfig, err := dvpn.LoadConfigFile(cfg.DVPNConfig)
		if err != nil {
			return nil, fmt.Errorf("transport: load DVPN config %q: %w", cfg.DVPNConfig, err)
		}
		tunnel, err := dvpn.StartTunnel(wgConfig)
		if err != nil {
			return nil, fmt.Errorf("transport: start DVPN tunnel from %q: %w", cfg.DVPNConfig, err)
		}
		b.tunnel = tunnel
	}

	proxyName, proxyAddr := cfg.proxySelection()
	b.proxyName, b.proxyAddr = proxyName, proxyAddr

	switch {
	case proxyAddr != "":
		// Tor / I2P / legacy SOCKS5. The socks5 dialer is the whole
		// story: if the proxy is unreachable, Dial errors. Nothing
		// here retries directly -- that is the fail-closed rule.
		d := &socks5.Dialer{ProxyAddr: proxyAddr}
		if b.tunnel != nil && !isLoopbackProxy(proxyAddr) {
			// Remote proxy: reach it through the DVPN tunnel so the
			// proxy connection itself does not cross clearnet from
			// this node's real address.
			d.DialFunc = b.tunnel.DialContext
			b.proxyViaTunnel = true
		}
		// Loopback proxy + DVPN: the proxy is the local Tor/I2P
		// daemon, connected to locally (loopback does not exist
		// inside the tunnel); peer traffic still exits via Tor/I2P.
		b.Dialer = d
	case b.tunnel != nil:
		// DVPN only: peer dials go through the tunnel's netstack.
		b.Dialer = tunnelDialer{tunnel: b.tunnel}
	default:
		// Direct clearnet, with a timeout (proxy.Direct equivalent).
		b.Dialer = directDialer{dialer: &net.Dialer{Timeout: directDialTimeout}}
	}

	b.Description = b.describe()
	return b, nil
}

func (b *Built) describe() string {
	cfg := b.Config
	var parts []string
	switch {
	case cfg.Tor:
		parts = append(parts, fmt.Sprintf("Tor via SOCKS5 proxy %s (external Tor daemon, fail-closed: no direct fallback)", cfg.TorProxy))
	case cfg.I2P:
		parts = append(parts, fmt.Sprintf("I2P via SOCKS5 proxy %s (external I2P router, fail-closed: no direct fallback)", cfg.I2PProxy))
	case cfg.SocksProxy != "":
		parts = append(parts, fmt.Sprintf("SOCKS5 proxy %s (fail-closed: no direct fallback)", cfg.SocksProxy))
	}
	if cfg.DVPN {
		dvpnPart := fmt.Sprintf("DVPN WireGuard tunnel (config %s", cfg.DVPNConfig)
		if b.tunnel != nil {
			if addrs := b.tunnel.Addresses(); len(addrs) > 0 {
				dvpnPart += ", tunnel addresses " + strings.Join(addrs, ", ")
			}
		}
		dvpnPart += ")"
		if b.proxyAddr != "" {
			if b.proxyViaTunnel {
				dvpnPart += "; proxy connection routed through the tunnel"
			} else {
				dvpnPart += "; local proxy connected to directly, peer traffic exits via the proxy network"
			}
		}
		parts = append(parts, dvpnPart)
	}
	if len(parts) == 0 {
		return "direct (clearnet, no proxy, no DVPN)"
	}
	desc := strings.Join(parts, " + ")
	if b.Only {
		desc += "; only-mode: inbound P2P listener disabled"
	}
	return desc
}

// Probe checks whether the configured proxy answers as a SOCKS5
// proxy, for the startup log. It returns a human-readable status and
// whether the proxy is reachable. For direct and DVPN-only transports
// there is no proxy to probe and it returns ("", true).
//
// A reachable proxy only proves something SOCKS5-speaking is
// listening; it does not prove Tor has bootstrapped circuits or that
// an I2P router has built tunnels. An unreachable proxy does not stop
// startup: dials fail closed until the proxy comes up, so starting
// Tor/I2P after the daemon still works.
func (b *Built) Probe() (status string, ok bool) {
	if b.proxyAddr == "" {
		return "", true
	}
	reachable := false
	if b.proxyViaTunnel && b.tunnel != nil {
		// Probe through the tunnel, the same path real dials take;
		// probing a remote proxy directly would leak a clearnet
		// connection to it.
		reachable = probeSOCKS5(b.tunnel.DialContext, b.proxyAddr)
	} else {
		reachable = socks5.Probe(b.proxyAddr, probeTimeout)
	}
	if reachable {
		return fmt.Sprintf("%s SOCKS5 proxy %s is reachable", b.proxyName, b.proxyAddr), true
	}
	return fmt.Sprintf("%s SOCKS5 proxy %s is NOT reachable", b.proxyName, b.proxyAddr), false
}

// probeSOCKS5 is socks5.Probe with a caller-supplied way to reach the
// proxy: connect, offer no-auth, check the proxy selects it. It does
// not open a CONNECT stream.
func probeSOCKS5(dial func(ctx context.Context, network, addr string) (net.Conn, error), proxyAddr string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	conn, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(probeTimeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return false
	}
	return sel[0] == 0x05 && sel[1] == 0x00
}

// Close releases the DVPN tunnel, if any. It is safe to call more
// than once and on a transport without a tunnel.
func (b *Built) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		if b.tunnel != nil {
			b.closeErr = b.tunnel.Close()
		}
	})
	return b.closeErr
}

// isLoopbackProxy reports whether the proxy host is loopback (or the
// unspecified address, which connects locally, or the name
// "localhost"). Any other hostname is treated as remote without
// resolving it: a local DNS lookup here would leak the proxy's name
// and could be answered differently at dial time.
func isLoopbackProxy(proxyAddr string) bool {
	host, _, err := net.SplitHostPort(proxyAddr)
	if err != nil {
		return false
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// tunnelDialer adapts a DVPN tunnel to proxy.Dialer (and
// proxy.ContextDialer).
type tunnelDialer struct {
	tunnel *dvpn.Tunnel
}

func (d tunnelDialer) Dial(network, addr string) (net.Conn, error) {
	return d.tunnel.Dial(network, addr)
}

func (d tunnelDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.tunnel.DialContext(ctx, network, addr)
}

// directDialer is the clearnet dialer: net.Dialer with a timeout,
// equivalent to proxy.Direct.
type directDialer struct {
	dialer *net.Dialer
}

func (d directDialer) Dial(network, addr string) (net.Conn, error) {
	return d.dialer.Dial(network, addr)
}

func (d directDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, addr)
}

// HasTunnel reports whether a DVPN tunnel is running.
func (b *Built) HasTunnel() bool {
	return b != nil && b.tunnel != nil
}

// TunnelAddresses returns the DVPN tunnel IP addresses, if any.
func (b *Built) TunnelAddresses() []string {
	if !b.HasTunnel() {
		return nil
	}
	return b.tunnel.Addresses()
}

// TunnelListen opens a TCP listener inside the DVPN tunnel on the
// first tunnel address and the given port, so DVPN peers can connect
// to this node at <tunnel-ip>:<port> without any clearnet exposure.
// It returns the listener and the tunnel address it bound.
func (b *Built) TunnelListen(port int) (net.Listener, string, error) {
	if !b.HasTunnel() {
		return nil, "", fmt.Errorf("transport: no DVPN tunnel running")
	}
	addrs := b.tunnel.Addresses()
	if len(addrs) == 0 {
		return nil, "", fmt.Errorf("transport: DVPN tunnel has no addresses")
	}
	addr := net.JoinHostPort(addrs[0], strconv.Itoa(port))
	l, err := b.tunnel.Listen("tcp", addr)
	if err != nil {
		return nil, "", fmt.Errorf("transport: listen inside DVPN tunnel on %s: %w", addr, err)
	}
	return l, addr, nil
}
