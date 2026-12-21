// Package tor dials TCP connections through a locally running Tor
// daemon's SOCKS5 proxy (default 127.0.0.1:9050).
//
// Honest scope: this package does NOT embed Tor. It contains no Tor
// client, relay, directory, or circuit code. It is a thin wrapper
// around anonymnet/socks5 that assumes the user runs an external Tor
// daemon (the "tor" binary, Tor Browser's daemon on port 9150, etc.)
// and that daemon provides all anonymity properties. If no daemon is
// listening, Dial fails and IsAvailable reports false; nothing here
// silently falls back to a direct connection.
package tor

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/deroproject/derosuite/anonymnet/socks5"
)

// DefaultProxyAddr is the default SOCKS5 listen address of a Tor
// daemon started with default configuration.
const DefaultProxyAddr = "127.0.0.1:9050"

// Config configures dialing through Tor.
type Config struct {
	// ProxyAddr is the Tor daemon's SOCKS5 address.
	// Empty means DefaultProxyAddr.
	ProxyAddr string
	// Username and Password are passed to the SOCKS5 proxy. Tor
	// treats distinct username/password pairs as distinct stream
	// isolation identities (separate circuits). Empty means no
	// authentication and no explicit isolation identity.
	Username string
	Password string
	// Timeout bounds the proxy connection and SOCKS5 handshake.
	// Note Tor circuit building happens inside the CONNECT, so a
	// short timeout will cause spurious failures; zero uses the
	// socks5 default (30s).
	Timeout time.Duration
}

// DefaultConfig returns a Config using the default Tor SOCKS5 proxy.
func DefaultConfig() Config {
	return Config{ProxyAddr: DefaultProxyAddr}
}

func (c Config) proxyAddr() string {
	if c.ProxyAddr == "" {
		return DefaultProxyAddr
	}
	return c.ProxyAddr
}

func (c Config) dialer() *socks5.Dialer {
	return &socks5.Dialer{
		ProxyAddr: c.proxyAddr(),
		Username:  c.Username,
		Password:  c.Password,
		Timeout:   c.Timeout,
	}
}

// Dial connects to addr (host:port) through Tor. The host may be a
// clearnet domain, an IP address, or a .onion address; name
// resolution happens inside Tor, never locally.
func (c Config) Dial(network, addr string) (net.Conn, error) {
	return c.dialer().Dial(network, addr)
}

// DialContext is Dial with a context.
func (c Config) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return c.dialer().DialContext(ctx, network, addr)
}

// IsAvailable probes whether a SOCKS5 proxy answers at the
// configured address. It only proves something SOCKS5-speaking is
// listening; it does not prove it is Tor, nor that Tor has finished
// bootstrapping circuits.
func (c Config) IsAvailable() bool {
	return socks5.Probe(c.proxyAddr(), 3*time.Second)
}

// Dial connects to addr through the default Tor proxy (127.0.0.1:9050).
func Dial(network, addr string) (net.Conn, error) {
	return DefaultConfig().Dial(network, addr)
}

// IsAvailable probes the default Tor proxy address.
func IsAvailable() bool {
	return DefaultConfig().IsAvailable()
}

// IsOnionAddress reports whether host (with or without a port) is a
// .onion address.
func IsOnionAddress(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.HasSuffix(strings.ToLower(host), ".onion")
}
