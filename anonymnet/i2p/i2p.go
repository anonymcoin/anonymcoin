// Package i2p dials TCP connections through a locally running I2P
// router, either via its SOCKS5 proxy (default 127.0.0.1:4447, the
// i2ptunnel SOCKS proxy of the Java I2P router) or by probing its SAM
// bridge (default 127.0.0.1:7656).
//
// Honest scope: this package does NOT embed I2P. It contains no I2P
// router, tunnel, leaseSet, or garlic-routing code. Dial is a thin
// wrapper around anonymnet/socks5 and assumes an external I2P router
// (Java I2P or i2pd) is running and provides all anonymity
// properties. The SAM support is limited to the HELLO handshake
// (SAMHello / SAMAvailable) as an availability probe; creating SAM
// sessions and streams is not implemented. If no router is
// listening, Dial fails; nothing here silently falls back to a
// direct connection.
package i2p

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/deroproject/derosuite/anonymnet/socks5"
)

// DefaultSOCKSAddr is the default SOCKS5 proxy address of the Java
// I2P router's i2ptunnel.
const DefaultSOCKSAddr = "127.0.0.1:4447"

// DefaultSAMAddr is the default SAM bridge address of an I2P router.
const DefaultSAMAddr = "127.0.0.1:7656"

// Config configures dialing through I2P.
type Config struct {
	// SOCKSAddr is the I2P router's SOCKS5 proxy address.
	// Empty means DefaultSOCKSAddr.
	SOCKSAddr string
	// SAMAddr is the I2P router's SAM bridge address.
	// Empty means DefaultSAMAddr.
	SAMAddr string
	// Timeout bounds the proxy connection and SOCKS5 handshake.
	// I2P tunnel building happens inside the CONNECT and can be
	// slow; zero uses the socks5 default (30s).
	Timeout time.Duration
}

// DefaultConfig returns a Config using the default I2P addresses.
func DefaultConfig() Config {
	return Config{SOCKSAddr: DefaultSOCKSAddr, SAMAddr: DefaultSAMAddr}
}

func (c Config) socksAddr() string {
	if c.SOCKSAddr == "" {
		return DefaultSOCKSAddr
	}
	return c.SOCKSAddr
}

func (c Config) samAddr() string {
	if c.SAMAddr == "" {
		return DefaultSAMAddr
	}
	return c.SAMAddr
}

// Dial connects to addr (host:port) through the I2P SOCKS5 proxy.
// The host may be a .i2p name, a .b32.i2p address, or (if the
// router's SOCKS proxy is configured with an outproxy) a clearnet
// address. Name resolution happens inside the router, never locally.
func (c Config) Dial(network, addr string) (net.Conn, error) {
	d := &socks5.Dialer{ProxyAddr: c.socksAddr(), Timeout: c.Timeout}
	return d.Dial(network, addr)
}

// DialContext is Dial with a context.
func (c Config) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &socks5.Dialer{ProxyAddr: c.socksAddr(), Timeout: c.Timeout}
	return d.DialContext(ctx, network, addr)
}

// IsAvailable probes whether a SOCKS5 proxy answers at the
// configured SOCKS address. It only proves something SOCKS5-speaking
// is listening; it does not prove it is I2P, nor that the router has
// built tunnels.
func (c Config) IsAvailable() bool {
	return socks5.Probe(c.socksAddr(), 3*time.Second)
}

// Dial connects to addr through the default I2P SOCKS5 proxy.
func Dial(network, addr string) (net.Conn, error) {
	return DefaultConfig().Dial(network, addr)
}

// IsAvailable probes the default I2P SOCKS5 proxy address.
func IsAvailable() bool {
	return DefaultConfig().IsAvailable()
}

// SAMHello performs the SAM bridge HELLO handshake against the
// configured SAM address and returns the router's reply line, e.g.
// "HELLO REPLY RESULT=OK VERSION=3.1". This is an availability probe
// only; it does not create a session or stream.
func (c Config) SAMHello() (string, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := net.DialTimeout("tcp", c.samAddr(), timeout)
	if err != nil {
		return "", fmt.Errorf("i2p: connect to SAM bridge %s: %w", c.samAddr(), err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("HELLO VERSION MIN=3.0 MAX=3.0\n")); err != nil {
		return "", fmt.Errorf("i2p: SAM HELLO write: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("i2p: SAM HELLO read: %w", err)
	}
	line = strings.TrimSpace(line)
	if !strings.Contains(line, "RESULT=OK") {
		return line, fmt.Errorf("i2p: SAM HELLO not accepted: %q", line)
	}
	return line, nil
}

// SAMAvailable reports whether the SAM bridge answers the HELLO
// handshake.
func (c Config) SAMAvailable() bool {
	_, err := c.SAMHello()
	return err == nil
}

// IsI2PAddress reports whether host (with or without a port) is an
// I2P address (.i2p or .b32.i2p).
func IsI2PAddress(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.HasSuffix(strings.ToLower(host), ".i2p")
}
