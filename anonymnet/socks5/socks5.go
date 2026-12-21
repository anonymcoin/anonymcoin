// Package socks5 is a minimal SOCKS5 client dialer (RFC 1928) with
// optional username/password authentication (RFC 1929).
//
// It implements only the CONNECT command over TCP, which is what the
// tor and i2p packages in anonymnet need to reach a local Tor or I2P
// SOCKS proxy. It does not implement BIND, UDP ASSOCIATE, GSS-API
// authentication, or a SOCKS5 server.
package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const (
	version5       = 0x05
	authNone       = 0x00
	authUserPass   = 0x02
	authNoAccept   = 0xFF
	cmdConnect     = 0x01
	atypIPv4       = 0x01
	atypDomain     = 0x03
	atypIPv6       = 0x04
	authVersion    = 0x01
	defaultTimeout = 30 * time.Second
)

// Dialer dials TCP connections through a SOCKS5 proxy.
type Dialer struct {
	// ProxyAddr is the host:port of the SOCKS5 proxy, e.g. "127.0.0.1:9050".
	ProxyAddr string
	// Username and Password enable RFC 1929 authentication when
	// Username is non-empty. Tor uses these fields for stream
	// isolation; any distinct pair gives a distinct circuit.
	Username string
	Password string
	// Timeout bounds connecting to the proxy and the SOCKS5
	// handshake. Zero means a 30 second default; negative means
	// no deadline.
	Timeout time.Duration
	// DialFunc, if set, is used to connect to the proxy itself.
	// It defaults to net.Dialer.DialContext.
	DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *Dialer) timeout() time.Duration {
	if d.Timeout == 0 {
		return defaultTimeout
	}
	return d.Timeout
}

// Dial connects to addr (host:port) through the proxy. network must
// be "tcp", "tcp4" or "tcp6"; the host may be a domain name (resolved
// by the proxy, which is required for .onion and .i2p names), an IPv4
// address or an IPv6 address.
func (d *Dialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext is Dial with a context for connecting to the proxy and
// for the handshake deadline.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("socks5: unsupported network %q (only tcp)", network)
	}
	if d.ProxyAddr == "" {
		return nil, errors.New("socks5: empty ProxyAddr")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("socks5: bad target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("socks5: bad target port %q", portStr)
	}

	dialFunc := d.DialFunc
	if dialFunc == nil {
		nd := &net.Dialer{}
		dialFunc = nd.DialContext
	}
	conn, err := dialFunc(ctx, "tcp", d.ProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: connect to proxy %s: %w", d.ProxyAddr, err)
	}
	if to := d.timeout(); to > 0 {
		_ = conn.SetDeadline(time.Now().Add(to))
	}
	if err := d.handshake(conn, host, port); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (d *Dialer) handshake(conn net.Conn, host string, port int) error {
	// Greeting: VER, NMETHODS, METHODS.
	methods := []byte{authNone}
	if d.Username != "" {
		methods = []byte{authNone, authUserPass}
	}
	greeting := append([]byte{version5, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5: send greeting: %w", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return fmt.Errorf("socks5: read method selection: %w", err)
	}
	if sel[0] != version5 {
		return fmt.Errorf("socks5: proxy replied with version %d, want 5", sel[0])
	}
	switch sel[1] {
	case authNone:
		// No authentication.
	case authUserPass:
		if d.Username == "" {
			return errors.New("socks5: proxy demands username/password but none configured")
		}
		if err := d.userPassAuth(conn); err != nil {
			return err
		}
	case authNoAccept:
		return errors.New("socks5: proxy accepted none of the offered auth methods")
	default:
		return fmt.Errorf("socks5: proxy selected unsupported auth method %#x", sel[1])
	}

	// CONNECT request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT.
	req := []byte{version5, cmdConnect, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, atypIPv4)
			req = append(req, ip4...)
		} else {
			req = append(req, atypIPv6)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fmt.Errorf("socks5: bad target host %q", host)
		}
		req = append(req, atypDomain, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: send CONNECT: %w", err)
	}

	// Reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT.
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("socks5: read CONNECT reply: %w", err)
	}
	if head[0] != version5 {
		return fmt.Errorf("socks5: reply version %d, want 5", head[0])
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5: CONNECT to %s:%d failed: %s", host, port, replyString(head[1]))
	}
	var addrLen int
	switch head[3] {
	case atypIPv4:
		addrLen = 4
	case atypIPv6:
		addrLen = 16
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fmt.Errorf("socks5: read bound address: %w", err)
		}
		addrLen = int(l[0])
	default:
		return fmt.Errorf("socks5: reply has unknown address type %#x", head[3])
	}
	// Bound address + 2-byte bound port; contents are not needed.
	if _, err := io.ReadFull(conn, make([]byte, addrLen+2)); err != nil {
		return fmt.Errorf("socks5: read bound address: %w", err)
	}
	return nil
}

func (d *Dialer) userPassAuth(conn net.Conn) error {
	if len(d.Username) > 255 || len(d.Password) > 255 {
		return errors.New("socks5: username/password longer than 255 bytes")
	}
	buf := []byte{authVersion, byte(len(d.Username))}
	buf = append(buf, d.Username...)
	buf = append(buf, byte(len(d.Password)))
	buf = append(buf, d.Password...)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("socks5: send credentials: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5: read auth reply: %w", err)
	}
	if resp[1] != 0x00 {
		return errors.New("socks5: username/password authentication failed")
	}
	return nil
}

func replyString(rep byte) string {
	switch rep {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("unknown reply code %#x", rep)
	}
}

// Dial is a convenience wrapper: dial addr through the SOCKS5 proxy
// at proxyAddr with no authentication.
func Dial(proxyAddr, network, addr string) (net.Conn, error) {
	d := &Dialer{ProxyAddr: proxyAddr}
	return d.Dial(network, addr)
}

// Probe reports whether a SOCKS5 proxy answers at proxyAddr: it
// connects, offers no-auth, and checks the proxy selects it. It does
// not open a CONNECT stream, so a true result means "a SOCKS5 proxy
// is listening", not "the anonymity network behind it is ready".
func Probe(proxyAddr string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{version5, 1, authNone}); err != nil {
		return false
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return false
	}
	return sel[0] == version5 && sel[1] == authNone
}
