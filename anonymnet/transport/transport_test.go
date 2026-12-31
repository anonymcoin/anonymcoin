package transport

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFromArgumentsDefaultsAndImplications(t *testing.T) {
	tests := []struct {
		name string
		args map[string]interface{}
		want Config
	}{
		{"nil map is direct", nil, Config{}},
		{"empty map is direct", map[string]interface{}{}, Config{}},
		{"nil values tolerated", map[string]interface{}{"--tor": nil, "--tor-proxy": nil, "--dvpn-config": nil}, Config{}},
		{"tor gets default proxy", map[string]interface{}{"--tor": true},
			Config{Tor: true, TorProxy: DefaultTorProxy}},
		{"tor-proxy implies tor", map[string]interface{}{"--tor-proxy": "127.0.0.1:9150"},
			Config{Tor: true, TorProxy: "127.0.0.1:9150"}},
		{"tor-only implies tor", map[string]interface{}{"--tor-only": true},
			Config{Tor: true, TorOnly: true, TorProxy: DefaultTorProxy}},
		{"i2p gets default proxy", map[string]interface{}{"--i2p": true},
			Config{I2P: true, I2PProxy: DefaultI2PProxy}},
		{"i2p-proxy implies i2p", map[string]interface{}{"--i2p-proxy": "127.0.0.1:4448"},
			Config{I2P: true, I2PProxy: "127.0.0.1:4448"}},
		{"i2p-only implies i2p", map[string]interface{}{"--i2p-only": true},
			Config{I2P: true, I2POnly: true, I2PProxy: DefaultI2PProxy}},
		{"legacy socks proxy", map[string]interface{}{"--socks-proxy": "127.0.0.1:1080"},
			Config{SocksProxy: "127.0.0.1:1080"}},
		{"dvpn-config implies dvpn", map[string]interface{}{"--dvpn-config": "/etc/anonymcoin/wg.conf"},
			Config{DVPN: true, DVPNConfig: "/etc/anonymcoin/wg.conf"}},
		{"tor plus dvpn is allowed", map[string]interface{}{"--tor": true, "--dvpn-config": "wg.conf"},
			Config{Tor: true, TorProxy: DefaultTorProxy, DVPN: true, DVPNConfig: "wg.conf"}},
		{"socks plus dvpn is allowed", map[string]interface{}{"--socks-proxy": "10.0.0.1:1080", "--dvpn": true, "--dvpn-config": "wg.conf"},
			Config{SocksProxy: "10.0.0.1:1080", DVPN: true, DVPNConfig: "wg.conf"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FromArguments(tc.args)
			if err != nil {
				t.Fatalf("FromArguments(%v) error: %v", tc.args, err)
			}
			if got != tc.want {
				t.Fatalf("FromArguments(%v) = %+v, want %+v", tc.args, got, tc.want)
			}
		})
	}
}

func TestFromArgumentsConflictsAndBadValues(t *testing.T) {
	tests := []struct {
		name string
		args map[string]interface{}
	}{
		{"tor and i2p together", map[string]interface{}{"--tor": true, "--i2p": true}},
		{"tor-only and i2p", map[string]interface{}{"--tor-only": true, "--i2p": true}},
		{"tor proxy and i2p proxy", map[string]interface{}{"--tor-proxy": "127.0.0.1:9050", "--i2p-proxy": "127.0.0.1:4447"}},
		{"socks proxy with tor", map[string]interface{}{"--socks-proxy": "127.0.0.1:1080", "--tor": true}},
		{"socks proxy with i2p-only", map[string]interface{}{"--socks-proxy": "127.0.0.1:1080", "--i2p-only": true}},
		{"dvpn without config", map[string]interface{}{"--dvpn": true}},
		{"tor proxy not host port", map[string]interface{}{"--tor-proxy": "127.0.0.1"}},
		{"tor proxy bad port", map[string]interface{}{"--tor-proxy": "127.0.0.1:99999"}},
		{"tor proxy port zero", map[string]interface{}{"--tor-proxy": "127.0.0.1:0"}},
		{"tor proxy with scheme", map[string]interface{}{"--tor-proxy": "socks5://127.0.0.1:9050"}},
		{"socks proxy with credentials", map[string]interface{}{"--socks-proxy": "user:pass@127.0.0.1:1080"}},
		{"empty tor proxy value", map[string]interface{}{"--tor-proxy": ""}},
		{"empty dvpn config value", map[string]interface{}{"--dvpn-config": "  "}},
		{"bool flag wrong type", map[string]interface{}{"--tor": "yes"}},
		{"value flag wrong type", map[string]interface{}{"--i2p-proxy": 4447}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := FromArguments(tc.args); err == nil {
				t.Fatalf("FromArguments(%v) succeeded, want error", tc.args)
			}
		})
	}
}

func TestBuildRejectsDVPNWithoutConfig(t *testing.T) {
	if _, err := (Config{DVPN: true}).Build(); err == nil {
		t.Fatal("Build with DVPN and no config succeeded, want error")
	}
	if _, err := (Config{Tor: true, I2P: true}).Build(); err == nil {
		t.Fatal("Build with Tor+I2P succeeded, want error")
	}
}

// deadAddr returns a loopback address where nothing is listening.
func deadAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// TestFailClosedDeadProxy is the core privacy guarantee: with Tor
// configured but the proxy down, dialing a reachable target must fail
// and the target must receive NO connection. A direct fallback would
// connect successfully and expose the node's real address.
func TestFailClosedDeadProxy(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	for _, cfg := range []Config{
		{Tor: true, TorProxy: deadAddr(t)},
		{I2P: true, I2PProxy: deadAddr(t)},
		{SocksProxy: deadAddr(t)},
	} {
		built, err := cfg.Build()
		if err != nil {
			t.Fatalf("Build(%+v): %v", cfg, err)
		}
		conn, err := built.Dialer.Dial("tcp", target.Addr().String())
		if err == nil {
			conn.Close()
			t.Fatalf("Dial via dead proxy (%+v) succeeded; fail-closed violated", cfg)
		}
		if status, ok := built.Probe(); ok || !strings.Contains(status, "NOT reachable") {
			t.Fatalf("Probe(%+v) = %q, %v; want NOT reachable, false", cfg, status, ok)
		}
		_ = built.Close()
	}

	select {
	case conn := <-accepted:
		conn.Close()
		t.Fatal("target received a direct connection despite dead proxy; fail-closed violated")
	case <-time.After(300 * time.Millisecond):
		// No connection arrived: dials failed closed. Good.
	}
}

// fakeSOCKS5 starts a minimal SOCKS5 server that records the CONNECT
// target, replies success, then echoes whatever the client sends.
func fakeSOCKS5(t *testing.T) (addr string, targets chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	targets = make(chan string, 4)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go handleFakeSOCKS5(conn, targets)
		}
	}()
	return l.Addr().String(), targets
}

func handleFakeSOCKS5(conn net.Conn, targets chan<- string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	// Greeting: VER, NMETHODS, METHODS...
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 0x05 {
		return
	}
	if _, err := io.ReadFull(conn, make([]byte, int(head[1]))); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil { // no auth
		return
	}
	// CONNECT request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT.
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // domain
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = string(b)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return
	}
	targets <- net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(portBytes)))
	// Success reply with a dummy bound address, then echo.
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_, _ = io.Copy(conn, conn)
}

func TestDialThroughFakeSOCKS5(t *testing.T) {
	proxyAddr, targets := fakeSOCKS5(t)
	built, err := Config{Tor: true, TorOnly: true, TorProxy: proxyAddr}.Build()
	if err != nil {
		t.Fatal(err)
	}
	defer built.Close()
	if !built.Only {
		t.Fatal("TorOnly build: Only = false, want true")
	}
	if status, ok := built.Probe(); !ok {
		t.Fatalf("Probe against fake proxy = %q, %v; want reachable, true", status, ok)
	}

	// The .onion name must reach the proxy unresolved (domain ATYP);
	// local resolution would fail or leak.
	const onion = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:31202"
	conn, err := built.Dialer.Dial("tcp", onion)
	if err != nil {
		t.Fatalf("Dial through fake SOCKS5: %v", err)
	}
	defer conn.Close()
	select {
	case got := <-targets:
		if got != onion {
			t.Fatalf("proxy recorded CONNECT target %q, want %q", got, onion)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake proxy recorded no CONNECT target")
	}

	// Data flows through the tunnel to the echo handler.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want %q", buf, "ping")
	}
}

func TestDirectBuildAndProbe(t *testing.T) {
	built, err := Config{}.Build()
	if err != nil {
		t.Fatal(err)
	}
	defer built.Close()
	if built.Only {
		t.Fatal("direct build: Only = true, want false")
	}
	if status, ok := built.Probe(); status != "" || !ok {
		t.Fatalf("direct Probe = %q, %v; want \"\", true", status, ok)
	}
	if !strings.Contains(built.Description, "direct") {
		t.Fatalf("direct Description = %q", built.Description)
	}

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		if conn, err := target.Accept(); err == nil {
			conn.Close()
		}
	}()
	conn, err := built.Dialer.Dial("tcp", target.Addr().String())
	if err != nil {
		t.Fatalf("direct dial: %v", err)
	}
	conn.Close()
}

func TestIsLoopbackProxy(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:9050":         true,
		"127.5.0.1:9050":         true,
		"[::1]:9050":             true,
		"localhost:9050":         true,
		"LOCALHOST.:9050":        true,
		"0.0.0.0:9050":           true,
		"192.168.1.1:9050":       false,
		"10.8.0.1:9050":          false,
		"proxy.example.com:9050": false,
	} {
		if got := isLoopbackProxy(addr); got != want {
			t.Errorf("isLoopbackProxy(%q) = %v, want %v", addr, got, want)
		}
	}
}
