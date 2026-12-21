package tor

import (
	"io"
	"net"
	"testing"
)

// greetingOnlyProxy answers the SOCKS5 greeting with no-auth and
// then closes; enough for IsAvailable probing.
func greetingOnlyProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 3)
				if _, err := io.ReadFull(c, buf); err == nil {
					c.Write([]byte{5, 0})
				}
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func deadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestIsAvailable(t *testing.T) {
	if !(Config{ProxyAddr: greetingOnlyProxy(t)}).IsAvailable() {
		t.Fatal("IsAvailable false against live greeting proxy")
	}
	if (Config{ProxyAddr: deadAddr(t)}).IsAvailable() {
		t.Fatal("IsAvailable true against dead address")
	}
}

func TestDialFailsWithoutDaemon(t *testing.T) {
	cfg := Config{ProxyAddr: deadAddr(t)}
	if _, err := cfg.Dial("tcp", "example.com:80"); err == nil {
		t.Fatal("Dial succeeded with no Tor daemon; must not fall back to direct")
	}
}

func TestDefaults(t *testing.T) {
	if DefaultConfig().ProxyAddr != "127.0.0.1:9050" {
		t.Fatalf("default proxy = %q", DefaultConfig().ProxyAddr)
	}
	if (Config{}).proxyAddr() != DefaultProxyAddr {
		t.Fatal("empty Config must default to DefaultProxyAddr")
	}
}

func TestIsOnionAddress(t *testing.T) {
	cases := map[string]bool{
		"abcdefghijklmnop.onion":      true,
		"abcdefghijklmnop.onion:8333": true,
		"EXAMPLE.ONION":               true,
		"example.com":                 false,
		"example.com:443":             false,
		"notonion":                    false,
	}
	for host, want := range cases {
		if got := IsOnionAddress(host); got != want {
			t.Errorf("IsOnionAddress(%q) = %v, want %v", host, got, want)
		}
	}
}
