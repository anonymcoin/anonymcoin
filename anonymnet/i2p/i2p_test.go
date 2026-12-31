package i2p

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
)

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

// fakeSAM answers the HELLO handshake like a real SAM bridge.
func fakeSAM(t *testing.T) string {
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
				line, err := bufio.NewReader(c).ReadString('\n')
				if err == nil && strings.HasPrefix(line, "HELLO VERSION") {
					c.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.1\n"))
				}
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestIsAvailable(t *testing.T) {
	if !(Config{SOCKSAddr: greetingOnlyProxy(t)}).IsAvailable() {
		t.Fatal("IsAvailable false against live greeting proxy")
	}
	if (Config{SOCKSAddr: deadAddr(t)}).IsAvailable() {
		t.Fatal("IsAvailable true against dead address")
	}
}

func TestDialFailsWithoutRouter(t *testing.T) {
	cfg := Config{SOCKSAddr: deadAddr(t)}
	if _, err := cfg.Dial("tcp", "example.i2p:80"); err == nil {
		t.Fatal("Dial succeeded with no I2P router; must not fall back to direct")
	}
}

func TestSAMHello(t *testing.T) {
	cfg := Config{SAMAddr: fakeSAM(t)}
	reply, err := cfg.SAMHello()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reply, "RESULT=OK") {
		t.Fatalf("unexpected SAM reply %q", reply)
	}
	if !cfg.SAMAvailable() {
		t.Fatal("SAMAvailable false against fake SAM")
	}
	if (Config{SAMAddr: deadAddr(t)}).SAMAvailable() {
		t.Fatal("SAMAvailable true against dead address")
	}
}

func TestDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.SOCKSAddr != "127.0.0.1:4447" || cfg.SAMAddr != "127.0.0.1:7656" {
		t.Fatalf("defaults = %+v", cfg)
	}
}

func TestIsI2PAddress(t *testing.T) {
	cases := map[string]bool{
		"example.i2p":     true,
		"example.i2p:80":  true,
		"abcd.b32.i2p":    true,
		"example.com":     false,
		"example.com:443": false,
	}
	for host, want := range cases {
		if got := IsI2PAddress(host); got != want {
			t.Errorf("IsI2PAddress(%q) = %v, want %v", host, got, want)
		}
	}
}
