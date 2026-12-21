package socks5

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// fakeSOCKS5 is an in-process SOCKS5 server for tests. If user is
// non-empty it demands RFC 1929 auth with exactly user/pass. On
// CONNECT it dials the requested target and relays bytes both ways.
type fakeSOCKS5 struct {
	ln     net.Listener
	user   string
	pass   string
	reject bool // reply to CONNECT with "connection refused"
}

func startFake(t *testing.T, user, pass string, reject bool) *fakeSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSOCKS5{ln: ln, user: user, pass: pass, reject: reject}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handle(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeSOCKS5) addr() string { return f.ln.Addr().String() }

func (f *fakeSOCKS5) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if f.user != "" {
		c.Write([]byte{5, 0x02})
		var ah [2]byte
		if _, err := io.ReadFull(c, ah[:]); err != nil {
			return
		}
		ub := make([]byte, int(ah[1]))
		io.ReadFull(c, ub)
		var pl [1]byte
		io.ReadFull(c, pl[:])
		pb := make([]byte, int(pl[0]))
		io.ReadFull(c, pb)
		if string(ub) != f.user || string(pb) != f.pass {
			c.Write([]byte{1, 0x01})
			return
		}
		c.Write([]byte{1, 0x00})
	} else {
		c.Write([]byte{5, 0x00})
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	case 0x03:
		var l [1]byte
		io.ReadFull(c, l[:])
		b := make([]byte, int(l[0]))
		io.ReadFull(c, b)
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	default:
		return
	}
	var pb [2]byte
	io.ReadFull(c, pb[:])
	port := int(pb[0])<<8 | int(pb[1])
	if f.reject {
		c.Write([]byte{5, 0x05, 0, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		c.Write([]byte{5, 0x05, 0, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	c.Write([]byte{5, 0x00, 0, 0x01, 127, 0, 0, 1, 0, 0})
	_ = c.SetDeadline(time.Time{})
	go io.Copy(target, c)
	io.Copy(c, target)
}

func startEcho(t *testing.T) string {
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
				io.Copy(c, c)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func roundtrip(t *testing.T, conn net.Conn) {
	t.Helper()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("ping through socks5")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo mismatch: %q != %q", buf, msg)
	}
}

func TestDialNoAuthIP(t *testing.T) {
	echo := startEcho(t)
	proxy := startFake(t, "", "", false)
	conn, err := Dial(proxy.addr(), "tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	roundtrip(t, conn)
}

func TestDialNoAuthDomain(t *testing.T) {
	echo := startEcho(t)
	_, port, _ := net.SplitHostPort(echo)
	proxy := startFake(t, "", "", false)
	conn, err := Dial(proxy.addr(), "tcp", net.JoinHostPort("localhost", port))
	if err != nil {
		t.Fatal(err)
	}
	roundtrip(t, conn)
}

func TestDialUserPass(t *testing.T) {
	echo := startEcho(t)
	proxy := startFake(t, "alice", "secret", false)
	d := &Dialer{ProxyAddr: proxy.addr(), Username: "alice", Password: "secret"}
	conn, err := d.Dial("tcp", echo)
	if err != nil {
		t.Fatal(err)
	}
	roundtrip(t, conn)
}

func TestDialWrongPassword(t *testing.T) {
	echo := startEcho(t)
	proxy := startFake(t, "alice", "secret", false)
	d := &Dialer{ProxyAddr: proxy.addr(), Username: "alice", Password: "wrong"}
	if _, err := d.Dial("tcp", echo); err == nil {
		t.Fatal("expected auth failure, got nil error")
	}
}

func TestDialConnectRejected(t *testing.T) {
	echo := startEcho(t)
	proxy := startFake(t, "", "", true)
	_, err := Dial(proxy.addr(), "tcp", echo)
	if err == nil {
		t.Fatal("expected CONNECT failure, got nil error")
	}
	if got := fmt.Sprint(err); got == "" {
		t.Fatal("empty error")
	}
}

func TestDialUnsupportedNetwork(t *testing.T) {
	if _, err := Dial("127.0.0.1:9050", "udp", "127.0.0.1:53"); err == nil {
		t.Fatal("expected error for udp network")
	}
}

func TestProbe(t *testing.T) {
	proxy := startFake(t, "", "", false)
	if !Probe(proxy.addr(), 2*time.Second) {
		t.Fatal("Probe returned false for live fake proxy")
	}
	// Nothing listening on this port (just closed).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	if Probe(dead, 500*time.Millisecond) {
		t.Fatal("Probe returned true for dead address")
	}
}
