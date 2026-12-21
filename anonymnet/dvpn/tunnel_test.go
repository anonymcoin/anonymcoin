package dvpn

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseConfigRoundtrip(t *testing.T) {
	_, client, err := PairConfigs("vpn.example.com:51820", 51820, "10.8.0.1/24", "10.8.0.2/32")
	if err != nil {
		t.Fatal(err)
	}
	client.Interface.DNS = []string{"1.1.1.1", "9.9.9.9"}
	client.Interface.MTU = 1280
	client.Interface.ListenPort = 51821

	text, err := client.Render()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseConfig(text)
	if err != nil {
		t.Fatalf("ParseConfig(Render): %v\n%s", err, text)
	}
	if parsed.Interface.PrivateKey != client.Interface.PrivateKey ||
		!reflect.DeepEqual(parsed.Interface.Address, client.Interface.Address) ||
		parsed.Interface.ListenPort != client.Interface.ListenPort ||
		!reflect.DeepEqual(parsed.Interface.DNS, client.Interface.DNS) ||
		parsed.Interface.MTU != client.Interface.MTU {
		t.Fatalf("interface roundtrip mismatch:\n got %+v\nwant %+v", parsed.Interface, client.Interface)
	}
	if len(parsed.Peers) != 1 {
		t.Fatalf("parsed %d peers, want 1", len(parsed.Peers))
	}
	got, want := parsed.Peers[0], client.Peers[0]
	if got.PublicKey != want.PublicKey ||
		got.PresharedKey == nil || *got.PresharedKey != *want.PresharedKey ||
		got.Endpoint != want.Endpoint ||
		!reflect.DeepEqual(got.AllowedIPs, want.AllowedIPs) ||
		got.PersistentKeepalive != want.PersistentKeepalive {
		t.Fatalf("peer roundtrip mismatch:\n got %+v\nwant %+v", got, want)
	}
	rerendered, err := parsed.Render()
	if err != nil {
		t.Fatal(err)
	}
	if rerendered != text {
		t.Fatalf("Render(ParseConfig(Render)) != Render:\n%s\n---\n%s", rerendered, text)
	}
}

func TestParseConfigCommentsAndWGQuickKeys(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf(`
# a comment
[Interface]
PrivateKey = %s ; trailing comment
Address = 10.8.0.2/32, fd00::2/128
DNS = 1.1.1.1
Table = off
PostUp = echo should-never-run

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0
Endpoint = 127.0.0.1:51820
PersistentKeepalive = off
`, priv, pub)
	cfg, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Interface.Address) != 2 || len(cfg.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("list accumulation failed: %+v", cfg)
	}
	if cfg.Peers[0].PersistentKeepalive != 0 {
		t.Fatalf("keepalive off = %d, want 0", cfg.Peers[0].PersistentKeepalive)
	}
}

func TestParseConfigErrors(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	good := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.1/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.2/32\n", priv, pub)
	if _, err := ParseConfig(good); err != nil {
		t.Fatalf("good config rejected: %v", err)
	}
	bad := map[string]string{
		"empty":           "",
		"no peer":         fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.1/32\n", priv),
		"bad key":         strings.Replace(good, priv.String(), "not-a-key", 1),
		"unknown key":     strings.Replace(good, "Address =", "Bogus = 1\nAddress =", 1),
		"unknown section": strings.Replace(good, "[Peer]", "[Bogus]", 1),
		"bad address":     strings.Replace(good, "10.0.0.1/32", "999.0.0.1/32", 1),
		"bad allowed ips": strings.Replace(good, "10.0.0.2/32", "10.0.0.2", 1),
		"bad listen port": strings.Replace(good, "Address =", "ListenPort = 99999\nAddress =", 1),
		"key before sect": "PrivateKey = " + priv.String() + "\n" + good,
		"missing equals":  strings.Replace(good, "Address = 10.0.0.1/32", "Address 10.0.0.1/32", 1),
		"duplicate iface": good + "\n[Interface]\n",
		"bad endpoint":    strings.Replace(good, "AllowedIPs =", "Endpoint = no-port-here\nAllowedIPs =", 1),
		"bad keepalive":   strings.Replace(good, "AllowedIPs =", "PersistentKeepalive = soon\nAllowedIPs =", 1),
	}
	for name, text := range bad {
		if _, err := ParseConfig(text); err == nil {
			t.Errorf("%s: expected error, got none", name)
		}
	}
}

func TestLoadConfigFile(t *testing.T) {
	server, _, err := PairConfigs("127.0.0.1:51820", 51820, "10.8.0.1/24", "10.8.0.2/32")
	if err != nil {
		t.Fatal(err)
	}
	text, err := server.Render()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "wg0.conf")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.PrivateKey != server.Interface.PrivateKey || cfg.Interface.ListenPort != 51820 {
		t.Fatalf("loaded config mismatch: %+v", cfg.Interface)
	}
	if _, err := LoadConfigFile(filepath.Join(t.TempDir(), "missing.conf")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

// TestTunnelLoopback brings up two real userspace WireGuard
// tunnels whose UDP transport runs over 127.0.0.1, then moves TCP,
// UDP and ICMP traffic between their tunnel IPs. Passing means the
// Noise handshake and the encrypted data plane both work.
func TestTunnelLoopback(t *testing.T) {
	serverPriv, serverPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, clientPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}

	serverCfg := Config{
		Interface: InterfaceConfig{
			PrivateKey: serverPriv,
			Address:    []string{"10.99.0.1/32"},
			ListenPort: 0, // random; read back via ListenPort
		},
		Peers: []PeerConfig{{
			PublicKey:    clientPub,
			PresharedKey: &psk,
			AllowedIPs:   []string{"10.99.0.2/32"},
		}},
	}
	server, err := StartTunnel(serverCfg)
	if err != nil {
		t.Fatalf("StartTunnel server: %v", err)
	}
	defer server.Close()
	if got := server.Addresses(); !reflect.DeepEqual(got, []string{"10.99.0.1"}) {
		t.Fatalf("server Addresses = %v", got)
	}
	serverPort := server.ListenPort()
	if serverPort == 0 {
		t.Fatal("server ListenPort = 0 after StartTunnel")
	}

	clientCfg := Config{
		Interface: InterfaceConfig{
			PrivateKey: clientPriv,
			Address:    []string{"10.99.0.2/32"},
			DNS:        []string{"10.99.0.1"},
		},
		Peers: []PeerConfig{{
			PublicKey:           serverPub,
			PresharedKey:        &psk,
			Endpoint:            fmt.Sprintf("127.0.0.1:%d", serverPort),
			AllowedIPs:          []string{"10.99.0.1/32"},
			PersistentKeepalive: 1,
		}},
	}
	// Exercise the parser on the way in, as a real config file would.
	clientText, err := clientCfg.Render()
	if err != nil {
		t.Fatal(err)
	}
	parsedClient, err := ParseConfig(clientText)
	if err != nil {
		t.Fatal(err)
	}
	client, err := StartTunnel(parsedClient)
	if err != nil {
		t.Fatalf("StartTunnel client: %v", err)
	}
	defer client.Close()

	// TCP echo through the tunnel: Listen on the server side,
	// DialContext from the client side.
	ln, err := server.Listen("tcp", "10.99.0.1:0")
	if err != nil {
		t.Fatalf("server Listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	_, tcpPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("listener addr %q: %v", ln.Addr(), err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", net.JoinHostPort("10.99.0.1", tcpPort))
	if err != nil {
		t.Fatalf("client DialContext tcp through tunnel: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	msg := []byte("hello through the userspace wireguard tunnel")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo through tunnel: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("TCP echo mismatch: %q != %q", buf, msg)
	}

	// UDP echo through the tunnel.
	udpLn, err := server.Listen("udp", "10.99.0.1:0")
	if err != nil {
		t.Fatalf("server Listen udp: %v", err)
	}
	defer udpLn.Close()
	udpServer, err := udpLn.Accept()
	if err != nil {
		t.Fatalf("udp Accept: %v", err)
	}
	defer udpServer.Close()
	pc, ok := udpServer.(net.PacketConn)
	if !ok {
		t.Fatalf("udp accepted conn %T does not implement net.PacketConn", udpServer)
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(b[:n], addr)
		}
	}()
	_, udpPort, err := net.SplitHostPort(udpLn.Addr().String())
	if err != nil {
		t.Fatalf("udp listener addr %q: %v", udpLn.Addr(), err)
	}
	udpConn, err := client.Dial("udp", net.JoinHostPort("10.99.0.1", udpPort))
	if err != nil {
		t.Fatalf("client Dial udp through tunnel: %v", err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := udpConn.Write([]byte("udp-ping")); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	ubuf := make([]byte, 2048)
	n, err := udpConn.Read(ubuf)
	if err != nil {
		t.Fatalf("udp read echo: %v", err)
	}
	if string(ubuf[:n]) != "udp-ping" {
		t.Fatalf("UDP echo mismatch: %q", ubuf[:n])
	}

	// ICMP ping through the tunnel (netstack Dial "ping").
	pingConn, err := client.Dial("ping", "10.99.0.1")
	if err != nil {
		t.Fatalf("client Dial ping: %v", err)
	}
	defer pingConn.Close()
	_ = pingConn.SetDeadline(time.Now().Add(10 * time.Second))
	// ICMP echo request: type 8, code 0, checksum, id, seq, payload.
	echo := []byte{8, 0, 0, 0, 0x12, 0x34, 0, 1, 'd', 'v', 'p', 'n'}
	var sum uint32
	for i := 0; i+1 < len(echo); i += 2 {
		sum += uint32(echo[i])<<8 | uint32(echo[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	csum := ^uint16(sum)
	echo[2], echo[3] = byte(csum>>8), byte(csum)
	if _, err := pingConn.Write(echo); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	pbuf := make([]byte, 2048)
	n, err = pingConn.Read(pbuf)
	if err != nil {
		t.Fatalf("ping read reply: %v", err)
	}
	if n < 8 || pbuf[0] != 0 { // ICMP echo reply type 0
		t.Fatalf("ping reply = %v, want ICMP echo reply (type 0)", pbuf[:n])
	}

	// Close is idempotent and Dial fails afterwards.
	if err := client.Close(); err != nil {
		t.Fatalf("client Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client second Close: %v", err)
	}
	if _, err := client.Dial("tcp", "10.99.0.1:80"); err == nil {
		t.Fatal("Dial on closed tunnel succeeded")
	}
}

func TestStartTunnelValidation(t *testing.T) {
	if _, err := StartTunnel(Config{}); err == nil {
		t.Fatal("expected error for empty config")
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	badAddr := Config{
		Interface: InterfaceConfig{PrivateKey: priv, Address: []string{"not-an-ip/32"}},
		Peers:     []PeerConfig{{PublicKey: pub, AllowedIPs: []string{"10.0.0.2/32"}}},
	}
	if _, err := StartTunnel(badAddr); err == nil {
		t.Fatal("expected error for bad tunnel address")
	}
}
