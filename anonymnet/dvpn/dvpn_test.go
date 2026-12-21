package dvpn

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestGenerateKeyPair(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if priv.IsZero() || pub.IsZero() {
		t.Fatal("zero key generated")
	}
	// WireGuard clamping invariants.
	if priv[0]&7 != 0 {
		t.Errorf("private key not clamped: first byte %#x", priv[0])
	}
	if priv[31]&0x80 != 0 || priv[31]&0x40 == 0 {
		t.Errorf("private key not clamped: last byte %#x", priv[31])
	}
	// Public derivation is deterministic.
	if PublicKey(priv) != pub {
		t.Fatal("PublicKey(private) != generated public")
	}
	// Base64 roundtrip.
	parsed, err := ParseKey(priv.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed != priv {
		t.Fatal("ParseKey(String()) roundtrip mismatch")
	}
	if len(priv.String()) != 44 {
		t.Fatalf("base64 key length %d, want 44", len(priv.String()))
	}
	// Two keypairs differ.
	priv2, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if priv2 == priv {
		t.Fatal("two generated private keys are identical")
	}
}

func TestParseKeyErrors(t *testing.T) {
	if _, err := ParseKey("not base64!!"); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	if _, err := ParseKey("aGVsbG8="); err == nil { // "hello", 5 bytes
		t.Fatal("expected error for short key")
	}
}

func TestRenderConfig(t *testing.T) {
	server, client, err := PairConfigs("vpn.example.com:51820", 51820, "10.8.0.1/24", "10.8.0.2/32")
	if err != nil {
		t.Fatal(err)
	}
	serverText, err := server.Render()
	if err != nil {
		t.Fatal(err)
	}
	clientText, err := client.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[Interface]", "PrivateKey = ", "Address = 10.8.0.1/24",
		"ListenPort = 51820", "[Peer]", "PublicKey = ",
		"PresharedKey = ", "AllowedIPs = 10.8.0.2/32",
	} {
		if !strings.Contains(serverText, want) {
			t.Errorf("server config missing %q:\n%s", want, serverText)
		}
	}
	for _, want := range []string{
		"Address = 10.8.0.2/32", "Endpoint = vpn.example.com:51820",
		"AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(clientText, want) {
			t.Errorf("client config missing %q:\n%s", want, clientText)
		}
	}
	// Cross-check: client's peer public key is server's public key
	// and vice versa.
	if !strings.Contains(clientText, "PublicKey = "+PublicKey(server.Interface.PrivateKey).String()) {
		t.Error("client config does not contain server public key")
	}
	if !strings.Contains(serverText, "PublicKey = "+PublicKey(client.Interface.PrivateKey).String()) {
		t.Error("server config does not contain client public key")
	}
	// Same preshared key on both sides.
	if *server.Peers[0].PresharedKey != *client.Peers[0].PresharedKey {
		t.Error("preshared keys differ between server and client")
	}
}

func TestRenderValidation(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bad := []Config{
		{}, // zero everything
		{Interface: InterfaceConfig{PrivateKey: priv}}, // no address/peers
		{ // peer without AllowedIPs
			Interface: InterfaceConfig{PrivateKey: priv, Address: []string{"10.0.0.1/32"}},
			Peers:     []PeerConfig{{PublicKey: pub}},
		},
		{ // peer with zero public key
			Interface: InterfaceConfig{PrivateKey: priv, Address: []string{"10.0.0.1/32"}},
			Peers:     []PeerConfig{{AllowedIPs: []string{"0.0.0.0/0"}}},
		},
	}
	for i, cfg := range bad {
		if _, err := cfg.Render(); err == nil {
			t.Errorf("bad config %d rendered without error", i)
		}
	}
}

func TestRelayForwardsUDP(t *testing.T) {
	// UDP echo server as the relay target. It replies via a
	// connected downstream socket sharing its listen address when
	// possible (same mechanism as the relay), else WriteToUDP.
	echo, err := listenRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := append([]byte{}, buf[:n]...)
			if down, derr := dialDownstream(echo.LocalAddr(), addr); derr == nil {
				down.Write(pkt)
				go func(down net.Conn) {
					defer down.Close()
					b := make([]byte, 65535)
					for {
						m, err := down.Read(b)
						if err != nil {
							return
						}
						down.Write(b[:m])
					}
				}(down)
			} else {
				echo.WriteToUDP(pkt, addr)
			}
		}
	}()

	relay, err := ListenAndForward("127.0.0.1:0", echo.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	client, err := net.Dial("udp", relay.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	// Two datagrams: the first creates the relay session, the
	// second exercises the established-session path.
	for _, msg := range [][]byte{
		[]byte("wireguard-transport-shaped datagram"),
		[]byte("second datagram"),
	} {
		if _, err := client.Write(msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		n, err := client.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != string(msg) {
			t.Fatalf("relayed echo mismatch: %q != %q", buf[:n], msg)
		}
	}
	toTarget, toClient := relay.Stats()
	if toTarget < 1 || toClient < 1 {
		t.Fatalf("relay stats = (%d, %d), want >= 1 each", toTarget, toClient)
	}
}
