// Package dvpn provides the lightweight, userspace pieces of a
// WireGuard decentralized VPN: X25519 key generation, wg-quick
// style configuration rendering and parsing (Render, ParseConfig,
// LoadConfigFile), a real embedded userspace WireGuard tunnel
// (StartTunnel, see tunnel.go), and a plain UDP packet forwarder
// (see Relay) suitable for relaying WireGuard's UDP transport
// between two endpoints.
//
// The tunnel is wireguard-go (golang.zx2c4.com/wireguard) on top
// of a gVisor netstack TUN: it performs the real Noise handshake
// and packet encryption/decryption in process, needs no kernel
// TUN device and no root, and exposes the tunnel only through
// Tunnel.Dial/DialContext/Listen — it does not install routes,
// change the host's networking, or capture traffic from other
// programs. A rendered configuration can equally be consumed by
// an external WireGuard implementation (kernel module + wg-quick,
// wireguard-go, etc.).
//
// The Relay is separate and stays honest: it forwards opaque UDP
// datagrams without inspecting or encrypting them;
// confidentiality comes only from the WireGuard endpoints at each
// end, never from the relay.
package dvpn

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// Key is a 32-byte WireGuard key (private, public, or preshared),
// rendered as base64 in configuration files.
type Key [32]byte

// String returns the base64 encoding used by wg / wg-quick.
func (k Key) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// IsZero reports whether k is the all-zero key.
func (k Key) IsZero() bool {
	return k == Key{}
}

// ParseKey parses a base64 WireGuard key.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return k, fmt.Errorf("dvpn: decode key: %w", err)
	}
	if len(b) != 32 {
		return k, fmt.Errorf("dvpn: key is %d bytes, want 32", len(b))
	}
	copy(k[:], b)
	return k, nil
}

// clamp applies the X25519 / WireGuard private-key clamping, the
// same transformation "wg genkey" applies to its output.
func clamp(k *Key) {
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
}

// GeneratePrivateKey returns a new random, clamped X25519 private
// key, equivalent to "wg genkey".
func GeneratePrivateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, fmt.Errorf("dvpn: read randomness: %w", err)
	}
	clamp(&k)
	return k, nil
}

// PublicKey derives the X25519 public key for a private key,
// equivalent to "wg pubkey".
func PublicKey(private Key) Key {
	var pub Key
	curve25519.ScalarBaseMult((*[32]byte)(&pub), (*[32]byte)(&private))
	return pub
}

// GenerateKeyPair returns a fresh private/public key pair.
func GenerateKeyPair() (private, public Key, err error) {
	private, err = GeneratePrivateKey()
	if err != nil {
		return private, public, err
	}
	return private, PublicKey(private), nil
}

// GeneratePresharedKey returns a random 32-byte preshared key,
// equivalent to "wg genpsk". Preshared keys are not clamped.
func GeneratePresharedKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, fmt.Errorf("dvpn: read randomness: %w", err)
	}
	return k, nil
}

// InterfaceConfig is the [Interface] section of a wg-quick config.
type InterfaceConfig struct {
	PrivateKey Key
	// Address is the list of tunnel addresses in CIDR form,
	// e.g. "10.8.0.2/32".
	Address []string
	// ListenPort is the UDP listen port; 0 omits the line
	// (wg-quick then picks a random port, normal for clients).
	ListenPort int
	// DNS servers, rendered as one comma-separated DNS line.
	DNS []string
	// MTU; 0 omits the line.
	MTU int
}

// PeerConfig is one [Peer] section of a wg-quick config.
type PeerConfig struct {
	PublicKey Key
	// PresharedKey is optional; nil omits the line.
	PresharedKey *Key
	// Endpoint is host:port of the peer; empty omits the line
	// (normal for a server waiting for the peer to connect).
	Endpoint string
	// AllowedIPs is the list of CIDRs routed to this peer,
	// e.g. "0.0.0.0/0" for a full-tunnel client.
	AllowedIPs []string
	// PersistentKeepalive in seconds; 0 omits the line.
	PersistentKeepalive int
}

// Config is a complete wg-quick style configuration.
type Config struct {
	Interface InterfaceConfig
	Peers     []PeerConfig
}

// Render validates the config and renders it as wg-quick
// configuration text. The output is meant to be written to a file
// (mode 0600, it contains the private key) and consumed by a real
// WireGuard implementation, or parsed back with ParseConfig and
// brought up in process with StartTunnel.
func (c Config) Render() (string, error) {
	if c.Interface.PrivateKey.IsZero() {
		return "", errors.New("dvpn: interface private key is zero")
	}
	if len(c.Interface.Address) == 0 {
		return "", errors.New("dvpn: interface has no Address")
	}
	if c.Interface.ListenPort < 0 || c.Interface.ListenPort > 65535 {
		return "", fmt.Errorf("dvpn: bad ListenPort %d", c.Interface.ListenPort)
	}
	if len(c.Peers) == 0 {
		return "", errors.New("dvpn: config has no peers")
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.Interface.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", strings.Join(c.Interface.Address, ", "))
	if c.Interface.ListenPort != 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", c.Interface.ListenPort)
	}
	if len(c.Interface.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.Interface.DNS, ", "))
	}
	if c.Interface.MTU != 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.Interface.MTU)
	}
	for i, p := range c.Peers {
		if p.PublicKey.IsZero() {
			return "", fmt.Errorf("dvpn: peer %d public key is zero", i)
		}
		if len(p.AllowedIPs) == 0 {
			return "", fmt.Errorf("dvpn: peer %d has no AllowedIPs", i)
		}
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "PresharedKey = %s\n", *p.PresharedKey)
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(p.AllowedIPs, ", "))
		if p.PersistentKeepalive != 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.PersistentKeepalive)
		}
	}
	return b.String(), nil
}

// PairConfigs generates a matched server/client config pair with
// fresh keys and a shared preshared key: the server listens on
// serverListenPort and is reachable at serverEndpoint, the client
// routes all traffic (0.0.0.0/0, ::/0) through the server.
// serverTunnelAddr and clientTunnelAddr are CIDR tunnel addresses,
// e.g. "10.8.0.1/24" and "10.8.0.2/32".
func PairConfigs(serverEndpoint string, serverListenPort int, serverTunnelAddr, clientTunnelAddr string) (server, client Config, err error) {
	serverPriv, serverPub, err := GenerateKeyPair()
	if err != nil {
		return server, client, err
	}
	clientPriv, clientPub, err := GenerateKeyPair()
	if err != nil {
		return server, client, err
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		return server, client, err
	}
	server = Config{
		Interface: InterfaceConfig{
			PrivateKey: serverPriv,
			Address:    []string{serverTunnelAddr},
			ListenPort: serverListenPort,
		},
		Peers: []PeerConfig{{
			PublicKey:    clientPub,
			PresharedKey: &psk,
			AllowedIPs:   []string{clientTunnelAddr},
		}},
	}
	client = Config{
		Interface: InterfaceConfig{
			PrivateKey: clientPriv,
			Address:    []string{clientTunnelAddr},
		},
		Peers: []PeerConfig{{
			PublicKey:           serverPub,
			PresharedKey:        &psk,
			Endpoint:            serverEndpoint,
			AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
			PersistentKeepalive: 25,
		}},
	}
	return server, client, nil
}
