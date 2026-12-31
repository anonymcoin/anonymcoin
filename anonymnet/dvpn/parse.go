package dvpn

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// wgQuickOnlyKeys are keys wg-quick understands but that carry no
// meaning for the embedded userspace tunnel (host routing hooks,
// firewall mark, config saving). ParseConfig accepts and drops
// them so real wg-quick files load; it never executes hooks.
var wgQuickOnlyKeys = map[string]bool{
	"table":      true,
	"preup":      true,
	"postup":     true,
	"predown":    true,
	"postdown":   true,
	"saveconfig": true,
	"fwmark":     true,
}

// ParseConfig parses wg-quick style configuration text (the format
// Render produces) into a Config:
//
//	[Interface]
//	PrivateKey = <base64>
//	Address = 10.8.0.2/32
//	ListenPort = 51820
//	DNS = 1.1.1.1
//	MTU = 1420
//
//	[Peer]
//	PublicKey = <base64>
//	PresharedKey = <base64>
//	Endpoint = vpn.example.com:51820
//	AllowedIPs = 0.0.0.0/0, ::/0
//	PersistentKeepalive = 25
//
// Section and key names are case-insensitive, '#' and ';' start
// comments, and list values are comma-separated (Address, DNS and
// AllowedIPs may also repeat on several lines, accumulating).
// PersistentKeepalive accepts "off" for 0. wg-quick-only host keys
// (Table, PreUp/PostUp/PreDown/PostDown, SaveConfig, FwMark) are
// accepted and dropped; any other unknown key is an error, so a
// typo cannot silently change the tunnel's meaning.
//
// The result is validated the same way Render validates: a
// non-zero private key, at least one interface address, and at
// least one peer each with a non-zero public key and AllowedIPs.
// Render(ParseConfig(Render(cfg))) reproduces Render(cfg).
func ParseConfig(text string) (Config, error) {
	var cfg Config
	section := "" // "", "interface", "peer"
	seenInterface := false
	var peer *PeerConfig

	flushPeer := func() {
		if peer != nil {
			cfg.Peers = append(cfg.Peers, *peer)
			peer = nil
		}
	}

	for lineno, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return Config{}, fmt.Errorf("dvpn: line %d: malformed section header %q", lineno+1, line)
			}
			name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch name {
			case "interface":
				if seenInterface {
					return Config{}, fmt.Errorf("dvpn: line %d: duplicate [Interface] section", lineno+1)
				}
				flushPeer()
				seenInterface = true
				section = "interface"
			case "peer":
				flushPeer()
				peer = &PeerConfig{}
				section = "peer"
			default:
				return Config{}, fmt.Errorf("dvpn: line %d: unknown section [%s]", lineno+1, name)
			}
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return Config{}, fmt.Errorf("dvpn: line %d: expected key = value, got %q", lineno+1, line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if section == "" {
			return Config{}, fmt.Errorf("dvpn: line %d: key %q outside any section", lineno+1, key)
		}
		if wgQuickOnlyKeys[key] && section == "interface" {
			continue
		}

		var err error
		switch section {
		case "interface":
			err = parseInterfaceKey(&cfg.Interface, key, value)
		case "peer":
			err = parsePeerKey(peer, key, value)
		}
		if err != nil {
			return Config{}, fmt.Errorf("dvpn: line %d: %w", lineno+1, err)
		}
	}
	flushPeer()

	if !seenInterface {
		return Config{}, fmt.Errorf("dvpn: config has no [Interface] section")
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// LoadConfigFile reads path and parses it with ParseConfig. The
// file contains a private key; keep it mode 0600.
func LoadConfigFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("dvpn: read config file: %w", err)
	}
	cfg, err := ParseConfig(string(data))
	if err != nil {
		return Config{}, fmt.Errorf("dvpn: parse %s: %w", path, err)
	}
	return cfg, nil
}

// validate checks the invariants Render and StartTunnel rely on.
func (c Config) validate() error {
	if c.Interface.PrivateKey.IsZero() {
		return fmt.Errorf("dvpn: interface private key is zero")
	}
	if len(c.Interface.Address) == 0 {
		return fmt.Errorf("dvpn: interface has no Address")
	}
	for _, a := range c.Interface.Address {
		if _, err := parseAddress(a); err != nil {
			return fmt.Errorf("dvpn: bad Address %q: %w", a, err)
		}
	}
	if c.Interface.ListenPort < 0 || c.Interface.ListenPort > 65535 {
		return fmt.Errorf("dvpn: bad ListenPort %d", c.Interface.ListenPort)
	}
	if c.Interface.MTU < 0 || c.Interface.MTU > 65535 {
		return fmt.Errorf("dvpn: bad MTU %d", c.Interface.MTU)
	}
	if len(c.Peers) == 0 {
		return fmt.Errorf("dvpn: config has no peers")
	}
	for i, p := range c.Peers {
		if p.PublicKey.IsZero() {
			return fmt.Errorf("dvpn: peer %d public key is zero", i)
		}
		if len(p.AllowedIPs) == 0 {
			return fmt.Errorf("dvpn: peer %d has no AllowedIPs", i)
		}
		for _, a := range p.AllowedIPs {
			if _, err := netip.ParsePrefix(strings.TrimSpace(a)); err != nil {
				return fmt.Errorf("dvpn: peer %d bad AllowedIPs %q: %w", i, a, err)
			}
		}
		if p.Endpoint != "" {
			if _, _, err := net.SplitHostPort(p.Endpoint); err != nil {
				return fmt.Errorf("dvpn: peer %d bad Endpoint %q: %w", i, p.Endpoint, err)
			}
		}
		if p.PersistentKeepalive < 0 || p.PersistentKeepalive > 65535 {
			return fmt.Errorf("dvpn: peer %d bad PersistentKeepalive %d", i, p.PersistentKeepalive)
		}
	}
	return nil
}

// parseAddress accepts "10.8.0.2/32" or a bare "10.8.0.2" and
// returns the tunnel IP.
func parseAddress(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, err
		}
		return prefix.Addr(), nil
	}
	return netip.ParseAddr(s)
}

func parseInterfaceKey(iface *InterfaceConfig, key, value string) error {
	switch key {
	case "privatekey":
		k, err := ParseKey(value)
		if err != nil {
			return fmt.Errorf("PrivateKey: %w", err)
		}
		iface.PrivateKey = k
	case "address":
		iface.Address = append(iface.Address, splitList(value)...)
	case "listenport":
		n, err := parseIntInRange("ListenPort", value, 0, 65535)
		if err != nil {
			return err
		}
		iface.ListenPort = n
	case "dns":
		iface.DNS = append(iface.DNS, splitList(value)...)
	case "mtu":
		n, err := parseIntInRange("MTU", value, 0, 65535)
		if err != nil {
			return err
		}
		iface.MTU = n
	default:
		return fmt.Errorf("unknown [Interface] key %q", key)
	}
	return nil
}

func parsePeerKey(peer *PeerConfig, key, value string) error {
	switch key {
	case "publickey":
		k, err := ParseKey(value)
		if err != nil {
			return fmt.Errorf("PublicKey: %w", err)
		}
		peer.PublicKey = k
	case "presharedkey":
		k, err := ParseKey(value)
		if err != nil {
			return fmt.Errorf("PresharedKey: %w", err)
		}
		peer.PresharedKey = &k
	case "endpoint":
		peer.Endpoint = value
	case "allowedips":
		peer.AllowedIPs = append(peer.AllowedIPs, splitList(value)...)
	case "persistentkeepalive":
		if strings.EqualFold(value, "off") {
			peer.PersistentKeepalive = 0
			return nil
		}
		n, err := parseIntInRange("PersistentKeepalive", value, 0, 65535)
		if err != nil {
			return err
		}
		peer.PersistentKeepalive = n
	default:
		return fmt.Errorf("unknown [Peer] key %q", key)
	}
	return nil
}

func parseIntInRange(name, value string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if n < lo || n > hi {
		return 0, fmt.Errorf("%s %d out of range %d-%d", name, n, lo, hi)
	}
	return n, nil
}

// splitList splits a comma-separated wg-quick list value, dropping
// empty items.
func splitList(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// stripComment removes a '#' or ';' comment: a whole-line comment,
// or a trailing comment preceded by whitespace. Key and endpoint
// values never contain those characters.
func stripComment(line string) string {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return ""
	}
	for i := 1; i < len(line); i++ {
		if (line[i] == '#' || line[i] == ';') && (line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}
