// Copyright 2017-2018 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package config

import "bufio"
import "fmt"
import "net"
import "os"
import "strconv"
import "strings"

// all global configuration variables are picked from here

// Seed nodes are the well-known, publicly reachable nodes a fresh daemon
// dials first to discover peers. Entries are "host:port", where host may be
// a hostname or an IP address (IPv6 must be bracketed, e.g. "[::1]:31202").
//
// PLACEHOLDER: Anonymcoin has no public seed nodes yet, so both lists are
// intentionally empty. The Dero seed nodes were removed so this chain cannot
// join the Dero network. Do NOT invent addresses here: only add servers that
// really run an Anonymcoin daemon and are reachable from the internet, e.g.
//
//	"seed1.example.com:31202", // PLACEHOLDER example only, not a real server
//
// Until real seeds are compiled in, operators can supply them at runtime,
// without recompiling, with the daemon flags:
//
//	--seed-node=<host:port>       (repeatable)
//	--seed-nodes-file=<path>      (one host:port per line, '#' comments)
//
// See SEEDS.md at the repository root for how to run a seed node.

// some seed nodes for mainnet (these seed node are not compliant with earlier protocols)
// only version 2
// Mainnet P2P port is 31202 (see Mainnet.P2P_Default_Port in config.go).
var Mainnet_seed_nodes = []string{
	// PLACEHOLDER: no mainnet seed nodes yet. Add real Anonymcoin servers
	// here, for example (commented out, not a real server):
	// "seed1.example.com:31202",
}

// some seed node for testnet
// Testnet P2P port is 31303 (see Testnet.P2P_Default_Port in config.go).
var Testnet_seed_nodes = []string{
	// PLACEHOLDER: no testnet seed nodes yet. Add real Anonymcoin testnet
	// servers here, for example (commented out, not a real server):
	// "seed1.example.com:31303",
}

// SeedNodes returns the merged, validated, de-duplicated list of seed node
// endpoints ("host:port") for the requested network:
//
//  1. the built-in list (Mainnet_seed_nodes or Testnet_seed_nodes),
//  2. extra, as supplied by repeated --seed-node flags,
//  3. the entries in file, as supplied by --seed-nodes-file ("" for none).
//
// The file holds one host:port per line; blank lines and '#' comments (whole
// line or trailing) are ignored. Hostnames are allowed and are resolved when
// dialing. Entries are normalised (host lower-cased, trailing dot removed,
// port canonicalised) and duplicates are dropped, keeping the first
// occurrence. Any invalid entry, or an unreadable file, is an error: the
// caller should refuse to start rather than silently run with fewer seeds
// than the operator configured. An empty result with a nil error simply
// means no seeds are configured anywhere yet.
func SeedNodes(mainnet bool, extra []string, file string) ([]string, error) {
	built_in := Testnet_seed_nodes
	built_in_name := "config.Testnet_seed_nodes"
	if mainnet {
		built_in = Mainnet_seed_nodes
		built_in_name = "config.Mainnet_seed_nodes"
	}

	seeds := []string{}
	seen := map[string]bool{}
	add := func(entry string, source string) error {
		normalised, err := NormalizeSeedNode(entry)
		if err != nil {
			return fmt.Errorf("invalid seed node %q (%s): %w", entry, source, err)
		}
		if !seen[normalised] {
			seen[normalised] = true
			seeds = append(seeds, normalised)
		}
		return nil
	}

	for _, entry := range built_in {
		if err := add(entry, built_in_name); err != nil {
			return nil, err
		}
	}
	for _, entry := range extra {
		if err := add(entry, "--seed-node"); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(file) != "" {
		file_entries, err := ParseSeedNodesFile(file)
		if err != nil {
			return nil, err
		}
		for _, entry := range file_entries {
			// ParseSeedNodesFile already validated and normalised the
			// entry and reported its line number on error.
			if !seen[entry] {
				seen[entry] = true
				seeds = append(seeds, entry)
			}
		}
	}

	return seeds, nil
}

// ParseSeedNodesFile reads seed node endpoints from a text file: one
// host:port per line, blank lines ignored, '#' starts a comment. Returned
// entries are validated and normalised (see NormalizeSeedNode) but not
// de-duplicated; SeedNodes de-duplicates across all sources.
func ParseSeedNodesFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read seed nodes file %q: %w", path, err)
	}
	defer f.Close()

	entries := []string{}
	scanner := bufio.NewScanner(f)
	// Allow long lines (hostnames are short, but do not fail on odd files).
	scanner.Buffer(make([]byte, 0, 4096), 1024*1024)
	line_number := 0
	for scanner.Scan() {
		line_number++
		line := scanner.Text()
		if line_number == 1 {
			line = strings.TrimPrefix(line, "\ufeff") // UTF-8 BOM
		}
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		normalised, err := NormalizeSeedNode(line)
		if err != nil {
			return nil, fmt.Errorf("invalid seed node %q (%s:%d): %w", line, path, line_number, err)
		}
		entries = append(entries, normalised)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("cannot read seed nodes file %q: %w", path, err)
	}
	return entries, nil
}

// NormalizeSeedNode validates one seed node endpoint and returns its
// canonical "host:port" form. The host may be a hostname, an IPv4 address,
// or a bracketed IPv6 address; the port must be a number in 1-65535. No DNS
// lookup is done here, so a hostname that does not resolve yet is still a
// valid entry; resolution happens when the daemon dials it.
func NormalizeSeedNode(entry string) (string, error) {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return "", fmt.Errorf("entry is empty, expected host:port")
	}
	if strings.Contains(trimmed, "://") {
		return "", fmt.Errorf("expected host:port without a scheme (no \"://\")")
	}
	if strings.ContainsAny(trimmed, " \t\r\n/") {
		return "", fmt.Errorf("expected a single host:port without spaces or '/'")
	}

	host, port_string, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("expected host:port: %v", err)
	}
	if host == "" {
		return "", fmt.Errorf("host is empty, expected host:port")
	}

	port, err := strconv.Atoi(port_string)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("port %q is not a number in 1-65535", port_string)
	}

	if ip := net.ParseIP(host); ip != nil {
		// Canonical IP form; JoinHostPort brackets IPv6 addresses.
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
	}

	// Hostname: letters, digits, hyphens and dots only, in labels of
	// 1-63 characters that neither start nor end with a hyphen.
	hostname := strings.ToLower(strings.TrimSuffix(host, "."))
	if len(hostname) == 0 || len(hostname) > 253 {
		return "", fmt.Errorf("hostname %q has an invalid length", host)
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("hostname %q has an empty or over-long label", host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("hostname %q has a label starting or ending with '-'", host)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("hostname %q contains invalid character %q", host, c)
			}
		}
	}
	// A purely numeric dotted quad that ParseIP rejected (e.g. 999.1.1.1)
	// is a mistyped IP address, not a hostname worth dialing.
	if is_numeric_dotted_quad(hostname) {
		return "", fmt.Errorf("%q looks like an invalid IPv4 address", host)
	}

	return net.JoinHostPort(hostname, strconv.Itoa(port)), nil
}

func is_numeric_dotted_quad(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}
