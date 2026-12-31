// Copyright 2017-2018 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package config

import "os"
import "path/filepath"
import "reflect"
import "strings"
import "testing"

// with_built_in_seeds swaps the built-in lists for the duration of a test.
func with_built_in_seeds(t *testing.T, mainnet []string, testnet []string) {
	t.Helper()
	old_mainnet, old_testnet := Mainnet_seed_nodes, Testnet_seed_nodes
	Mainnet_seed_nodes, Testnet_seed_nodes = mainnet, testnet
	t.Cleanup(func() {
		Mainnet_seed_nodes, Testnet_seed_nodes = old_mainnet, old_testnet
	})
}

func write_seed_file(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "seeds.txt")
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("writing seed file: %v", err)
	}
	return path
}

func TestSeedNodesEmptyByDefault(t *testing.T) {
	with_built_in_seeds(t, nil, nil)
	for _, mainnet := range []bool{true, false} {
		seeds, err := SeedNodes(mainnet, nil, "")
		if err != nil {
			t.Fatalf("SeedNodes(mainnet=%v) error: %v", mainnet, err)
		}
		if len(seeds) != 0 {
			t.Fatalf("SeedNodes(mainnet=%v) = %v, want empty", mainnet, seeds)
		}
	}
}

func TestSeedNodesMergesAndDeduplicates(t *testing.T) {
	with_built_in_seeds(t,
		[]string{"seed1.example.com:31202"},
		[]string{"seed1.example.com:31303"})
	file := write_seed_file(t, `
# comment line
seed2.example.com:31202

seed3.example.com:31202 # trailing comment
SEED1.example.com:31202
192.0.2.10:31202
`)

	seeds, err := SeedNodes(true,
		[]string{"Seed2.Example.COM.:31202", "seed4.example.com:031202"},
		file)
	if err != nil {
		t.Fatalf("SeedNodes error: %v", err)
	}
	want := []string{
		"seed1.example.com:31202", // built-in first
		"seed2.example.com:31202", // then --seed-node, normalised
		"seed4.example.com:31202", // leading zero in port removed
		"seed3.example.com:31202", // then file entries, duplicate seed1 dropped
		"192.0.2.10:31202",
	}
	if !reflect.DeepEqual(seeds, want) {
		t.Fatalf("SeedNodes = %v, want %v", seeds, want)
	}

	// Testnet uses its own built-in list, not mainnet's.
	seeds, err = SeedNodes(false, nil, "")
	if err != nil {
		t.Fatalf("SeedNodes(testnet) error: %v", err)
	}
	if want := []string{"seed1.example.com:31303"}; !reflect.DeepEqual(seeds, want) {
		t.Fatalf("SeedNodes(testnet) = %v, want %v", seeds, want)
	}
}

func TestSeedNodesFileParsing(t *testing.T) {
	file := write_seed_file(t, "# only comments\r\n\r\n  seed1.example.com:31202  \r\n[2001:db8::1]:31202\n")
	entries, err := ParseSeedNodesFile(file)
	if err != nil {
		t.Fatalf("ParseSeedNodesFile error: %v", err)
	}
	want := []string{"seed1.example.com:31202", "[2001:db8::1]:31202"}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("ParseSeedNodesFile = %v, want %v", entries, want)
	}
}

func TestSeedNodesInvalidEntries(t *testing.T) {
	with_built_in_seeds(t, nil, nil)
	invalid := []string{
		"",
		"   ",
		"seed1.example.com",              // missing port
		"seed1.example.com:",             // empty port
		":31202",                         // missing host
		"seed1.example.com:0",            // port out of range
		"seed1.example.com:65536",        // port out of range
		"seed1.example.com:-1",           // negative port
		"seed1.example.com:p2p",          // non-numeric port
		"http://seed1.example.com:31202", // scheme not allowed
		"seed1.example.com:31202/path",
		"seed 1.example.com:31202",
		"seed_1.example.com:31202", // underscore is not valid in a hostname
		"-seed.example.com:31202",
		"seed-.example.com:31202",
		"seed..example.com:31202",
		"999.1.1.1:31202",   // mistyped IPv4 address
		"2001:db8::1:31202", // IPv6 must be bracketed
	}
	for _, entry := range invalid {
		if _, err := SeedNodes(true, []string{entry}, ""); err == nil {
			t.Errorf("SeedNodes with --seed-node %q: expected error, got nil", entry)
		} else if !strings.Contains(err.Error(), "--seed-node") {
			t.Errorf("SeedNodes with --seed-node %q: error %q does not name the source", entry, err)
		}
		if _, err := NormalizeSeedNode(entry); err == nil {
			t.Errorf("NormalizeSeedNode(%q): expected error, got nil", entry)
		}
	}
}

func TestSeedNodesInvalidBuiltInAndFile(t *testing.T) {
	with_built_in_seeds(t, []string{"not-a-host-port"}, nil)
	if _, err := SeedNodes(true, nil, ""); err == nil {
		t.Fatal("SeedNodes with invalid built-in entry: expected error, got nil")
	} else if !strings.Contains(err.Error(), "Mainnet_seed_nodes") {
		t.Fatalf("error %q does not name the built-in list", err)
	}

	with_built_in_seeds(t, nil, nil)
	file := write_seed_file(t, "seed1.example.com:31202\nbogus-entry\n")
	if _, err := SeedNodes(true, nil, file); err == nil {
		t.Fatal("SeedNodes with invalid file entry: expected error, got nil")
	} else if !strings.Contains(err.Error(), ":2") {
		t.Fatalf("error %q does not name the file line", err)
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist.txt")
	if _, err := SeedNodes(true, nil, missing); err == nil {
		t.Fatal("SeedNodes with missing file: expected error, got nil")
	}
}

func TestNormalizeSeedNodeValid(t *testing.T) {
	cases := map[string]string{
		"seed1.example.com:31202":    "seed1.example.com:31202",
		" SEED1.Example.com.:31202 ": "seed1.example.com:31202",
		"localhost:31303":            "localhost:31303",
		"192.0.2.10:31202":           "192.0.2.10:31202",
		"[2001:0db8:0000::1]:31202":  "[2001:db8::1]:31202",
		"seed-1.example.com:1":       "seed-1.example.com:1",
		"seed1.example.com:65535":    "seed1.example.com:65535",
	}
	for entry, want := range cases {
		got, err := NormalizeSeedNode(entry)
		if err != nil {
			t.Errorf("NormalizeSeedNode(%q) error: %v", entry, err)
		} else if got != want {
			t.Errorf("NormalizeSeedNode(%q) = %q, want %q", entry, got, want)
		}
	}
}
