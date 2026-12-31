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

package blockchain

import (
	"math"
	"math/big"
	"testing"

	"github.com/deroproject/derosuite/config"
	"github.com/deroproject/derosuite/crypto"
)

/*
  - raw data from daemon
    *
  - /*
  - 2018-01-07 20:18:21.157 [P2P4]  INFO    global  src/cryptonote_core/blockchain.cpp:1436        ----- BLOCK ADDED AS ALTERNATIVE ON HEIGHT 16163

id:     <f9a3faa33054a4a1fa349321c546ee5f42cc416f13a991152c64fcbef994518b>
PoW:    <28b6fdf6655c45631c28be02bc528342b25fe913696911b788a01e0b0a000000>
difficulty:     77897895
2018-01-07 21:17:40.182 [P2P9]  INFO    global  src/cryptonote_protocol/cryptonote_protocol_handler.inl:1521   SYNCHRONIZED OK
2018-01-07 22:04:14.368 [P2P2]  INFO    global  src/p2p/net_node.inl:258      Host 125.161.128.47 blocked.
status
Height: 16294/16294 (100.0%) on mainnet, not mining, net hash 780.13 kH/s, v6, up to date, 0(out)+15(in) connections, uptime 0d 10h 29m 2s
2018-01-08 03:14:37.490 [P2P1]  INFO    global  src/cryptonote_core/blockchain.cpp:1436        ----- BLOCK ADDED AS ALTERNATIVE ON HEIGHT 13618
id:     <a3918ac81a08e8740f99f79ff788d9e147ceb7e530ed590ac1e0f5d1cbba28c5>
PoW:    <b34caa51543b82efee0336677dd825e3236220e69d2f090c58df0b3e05000000>
difficulty:     90940906
*/
func Test_CheckPowHash(t *testing.T) {

	hash := crypto.Hash{0x28, 0xb6, 0xfd, 0xf6, 0x65, 0x5c, 0x45, 0x63, 0x1c, 0x28, 0xbe,
		0x02, 0xbc, 0x52, 0x83, 0x42, 0xb2, 0x5f, 0xe9, 0x13, 0x69, 0x69,
		0x11, 0xb7, 0x88, 0xa0, 0x1e, 0x0b, 0x0a, 0x00, 0x00, 0x00}

	difficulty := uint64(77897895)

	if !CheckPowHash(hash, difficulty) {
		t.Errorf("POW  check failedm, severe BUG\n")
	}

	hash = crypto.Hash{0xb3, 0x4c, 0xaa, 0x51, 0x54, 0x3b, 0x82, 0xef, 0xee, 0x03, 0x36, 0x67,
		0x7d, 0xd8, 0x25, 0xe3, 0x23, 0x62, 0x20, 0xe6, 0x9d, 0x2f, 0x09,
		0x0c, 0x58, 0xdf, 0x0b, 0x3e, 0x05, 0x00, 0x00, 0x00}

	difficulty = uint64(77897895)

	if !CheckPowHash(hash, difficulty) {
		t.Errorf("POW  check 2 failed, severe BUG\n")
	}

	difficulty = uint64(77897895000)

	if CheckPowHash(hash, difficulty) {
		t.Errorf("POW  check 3 failed, severe BUG\n")
	}

}

// test if difficulty is ever passed as zero
func Test_Panic_Invalid_Difficulty(t *testing.T) {

	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("Difficulty did not panic on 0 difficulty")
		}
	}()
	ConvertDifficultyToBig(0)
}

// Retarget bands at 12s blocks and the per-block clamp: no single block,
// whatever its timestamp delta, moves difficulty by more than +1% / -2%
// (minimum step 1). Negative deltas previously spiked without bound.
func TestDifficultyRetargetBandsAndClamp(t *testing.T) {
	parent := big.NewInt(1200) // mainnet bootstrap: 100 H/s * 12s
	minimum := big.NewInt(120) // mainnet floor: 10 H/s * 12s
	cases := []struct {
		dt   int64
		want int64
	}{
		{-100000, 1212}, // clamped: was unbounded spike before the fix
		{-800, 1212},    // clamped: was +101% before the fix
		{-1, 1212},
		{0, 1212},
		{1, 1212},  // 1s-apart blocks: +1%, never a spike
		{7, 1212},  // fast band
		{8, 1200},  // stable band around 12s target
		{12, 1200}, // exactly on target
		{15, 1200}, // stable band
		{16, 1188}, // slow band: -1%
		{23, 1188},
		{24, 1176},  // much too slow: -2%
		{120, 1176}, // 120s-apart blocks: -2%, clamped
		{100000, 1176},
	}
	for _, c := range cases {
		got := retargetDifficulty(parent, minimum, c.dt, config.BLOCK_TIME_hf4)
		if got.Cmp(big.NewInt(c.want)) != 0 {
			t.Errorf("dt=%ds: difficulty %s, want %d", c.dt, got, c.want)
		}
	}
	// Parent difficulty must not be mutated.
	if parent.Cmp(big.NewInt(1200)) != 0 {
		t.Errorf("parent difficulty mutated to %s", parent)
	}
}

// Launch simulation at fixed CPU hashrates, starting from mainnet bootstrap
// difficulty 1200. Expected interval dt = difficulty/hashrate (rounded to
// whole seconds, as block timestamps are). Difficulty must stay mineable
// (expected interval never stalls) and converge into the stable band
// (dt 8-15s around the 12s target), with every per-block step clamped.
func TestDifficultyLaunchConvergesAtFixedHashrate(t *testing.T) {
	bootstrap := int64(config.MAINNET_BOOTSTRAP_DIFFICULTY_hf4) // 1200
	minimum := big.NewInt(int64(config.MAINNET_MINIMUM_DIFFICULTY))
	for _, hashrate := range []float64{50, 100, 200, 1200} {
		diff := big.NewInt(bootstrap)
		converged := false
		for block := 0; block < 5000; block++ {
			dt := int64(math.Round(float64(diff.Int64()) / hashrate))
			if dt > 30 {
				t.Fatalf("hashrate %.0f H/s: expected interval %ds at difficulty %s would stall a CPU miner",
					hashrate, dt, diff)
			}
			next := retargetDifficulty(diff, minimum, dt, config.BLOCK_TIME_hf4)
			// Per-block clamp: ratio within [-2%-epsilon, +1%+epsilon]
			// (epsilon covers the minimum step of 1 at low difficulty).
			ratio := float64(next.Int64()) / float64(diff.Int64())
			if ratio > 1.02 || ratio < 0.97 {
				t.Fatalf("hashrate %.0f H/s block %d: difficulty %s -> %s ratio %.4f breaks per-block clamp",
					hashrate, block, diff, next, ratio)
			}
			if next.Cmp(diff) == 0 {
				if dt < 8 || dt > 15 {
					t.Fatalf("hashrate %.0f H/s: settled at difficulty %s with dt=%ds, outside stable band 8-15s",
						hashrate, diff, dt)
				}
				t.Logf("hashrate %.0f H/s: converged in %d blocks to difficulty %s (dt=%ds, target difficulty %.0f)",
					hashrate, block, diff, dt, hashrate*12)
				converged = true
				break
			}
			diff = next
		}
		if !converged {
			t.Fatalf("hashrate %.0f H/s: difficulty did not converge, stuck at %s", hashrate, diff)
		}
	}
}

// Forced 1s-apart blocks from bootstrap: difficulty rises smoothly at
// +1%/block (no >2x spike), so a miner producing them keeps mining while
// difficulty catches up toward the implied hashrate.
func TestDifficultyOneSecondBlocksNoSpike(t *testing.T) {
	diff := big.NewInt(int64(config.MAINNET_BOOTSTRAP_DIFFICULTY_hf4))
	minimum := big.NewInt(int64(config.MAINNET_MINIMUM_DIFFICULTY))
	for block := 0; block < 200; block++ {
		next := retargetDifficulty(diff, minimum, 1, config.BLOCK_TIME_hf4)
		if next.Cmp(diff) <= 0 {
			t.Fatalf("block %d: 1s interval did not raise difficulty (%s -> %s)", block, diff, next)
		}
		if ratio := float64(next.Int64()) / float64(diff.Int64()); ratio > 1.02 {
			t.Fatalf("block %d: difficulty spike %s -> %s (ratio %.4f)", block, diff, next, ratio)
		}
		diff = next
	}
	// 1200 * 1.01^200 ~= 8720; integer truncation keeps it slightly below.
	if diff.Int64() < 8000 || diff.Int64() > 9000 {
		t.Fatalf("after 200 1s blocks difficulty %s, want ~8469", diff)
	}
	t.Logf("200 blocks 1s apart: difficulty 1200 -> %s (+1%%/block)", diff)
}

// Slow blocks (120s apart) must drive difficulty down to the floor and
// respect it, on both mainnet and testnet. Testnet is the regression case:
// the old parent/100 delta truncated to 0 below 100 and froze difficulty
// at 98, never reaching the floor of 12 (nor rising again on fast blocks).
func TestDifficultySlowBlocksFallToFloor(t *testing.T) {
	for _, tc := range []struct {
		name      string
		bootstrap uint64
		floor     uint64
	}{
		{"mainnet", config.MAINNET_BOOTSTRAP_DIFFICULTY_hf4, config.MAINNET_MINIMUM_DIFFICULTY},
		{"testnet", config.TESTNET_BOOTSTRAP_DIFFICULTY, config.TESTNET_MINIMUM_DIFFICULTY},
	} {
		diff := big.NewInt(int64(tc.bootstrap))
		minimum := big.NewInt(int64(tc.floor))
		reachedAt := -1
		for block := 0; block < 1000; block++ {
			next := retargetDifficulty(diff, minimum, 120, config.BLOCK_TIME_hf4)
			if next.Cmp(minimum) < 0 {
				t.Fatalf("%s block %d: difficulty %s below floor %s", tc.name, block, next, minimum)
			}
			if next.Cmp(diff) > 0 {
				t.Fatalf("%s block %d: slow block raised difficulty %s -> %s", tc.name, block, diff, next)
			}
			diff = next
			if diff.Cmp(minimum) == 0 {
				reachedAt = block + 1
				break
			}
		}
		if reachedAt < 0 {
			t.Fatalf("%s: 120s blocks never reached floor %d, stuck at %s", tc.name, tc.floor, diff)
		}
		// Floor is sticky under continued slow blocks.
		for i := 0; i < 10; i++ {
			diff = retargetDifficulty(diff, minimum, 120, config.BLOCK_TIME_hf4)
			if diff.Cmp(minimum) != 0 {
				t.Fatalf("%s: difficulty left floor under slow blocks: %s", tc.name, diff)
			}
		}
		t.Logf("%s: 120s blocks drove difficulty %d -> floor %d in %d blocks", tc.name, tc.bootstrap, tc.floor, reachedAt)
	}

	// Floor respected even if the parent is somehow below it, and fast
	// blocks can raise difficulty from the testnet floor (minimum step).
	if got := retargetDifficulty(big.NewInt(1), big.NewInt(120), 120, config.BLOCK_TIME_hf4); got.Cmp(big.NewInt(120)) != 0 {
		t.Errorf("below-floor parent: got %s, want floor 120", got)
	}
	if got := retargetDifficulty(big.NewInt(12), big.NewInt(12), 1, config.BLOCK_TIME_hf4); got.Cmp(big.NewInt(13)) != 0 {
		t.Errorf("fast block at testnet floor: got %s, want 13 (minimum step)", got)
	}
}
