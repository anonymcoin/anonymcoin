package emission

import (
	"math"
	"math/big"
	"testing"

	"github.com/deroproject/derosuite/config"
)

// Reward at genesis supply: genesis output is already counted, and the
// first mined block (height 1) pays the scheduled amount just under R0.
func TestRewardAtGenesisSupply(t *testing.T) {
	if r := GetBlockReward_Atlantis(4, config.GENESIS_REWARD_ATOMIC, 0); r != InitialBlockReward {
		t.Fatalf("height 0 reward = %d, want InitialBlockReward %d", r, InitialBlockReward)
	}
	// floor(143492722965 * (139379400-1) / 139379400) = 143492721935
	if r := GetBlockReward_Atlantis(4, config.GENESIS_REWARD_ATOMIC, 1); r != 143492721935 {
		t.Fatalf("height 1 reward at genesis supply = %d, want 143492721935", r)
	}
	if InitialBlockReward != 143492722965 || EmissionWindowBlocks != 139379400 {
		t.Fatalf("schedule constants drifted: R0=%d N=%d", InitialBlockReward, EmissionWindowBlocks)
	}
}

// Total issuance (genesis + full schedule) can never exceed the 10M cap.
// Exact bound: sum_{h=1}^{N-1} floor(R0*(N-h)/N) <= R0*(N-1)/2, and the
// floor losses are < N atomic units, so the total is also tightly bounded
// below (the schedule really does issue ~the whole cap, not a fraction).
func TestSupplyNeverExceedsCap(t *testing.T) {
	n := new(big.Int).SetUint64(EmissionWindowBlocks)
	r0 := new(big.Int).SetUint64(InitialBlockReward)
	upper := new(big.Int).Mul(r0, new(big.Int).Sub(n, big.NewInt(1)))
	upper.Div(upper, big.NewInt(2))
	upper.Add(upper, new(big.Int).SetUint64(config.GENESIS_REWARD_ATOMIC))
	cap := new(big.Int).SetUint64(config.COIN_MONEY_SUPPLY)
	if upper.Cmp(cap) > 0 {
		t.Fatalf("genesis+schedule upper bound %s exceeds cap %s", upper, cap)
	}
	lower := new(big.Int).Sub(upper, n) // floor loss < 1 atomic per block
	// Total must be within 1 COIN of the cap (schedule issues ~all of it).
	oneCoin := new(big.Int).SetUint64(config.COIN_ATOMIC_UNITS)
	if new(big.Int).Sub(cap, lower).Cmp(oneCoin) > 0 {
		t.Fatalf("projected total %s..%s is more than 1 COIN below cap %s", lower, upper, cap)
	}
	t.Logf("genesis+schedule total in (%s, %s] atomic, cap %s", lower, upper, cap)

	// Hard clamp at/near the cap, at any height inside the window.
	if r := GetBlockReward_Atlantis(4, config.COIN_MONEY_SUPPLY, 1); r != 0 {
		t.Fatalf("reward at cap = %d, want 0", r)
	}
	if r := GetBlockReward_Atlantis(4, config.COIN_MONEY_SUPPLY+1, 1); r != 0 {
		t.Fatalf("reward above cap = %d, want 0", r)
	}
	if r := GetBlockReward_Atlantis(4, config.COIN_MONEY_SUPPLY-1, 1); r != 1 {
		t.Fatalf("reward 1 atomic below cap = %d, want 1", r)
	}
	// Reward decays to (near) zero at the end of the window, then exactly 0.
	if r := GetBlockReward_Atlantis(4, config.GENESIS_REWARD_ATOMIC, int64(EmissionWindowBlocks)-1); r != 1029 {
		t.Fatalf("last window reward = %d, want 1029 atomic", r)
	}
	if r := GetBlockReward_Atlantis(4, config.GENESIS_REWARD_ATOMIC, int64(EmissionWindowBlocks)); r != 0 {
		t.Fatalf("reward after window = %d, want 0", r)
	}
}

// Annual emission pace at 12s blocks must match the old 27s pace, so the
// cap is still reached in ~53 years (2027 -> 2080), not ~23.6 years.
func TestAnnualEmissionPacePreserved(t *testing.T) {
	if config.BLOCK_TIME_hf4 != 12 {
		t.Fatalf("BLOCK_TIME_hf4 = %d, want 12", config.BLOCK_TIME_hf4)
	}
	blocksPerYear := 365.25 * 86400 / float64(config.BLOCK_TIME_hf4) // 2,629,800
	if blocksPerYear != 2629800 {
		t.Fatalf("blocks/year = %v, want 2629800", blocksPerYear)
	}
	years := float64(EmissionWindowBlocks) / blocksPerYear
	if math.Abs(years-53) > 0.001 {
		t.Fatalf("emission window = %.4f years, want 53", years)
	}
	initialAnnual := float64(InitialBlockReward) / 1e12 * blocksPerYear
	oldAnnual := 0.322858626671 * (365.25 * 86400 / 27) // 27s schedule
	if math.Abs(initialAnnual-oldAnnual) > 1.0 {
		t.Fatalf("initial annual emission %.2f COIN/yr, old 27s pace %.2f COIN/yr", initialAnnual, oldAnnual)
	}
	t.Logf("initial annual emission ~%.2f COIN/year over %.1f years to cap", initialAnnual, years)
}
