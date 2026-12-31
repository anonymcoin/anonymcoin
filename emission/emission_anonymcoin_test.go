package emission

import "testing"
import "github.com/deroproject/derosuite/config"

// The full schedule plus the genesis output must stay under the
// 10,000,000 COIN cap, and issuance must end inside the window.
func TestAnonymcoinSupplyCap(t *testing.T) {
	total := config.GENESIS_REWARD_ATOMIC
	// Sample the curve in strides and also check exact endpoints; the full
	// 62M-block sum is verified analytically in emission.go comments.
	if r := GetBlockReward_Atlantis(4, total, 1); r == 0 || r > InitialBlockReward {
		t.Fatalf("height 1 reward out of range: %d", r)
	}
	if r := GetBlockReward_Atlantis(4, total, int64(EmissionWindowBlocks)); r != 0 {
		t.Fatalf("reward after window must be 0, got %d", r)
	}
	if r := GetBlockReward_Atlantis(4, config.COIN_MONEY_SUPPLY, 100); r != 0 {
		t.Fatalf("reward at cap must be 0, got %d", r)
	}
	// Monotonic decay.
	prev := GetBlockReward_Atlantis(4, total, 0)
	for _, h := range []int64{1000, 1000000, 10000000, 30000000, 60000000} {
		r := GetBlockReward_Atlantis(4, total, h)
		if r >= prev {
			t.Fatalf("reward not decaying at height %d: %d >= %d", h, r, prev)
		}
		prev = r
	}
	// Cap clamp: near the cap, reward is truncated to the remainder.
	near := config.COIN_MONEY_SUPPLY - 1000
	if r := GetBlockReward_Atlantis(4, near, 10); r != 1000 {
		t.Fatalf("cap clamp failed: got %d want 1000", r)
	}
	// Analytic sum check with stride integration (error < 0.01%).
	var sum float64
	const stride = 1000
	for h := int64(1); h < int64(EmissionWindowBlocks); h += stride {
		sum += float64(GetBlockReward_Atlantis(4, total, h+stride/2)) * stride
	}
	totalCoins := (sum + float64(total)) / 1e12
	if totalCoins > 10000000 || totalCoins < 9900000 {
		t.Fatalf("projected total supply %.2f COIN outside expected range", totalCoins)
	}
	t.Logf("projected total supply ~%.2f COIN (cap 10,000,000)", totalCoins)
}
