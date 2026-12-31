// Copyright 2017-2018 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
//
// Anonymcoin emission schedule by Iury Lee 2026 (see CHANGELOG_ANONYMCOIN.md).

package emission

import "math/big"
import "github.com/deroproject/derosuite/config"

// Anonymcoin (COIN) emission
// ---------------------------
// Hard cap:            10,000,000 COIN = 10^19 atomic units (1 COIN = 10^12 atomic)
// Block time:          12 seconds (config.BLOCK_TIME_hf4, AstroBWT era; was 27s)
// Blocks per year:     365.25 * 86400 / 12 = 2,629,800 (was 1,168,800 at 27s)
// Emission window:     53 years (assumed launch 2027 -> cap reached by 2080)
//                      N = 53 * 2,629,800 = 139,379,400 blocks
// Curve:               linear decay. reward(h) = R0 * (N - h) / N for 0 <= h < N,
//                      0 afterwards. The sum over the window is ~R0 * N / 2.
// Genesis output:      35.184372088831 COIN, counted toward the cap.
// R0 is chosen so genesis + schedule sum stays just under the cap:
//   R0 = floor(2 * (cap - genesis) / N) = 143,492,722,965 atomic
//      = 0.143492722965 COIN
//   schedule sum (heights 1..N-1) <= R0 * (N-1) / 2 = 9,999,964.743867598 COIN
//   genesis + schedule            <= 9,999,999.928239688 COIN  (< 10,000,000 cap)
// Pace preservation at 12s blocks: the 27s schedule (N=61,946,400,
// R0=0.322858626671 COIN) left unchanged would exhaust the window in
// 61,946,400 * 12s = 23.56 years (~2050), issuing 2.25x too fast per year.
// Scaling N by 27/12 = 2.25 and R0 by 12/27 keeps annual emission identical:
//   initial annual emission = R0 * blocks/year
//     old: 0.322858626671 * 1,168,800 = ~377,357.16 COIN/year
//     new: 0.143492722965 * 2,629,800 = ~377,357.16 COIN/year
// config.COIN_DIFFICULTY_TARGET was likewise scaled 120 -> 53
// (120 * 12 / 27 = 53.33 truncated), but no code reads that feeder; the
// constants below are what actually set the pace.
// Side blocks earn 8% of the scheduled reward (blockchain package) and also
// count toward already_generated_coins; the cap clamp below guarantees the
// total can never exceed 10,000,000 COIN regardless of side-block rate.
// There is no tail emission: after the window (or once the cap is hit) the
// block reward is 0 and miners earn transaction fees only.

const EmissionWindowBlocks = uint64(139379400)  // 53 years at 12s blocks
const InitialBlockReward = uint64(143492722965) // 0.143492722965 COIN at height 0

// GetBlockReward_Atlantis returns the Anonymcoin block reward (atomic units)
// for the given height, clamped so total issuance never exceeds the cap.
// The hard_fork_version argument is kept for call-site compatibility; the
// Anonymcoin chain runs a single version (4, AstroBWT) from genesis.
func GetBlockReward_Atlantis(hard_fork_version int64, already_generated_coins uint64, height int64) (reward uint64) {
	if already_generated_coins >= config.COIN_MONEY_SUPPLY {
		return 0
	}
	if height < 0 || uint64(height) >= EmissionWindowBlocks {
		return 0
	}
	// reward = InitialBlockReward * (N - height) / N, using big.Int because
	// the intermediate product exceeds uint64.
	num := new(big.Int).SetUint64(InitialBlockReward)
	num.Mul(num, new(big.Int).SetUint64(EmissionWindowBlocks-uint64(height)))
	num.Div(num, new(big.Int).SetUint64(EmissionWindowBlocks))
	reward = num.Uint64()

	// Hard cap clamp: never issue past 10,000,000 COIN in total.
	if remaining := config.COIN_MONEY_SUPPLY - already_generated_coins; reward > remaining {
		reward = remaining
	}
	return reward
}
