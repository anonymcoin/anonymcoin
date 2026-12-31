package config

import "testing"

// Launch constants for 12s blocks / yellow lock. Cap, genesis, ports and
// network identity must not drift when block time changes.
func TestAnonymcoinLaunchConstants(t *testing.T) {
	cases := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"BLOCK_TIME_hf4", BLOCK_TIME_hf4, 12},
		{"MAINNET_BOOTSTRAP_DIFFICULTY", MAINNET_BOOTSTRAP_DIFFICULTY, 1200}, // 100 H/s * 12s
		{"MAINNET_BOOTSTRAP_DIFFICULTY_hf4", MAINNET_BOOTSTRAP_DIFFICULTY_hf4, 1200},
		{"MAINNET_MINIMUM_DIFFICULTY", MAINNET_MINIMUM_DIFFICULTY, 120},     // 10 H/s * 12s
		{"TESTNET_BOOTSTRAP_DIFFICULTY", TESTNET_BOOTSTRAP_DIFFICULTY, 120}, // 10 H/s * 12s
		{"TESTNET_MINIMUM_DIFFICULTY", TESTNET_MINIMUM_DIFFICULTY, 12},      // 1 H/s * 12s
		{"MINER_TX_AMOUNT_UNLOCK", MINER_TX_AMOUNT_UNLOCK, 10},              // ~120s
		{"NORMAL_TX_AMOUNT_UNLOCK", NORMAL_TX_AMOUNT_UNLOCK, 3},             // ~36s
		{"COIN_DIFFICULTY_TARGET", COIN_DIFFICULTY_TARGET, 53},              // 120*12/27 truncated
		{"COIN_MONEY_SUPPLY", COIN_MONEY_SUPPLY, 10000000000000000000},      // 10M COIN cap, unchanged
		{"GENESIS_REWARD_ATOMIC", GENESIS_REWARD_ATOMIC, 35184372088831},    // unchanged
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
	if Mainnet.P2P_Default_Port != 31202 || Mainnet.RPC_Default_Port != 31206 || Mainnet.Wallet_RPC_Default_Port != 31209 {
		t.Errorf("mainnet ports changed: %d/%d/%d", Mainnet.P2P_Default_Port, Mainnet.RPC_Default_Port, Mainnet.Wallet_RPC_Default_Port)
	}
}
