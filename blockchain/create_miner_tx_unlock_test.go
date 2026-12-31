// Copyright 2017-2018 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package blockchain

import "testing"

import "github.com/deroproject/derosuite/address"
import "github.com/deroproject/derosuite/blockchain/inputmaturity"
import "github.com/deroproject/derosuite/config"
import "github.com/deroproject/derosuite/crypto"

// A miner reward created at height H must carry Unlock_Time H+10 and be
// rejected as immature before H+10 and spendable at H+10, through the same
// inputmaturity check the daemon applies to every ring member.
func Test_Create_Miner_TX_Unlock_Height(t *testing.T) {
	_, spend_public := crypto.NewKeyPair()
	_, view_public := crypto.NewKeyPair()
	miner := address.Address{
		Network:  config.Mainnet.Public_Address_Prefix,
		SpendKey: *spend_public,
		ViewKey:  *view_public,
	}

	const height = uint64(100)

	tx, err := Create_Miner_TX(0, height, 12345, miner, 0)
	if err != nil {
		t.Fatalf("Create_Miner_TX err %s", err)
	}
	if tx.Unlock_Time != height+10 {
		t.Fatalf("miner tx Unlock_Time = %d, want %d (height+10)", tx.Unlock_Time, height+10)
	}
	if tx.Unlock_Time != height+config.MINER_TX_AMOUNT_UNLOCK {
		t.Fatalf("miner tx Unlock_Time = %d, want height+MINER_TX_AMOUNT_UNLOCK %d",
			tx.Unlock_Time, height+config.MINER_TX_AMOUNT_UNLOCK)
	}

	tx2, err := Create_Miner_TX2(0, int64(height), miner)
	if err != nil {
		t.Fatalf("Create_Miner_TX2 err %s", err)
	}
	if tx2.Unlock_Time != height+10 {
		t.Fatalf("miner tx2 Unlock_Time = %d, want %d (height+10)", tx2.Unlock_Time, height+10)
	}

	// outputs_index stores miner outputs with SigType 0 and Unlock_Height 0;
	// maturity must still be height+10, with an early spend rejected.
	if inputmaturity.Is_Input_Mature(height+9, height, 0, 0) {
		t.Fatalf("miner output spendable at height+9, want locked (yellow)")
	}
	if !inputmaturity.Is_Input_Mature(height+10, height, 0, 0) {
		t.Fatalf("miner output locked at height+10, want spendable (green)")
	}
}
