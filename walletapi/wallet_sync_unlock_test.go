// Copyright 2017-2018 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package walletapi

import "compress/gzip"
import "encoding/json"
import "fmt"
import "net/http"
import "net/http/httptest"
import "os"
import "path/filepath"
import "testing"

import "github.com/vmihailenco/msgpack"

import "github.com/deroproject/derosuite/config"
import "github.com/deroproject/derosuite/crypto"
import "github.com/deroproject/derosuite/globals"

func test_wallet(t *testing.T) *Wallet {
	t.Helper()
	temp_db := filepath.Join(t.TempDir(), "anonymcoin_test_wallet.db")
	w, err := Create_Encrypted_Wallet(temp_db, "QWER", *crypto.RandomScalar())
	if err != nil {
		t.Fatalf("cannot create wallet err %s", err)
	}
	t.Cleanup(func() {
		w.Close_Encrypted_Wallet()
		os.Remove(temp_db)
	})
	return w
}

// miner_output_to_wallet builds a SigType 0 output paying this wallet, the
// way outputs_index stores a miner reward: Unlock_Height 0, maturity from
// Height + config.MINER_TX_AMOUNT_UNLOCK.
func miner_output_to_wallet(w *Wallet, height uint64, index_global uint64, amount uint64) globals.TX_Output_Data {
	addr := w.GetAddress()
	tx_secret, tx_public := crypto.NewKeyPair()
	derivation := crypto.KeyDerivation(&addr.ViewKey, tx_secret)
	vout_key := derivation.KeyDerivation_To_PublicKey(0, addr.SpendKey)

	var out globals.TX_Output_Data
	out.BLID = crypto.Hash(crypto.Keccak256([]byte(fmt.Sprintf("block-%d", height))))
	out.TXID = crypto.Hash(crypto.Keccak256([]byte(fmt.Sprintf("miner-tx-%d", height))))
	out.Tx_Public_Key = *tx_public
	out.InKey.Destination = vout_key
	out.Amount = amount
	out.SigType = 0
	out.Index_within_tx = 0
	out.Index_Global = index_global
	out.Height = height
	out.Unlock_Height = 0
	out.TopoHeight = int64(height)
	return out
}

func foreign_output(height uint64, index_global uint64) globals.TX_Output_Data {
	_, tx_public := crypto.NewKeyPair()
	_, vout_public := crypto.NewKeyPair()
	var out globals.TX_Output_Data
	out.BLID = crypto.Hash(crypto.Keccak256([]byte(fmt.Sprintf("block-%d", height))))
	out.TXID = crypto.Hash(crypto.Keccak256([]byte(fmt.Sprintf("foreign-tx-%d-%d", height, index_global))))
	out.Tx_Public_Key = *tx_public
	out.InKey.Destination = *vout_public
	out.Amount = 1
	out.SigType = 0
	out.Index_Global = index_global
	out.Height = height
	out.TopoHeight = int64(height)
	return out
}

// Yellow -> green in the wallet balance split: a miner reward at height 100
// is locked at chain height 109 and mature at 110. Outputs arriving out of
// order (concurrent sync workers) must never move wallet height backwards.
func Test_Wallet_Miner_Balance_Yellow_To_Green(t *testing.T) {
	w := test_wallet(t)
	const reward = uint64(300000000000) // 0.3 COIN in atomic units

	reward_output := miner_output_to_wallet(w, 100, 1000, reward)
	if _, ok := w.Add_Transaction_Record_Funds(&reward_output); !ok {
		t.Fatalf("miner output to wallet was not recorded")
	}

	// Advance the chain to 109 with someone else's output.
	at109 := foreign_output(109, 1001)
	w.Add_Transaction_Record_Funds(&at109)
	if w.Get_Height() != 109 {
		t.Fatalf("wallet height = %d, want 109", w.Get_Height())
	}
	mature, locked := w.Get_Balance()
	if mature != 0 || locked != reward {
		t.Fatalf("at height 109 mature=%d locked=%d, want mature=0 locked=%d (yellow)", mature, locked, reward)
	}

	// Height 110 = 100+10: reward turns green.
	at110 := foreign_output(110, 1002)
	w.Add_Transaction_Record_Funds(&at110)
	mature, locked = w.Get_Balance()
	if mature != reward || locked != 0 {
		t.Fatalf("at height 110 mature=%d locked=%d, want mature=%d locked=0 (green)", mature, locked, reward)
	}

	// A late, older output must not rewind height/index or the balance.
	old := foreign_output(50, 500)
	w.Add_Transaction_Record_Funds(&old)
	if w.Get_Height() != 110 {
		t.Fatalf("wallet height rewound to %d, want 110", w.Get_Height())
	}
	if w.Get_TopoHeight() != 110 {
		t.Fatalf("wallet topoheight rewound to %d, want 110", w.Get_TopoHeight())
	}
	if w.Get_Index_Global() != 1002 {
		t.Fatalf("wallet index_global rewound to %d, want 1002", w.Get_Index_Global())
	}
	mature, locked = w.Get_Balance()
	if mature != reward || locked != 0 {
		t.Fatalf("after out-of-order output mature=%d locked=%d, want mature=%d locked=0", mature, locked, reward)
	}
}

// Sync must not return until every output from the daemon has been
// processed: previously workers were never waited on, so height/balance
// raced in-flight outputs and the balance appeared frozen.
func Test_Sync_Wallet_With_Daemon_Drains_Workers(t *testing.T) {
	previous_config := globals.Config
	previous_arguments := globals.Arguments
	globals.Config = config.Mainnet
	if globals.Arguments == nil {
		globals.Arguments = map[string]interface{}{}
	}
	defer func() {
		globals.Config = previous_config
		globals.Arguments = previous_arguments
	}()

	w := test_wallet(t)
	const reward = uint64(300000000000)

	// 200 outputs, heights 1..110; our miner reward sits at height 100, so
	// by the time sync finishes (height 110) it must already be green.
	var outputs []globals.TX_Output_Data
	for i := uint64(0); i < 200; i++ {
		height := 1 + (i * 110 / 200)
		outputs = append(outputs, foreign_output(height, 2000+i))
	}
	outputs = append(outputs, miner_output_to_wallet(w, 100, 3000, reward))
	last := foreign_output(110, 3001)
	outputs = append(outputs, last)

	mux := http.NewServeMux()
	mux.HandleFunc("/json_rpc", func(rw http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		rw.Header().Set("Content-Type", "application/json")
		if req.Method == "get_info" {
			fmt.Fprintf(rw, `{"jsonrpc":"2.0","id":%s,"result":{"height":110,"topoheight":110,"testnet":false,"status":"OK"}}`, req.ID)
			return
		}
		fmt.Fprintf(rw, `{"jsonrpc":"2.0","id":%s,"result":{"block_header":{"hash":"%064d"},"status":"OK"}}`, req.ID, 0)
	})
	mux.HandleFunc("/getoutputs.bin", func(rw http.ResponseWriter, r *http.Request) {
		gz := gzip.NewWriter(rw)
		defer gz.Close()
		encoder := msgpack.NewEncoder(gz)
		for i := range outputs {
			if err := encoder.Encode(&outputs[i]); err != nil {
				t.Errorf("encoding output %d err %s", i, err)
				return
			}
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	w.Daemon_Endpoint = server.URL
	w.Sync_Wallet_With_Daemon()

	// No sleep/poll: sync returning must mean processing is complete.
	if w.Get_Height() != 110 || w.Get_TopoHeight() != 110 {
		t.Fatalf("after sync height=%d topoheight=%d, want 110/110", w.Get_Height(), w.Get_TopoHeight())
	}
	if w.Get_Index_Global() != 3001 {
		t.Fatalf("after sync index_global=%d, want 3001 (all outputs processed)", w.Get_Index_Global())
	}
	mature, locked := w.Get_Balance()
	if mature != reward || locked != 0 {
		t.Fatalf("after sync mature=%d locked=%d, want mature=%d locked=0", mature, locked, reward)
	}
}

// Wallet ahead of daemon and daemon unreachable must warn, not silently
// freeze: both paths return without touching height/balance, and the
// unreachable path records that a warning was shown for this outage.
func Test_Sync_Warnings_Wallet_Ahead_And_Daemon_Unreachable(t *testing.T) {
	previous_config := globals.Config
	previous_arguments := globals.Arguments
	globals.Config = config.Mainnet
	if globals.Arguments == nil {
		globals.Arguments = map[string]interface{}{}
	}
	defer func() {
		globals.Config = previous_config
		globals.Arguments = previous_arguments
	}()

	w := test_wallet(t)

	// Daemon unreachable (nothing listening on this port).
	w.Daemon_Endpoint = "http://127.0.0.1:1"
	if err := w.IsDaemonOnline(); err == nil {
		t.Fatalf("IsDaemonOnline against dead endpoint returned nil error")
	}
	w.RLock()
	warned := w.daemon_failure_warned
	w.RUnlock()
	if !warned {
		t.Fatalf("daemon-unreachable warning was not recorded")
	}
	w.Sync_Wallet_With_Daemon() // must return promptly, not hang or panic
	if w.Get_Height() != 0 {
		t.Fatalf("height changed during failed sync: %d", w.Get_Height())
	}

	// Wallet ahead of daemon: DetectSyncPoint must refuse with an error
	// naming both heights.
	mux := http.NewServeMux()
	mux.HandleFunc("/json_rpc", func(rw http.ResponseWriter, r *http.Request) {
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(rw, `{"jsonrpc":"2.0","id":%s,"result":{"height":10,"topoheight":10,"testnet":false,"status":"OK"}}`, req.ID)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	w.Lock()
	w.account.TopoHeight = 50
	w.account.Height = 50
	w.Unlock()
	w.Daemon_Endpoint = server.URL
	if _, err := w.DetectSyncPoint(); err == nil {
		t.Fatalf("DetectSyncPoint with wallet ahead of daemon returned nil error")
	} else {
		t.Logf("wallet-ahead error (expected): %s", err)
	}
	w.Sync_Wallet_With_Daemon() // warns and returns, height untouched
	if w.Get_Height() != 50 {
		t.Fatalf("height changed while wallet ahead of daemon: %d", w.Get_Height())
	}
}
