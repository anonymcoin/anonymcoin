package transaction

import (
	"testing"

	"github.com/deroproject/derosuite/anonymnet/falcon512"
	"github.com/deroproject/derosuite/crypto"
)

func makeFalconTestTx(pub []byte) *Transaction {
	var tx Transaction
	tx.Version = 3
	tx.Vin = []Txin_v{Txin_to_key{Amount: 0, Key_offsets: []uint64{1, 2, 3, 4, 5, 6}}}
	var k crypto.Key
	k[0] = 7
	tx.Vout = []Tx_out{{Amount: 0, Target: Txout_to_key{Key: k}}}
	tx.Extra_map = map[EXTRA_TAG]interface{}{}
	var txpk crypto.Key
	txpk[0] = 9
	tx.Extra_map[TX_PUBLIC_KEY] = txpk
	tx.PaymentID_map = map[EXTRA_TAG]interface{}{}
	if pub != nil {
		tx.Extra_map[TX_EXTRA_FALCON_PUBKEY_HASH] = FalconPubkeyHash(pub)
	}
	tx.Extra = tx.Serialize_Extra()
	return &tx
}

func TestFalconTxSignVerify(t *testing.T) {
	pub, secret, err := falcon512.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tx := makeFalconTestTx(pub)
	if err := tx.SignFalcon(secret, pub); err != nil {
		t.Fatal(err)
	}
	if err := tx.VerifyFalcon(); err != nil {
		t.Fatalf("valid Falcon tx rejected: %s", err)
	}
	if len(tx.FalconPublicKey) != 897 || len(tx.FalconSignature) != 666 {
		t.Fatalf("sizes pub=%d sig=%d", len(tx.FalconPublicKey), len(tx.FalconSignature))
	}
}

func TestFalconTxMissingRejected(t *testing.T) {
	pub, _, err := falcon512.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tx := makeFalconTestTx(pub) // commitment present, no signature
	if err := tx.VerifyFalcon(); err == nil {
		t.Fatal("unsigned tx accepted")
	}
	tx2 := makeFalconTestTx(nil) // no commitment at all
	if err := tx2.VerifyFalcon(); err == nil {
		t.Fatal("tx without commitment accepted")
	}
}

func TestFalconTxTamperedRejected(t *testing.T) {
	pub, secret, err := falcon512.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tx := makeFalconTestTx(pub)
	if err := tx.SignFalcon(secret, pub); err != nil {
		t.Fatal(err)
	}
	tx.Unlock_Time = 12345 // tamper after signing
	if err := tx.VerifyFalcon(); err == nil {
		t.Fatal("tampered tx accepted")
	}
}

func TestFalconTxWrongKeyRejected(t *testing.T) {
	pub, secret, err := falcon512.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub2, secret2, err := falcon512.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// commitment is for pub, but signed/attached key is pub2
	tx := makeFalconTestTx(pub)
	if err := tx.SignFalcon(secret2, pub2); err != nil {
		t.Fatal(err)
	}
	if err := tx.VerifyFalcon(); err == nil {
		t.Fatal("wrong-key tx accepted (commitment mismatch)")
	}
	// commitment for pub2, signature made with secret (pub) but pub2 attached
	tx = makeFalconTestTx(pub2)
	sig, err := falcon512.Sign(secret, tx.FalconSigningBytes())
	if err != nil {
		t.Fatal(err)
	}
	tx.FalconPublicKey = pub2
	tx.FalconSignature = sig
	if err := tx.VerifyFalcon(); err == nil {
		t.Fatal("bad signature accepted")
	}
}

func TestFalconCoinbaseExempt(t *testing.T) {
	var tx Transaction
	tx.Version = 3
	tx.Vin = []Txin_v{Txin_gen{Height: 0}}
	var k crypto.Key
	tx.Vout = []Tx_out{{Amount: 1, Target: Txout_to_key{Key: k}}}
	if err := tx.VerifyFalcon(); err != nil {
		t.Fatalf("coinbase should be exempt: %s", err)
	}
}
