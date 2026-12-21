package walletapi

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/deroproject/derosuite/crypto"
	"github.com/deroproject/derosuite/crypto/ringct"
	"github.com/deroproject/derosuite/transaction"
)

// Wallet-created transactions must automatically carry a valid
// Falcon-512 consensus signature that survives serialization, and
// tampered/stripped copies must be rejected by VerifyFalcon (the
// check nodes run in mempool admission and block validation).
func TestWalletTxCarriesFalconSignature(t *testing.T) {
	temp_db := filepath.Join(os.TempDir(), "anonymcoin_falcon_tx_test_wallet.db")
	os.Remove(temp_db)
	defer os.Remove(temp_db)

	w, err := Create_Encrypted_Wallet(temp_db, "QWER", *crypto.RandomScalar())
	if err != nil {
		t.Fatalf("create wallet: %s", err)
	}

	txw := TX_Wallet_Data{WAmount: 4000000000000}
	txw.TXdata.Index_Global = 739
	txw.TXdata.Height = 730
	txw.WKey.Destination = crypto.HexToKey("dbdfd2a3e9da6911b0a3e37e8e448f2de2477f81760585c2f197736bac127e0f")
	txw.WKey.Mask = crypto.HexToKey("01e4e85ab0b5e30dd86b5356f0f6b4177738b9e6b32041c4e4781a2f26083101")
	txw.WKimage = crypto.HexToKey("bf4fb29ebc2be8f487c2dd9a6c260aa08acc8aabc6d41e71410533635129a6cf")
	txw.TXdata.InKey.Destination = crypto.HexToKey("ed0da9e74d240088a07909ea354b8d140b753642e25495e0931b4623b25ff523")
	txw.TXdata.InKey.Mask = crypto.HexToKey("dbddab6c6b3063074e7cfd1a7f83f184ad78e92c8ff25118c0ed4edc77015948")

	receiver, _ := Generate_Keys_From_Random()
	outs := []ringct.Output_info{
		{Amount: txw.WAmount, Public_Spend_Key: receiver.GetAddress().SpendKey, Public_View_Key: receiver.GetAddress().ViewKey},
	}
	ins := []ringct.Input_info{{Amount: txw.WAmount, Key_image: crypto.Hash(txw.WKimage), Sk: txw.WKey, Index_Global: txw.TXdata.Index_Global}}
	ins[0].Ring_Members = append(ins[0].Ring_Members, txw.TXdata.Index_Global)
	ins[0].Pubs = append(ins[0].Pubs, txw.TXdata.InKey)
	for j := uint64(0); j < 5; j++ {
		ins[0].Ring_Members = append(ins[0].Ring_Members, txw.TXdata.Index_Global+j+1)
		ins[0].Pubs = append(ins[0].Pubs, ringct.CtKey{Destination: *crypto.RandomScalar(), Mask: *crypto.RandomScalar()})
	}

	tx := w.Create_TX_v2(ins, outs, 0, 0, nil, true)

	if err := tx.VerifyFalcon(); err != nil {
		t.Fatalf("wallet tx Falcon verification failed: %s", err)
	}
	pub, err := w.FalconPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tx.FalconPublicKey, pub) {
		t.Fatal("tx Falcon pubkey is not the wallet Falcon pubkey")
	}
	if !tx.RctSignature.Verify() {
		t.Fatal("ring signature verification failed")
	}

	// serialization roundtrip preserves Falcon fields and validity
	serialized := tx.Serialize()
	var tx2 transaction.Transaction
	if err := tx2.DeserializeHeader(serialized); err != nil {
		t.Fatalf("deserialize: %s", err)
	}
	if err := tx2.VerifyFalcon(); err != nil {
		t.Fatalf("roundtripped tx Falcon verification failed: %s", err)
	}
	if tx2.GetHash() != tx.GetHash() {
		t.Fatal("tx hash changed across serialization roundtrip")
	}

	// stripped trailer (old-format tx) must be rejected
	var tx3 transaction.Transaction
	if err := tx3.DeserializeHeader(serialized[:len(serialized)-transaction.FalconTrailerSize]); err != nil {
		t.Fatalf("deserialize stripped: %s", err)
	}
	if err := tx3.VerifyFalcon(); err == nil {
		t.Fatal("old-format tx without Falcon signature accepted")
	}

	// tampered signature byte must be rejected
	tampered := append([]byte(nil), serialized...)
	tampered[len(tampered)-1] ^= 0xff
	var tx4 transaction.Transaction
	if err := tx4.DeserializeHeader(tampered); err != nil {
		t.Fatalf("deserialize tampered: %s", err)
	}
	if err := tx4.VerifyFalcon(); err == nil {
		t.Fatal("tampered Falcon signature accepted")
	}
}
