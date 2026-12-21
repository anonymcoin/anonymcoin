package walletapi

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derosuite/anonymnet/falcon512"
)

// Falcon-512 wallet identity: keygen on creation, sign/verify roundtrip,
// tampering fails, keys survive save/load, and a pre-Falcon (old-format)
// wallet still loads and is migrated.
func Test_Wallet_Falcon512(t *testing.T) {
	temp_db := filepath.Join(os.TempDir(), "anonymcoin_falcon_test_wallet.db")
	os.Remove(temp_db)
	defer os.Remove(temp_db)

	w, err := Create_Encrypted_Wallet_Random(temp_db, "QWER")
	if err != nil {
		t.Fatalf("Cannot create encrypted wallet, err %s", err)
	}

	// keygen: fresh wallet already carries a well-sized key pair
	pub, err := w.FalconPublicKey()
	if err != nil {
		t.Fatalf("FalconPublicKey err %s", err)
	}
	if len(pub) != falcon512.PublicKeySize {
		t.Fatalf("public key %d bytes, want %d", len(pub), falcon512.PublicKeySize)
	}
	if len(w.account.FalconSecretKey) != falcon512.SecretKeySize {
		t.Fatalf("secret key %d bytes, want %d", len(w.account.FalconSecretKey), falcon512.SecretKeySize)
	}
	if w.account.FalconVersion != FalconKeyVersion {
		t.Fatalf("falcon version %d, want %d", w.account.FalconVersion, FalconKeyVersion)
	}
	address, pubHex, err := w.FalconAddress()
	if err != nil {
		t.Fatalf("FalconAddress err %s", err)
	}
	if !strings.HasPrefix(address, "falcon512:") || len(pubHex) != 2*falcon512.PublicKeySize {
		t.Fatalf("bad falcon address %q pubhex len %d", address, len(pubHex))
	}

	// sign/verify roundtrip
	msg := []byte("ola mundo, eu sou o Iury Lee")
	sig, signPub, err := w.FalconSign(msg)
	if err != nil {
		t.Fatalf("FalconSign err %s", err)
	}
	if len(sig) != falcon512.SignatureSize {
		t.Fatalf("signature %d bytes, want %d", len(sig), falcon512.SignatureSize)
	}
	if !bytes.Equal(signPub, pub) {
		t.Fatalf("signing public key differs from wallet public key")
	}
	if !FalconVerify(pub, msg, sig) {
		t.Fatalf("valid signature did not verify")
	}

	// tampered message / signature must fail
	if FalconVerify(pub, []byte("ola mundo, eu sou outro"), sig) {
		t.Fatalf("tampered message verified")
	}
	badSig := make([]byte, len(sig))
	copy(badSig, sig)
	badSig[100] ^= 0xff
	if FalconVerify(pub, msg, badSig) {
		t.Fatalf("tampered signature verified")
	}

	secretBefore := make([]byte, len(w.account.FalconSecretKey))
	copy(secretBefore, w.account.FalconSecretKey)
	w.Close_Encrypted_Wallet()

	// save/load preserves the exact Falcon keys
	w, err = Open_Encrypted_Wallet(temp_db, "QWER")
	if err != nil {
		t.Fatalf("Cannot reopen wallet, err %s", err)
	}
	pubAfter, err := w.FalconPublicKey()
	if err != nil {
		t.Fatalf("FalconPublicKey after reopen err %s", err)
	}
	if !bytes.Equal(pubAfter, pub) || !bytes.Equal(w.account.FalconSecretKey, secretBefore) {
		t.Fatalf("Falcon keys changed across save/load")
	}
	if !FalconVerify(pubAfter, msg, sig) {
		t.Fatalf("signature no longer verifies after reopen")
	}

	// old-format wallet: strip Falcon fields and persist, as a
	// pre-Falcon wallet file would look; it must still load and be
	// migrated to a fresh Falcon identity on open
	w.account.FalconVersion = 0
	w.account.FalconPublicKey = nil
	w.account.FalconSecretKey = nil
	if err := w.Save_Wallet(); err != nil {
		t.Fatalf("Save_Wallet (old format) err %s", err)
	}
	w.Close_Encrypted_Wallet()

	w, err = Open_Encrypted_Wallet(temp_db, "QWER")
	if err != nil {
		t.Fatalf("Old-format wallet did not load, err %s", err)
	}
	migratedPub, err := w.FalconPublicKey()
	if err != nil {
		t.Fatalf("FalconPublicKey after migration err %s", err)
	}
	if len(migratedPub) != falcon512.PublicKeySize {
		t.Fatalf("migrated public key %d bytes", len(migratedPub))
	}
	sig2, _, err := w.FalconSign(msg)
	if err != nil {
		t.Fatalf("FalconSign after migration err %s", err)
	}
	if !FalconVerify(migratedPub, msg, sig2) {
		t.Fatalf("migrated wallet signature did not verify")
	}
	w.Close_Encrypted_Wallet()
}

// The stored account JSON of a pre-Falcon wallet has no falcon_* fields;
// unmarshalling it must succeed with zero Falcon fields.
func Test_Falcon_OldAccountJSON(t *testing.T) {
	oldJSON := []byte(`{"keys":{},"seedlanguage":"English","feesmultiplier":1.5,"mixin":5,"viewonly":false}`)
	var account Account
	if err := json.Unmarshal(oldJSON, &account); err != nil {
		t.Fatalf("old account JSON did not unmarshal: %s", err)
	}
	if account.FalconVersion != 0 || account.FalconPublicKey != nil || account.FalconSecretKey != nil {
		t.Fatalf("old account JSON should have empty Falcon fields, got version %d pub %d secret %d",
			account.FalconVersion, len(account.FalconPublicKey), len(account.FalconSecretKey))
	}
	// and a new account omits empty Falcon fields when serialised
	out, err := json.Marshal(&account)
	if err != nil {
		t.Fatalf("marshal err %s", err)
	}
	if strings.Contains(string(out), "falcon") {
		t.Fatalf("empty Falcon fields should be omitted, got %s", out)
	}
}
