package walletapi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/deroproject/derosuite/anonymnet/falcon512"
)

// Falcon-512 wallet identity keys.
//
// Purpose and scope: these keys sign wallet messages AND every
// non-coinbase transaction the wallet creates. Consensus requires a
// valid Falcon-512 signature on each non-coinbase tx (see
// transaction/falcon.go): the tx Extra commits to this public key
// (signed by the RingCT signature) and the Falcon signature covers
// the whole transaction. This is a hybrid: ring signatures, key
// images and addresses remain the existing CryptoNote-style scheme.
//
// Persistence design: the key pair lives in the Account struct
// (FalconVersion/FalconPublicKey/FalconSecretKey, all `omitempty`), which
// Save_Wallet JSON-marshals and encrypts with the wallet master password
// (ChaCha20-Poly1305, see cipher.go/db.go) into Account_Encrypted. The
// secret key therefore never touches disk in plaintext. Because the
// fields are optional, wallet files created before Falcon support (fields
// absent) still load; Open_Encrypted_Wallet then generates a key pair and
// re-saves the wallet (one-time migration), so an old wallet gains a
// Falcon identity on first open with the new code.
//
// Limitation: the Falcon key pair is generated from OS randomness and is
// NOT derivable from the mnemonic recovery seed (the falcon512 package
// exposes no seeded key generation). Restoring a wallet from seed words
// creates a NEW Falcon identity; the old one is only in the old wallet
// file. Back up the wallet file if the Falcon identity matters.

// FalconKeyVersion is the current version tag stored with Falcon keys.
const FalconKeyVersion = 1

// hasValidFalconKeys reports whether the account already carries a
// complete, well-sized Falcon key pair. Caller must hold w's lock (or the
// wallet must not be shared yet, e.g. during creation).
func (w *Wallet) hasValidFalconKeys() bool {
	return w.account != nil &&
		w.account.FalconVersion == FalconKeyVersion &&
		len(w.account.FalconPublicKey) == falcon512.PublicKeySize &&
		len(w.account.FalconSecretKey) == falcon512.SecretKeySize
}

// generateFalconKeys creates a fresh key pair in memory. It does not save;
// the caller is responsible for persisting (Save_Wallet). Caller must hold
// w's lock or own the wallet exclusively.
func (w *Wallet) generateFalconKeys() error {
	pub, secret, err := falcon512.GenerateKey()
	if err != nil {
		return fmt.Errorf("walletapi: generating Falcon-512 keys: %w", err)
	}
	w.account.FalconVersion = FalconKeyVersion
	w.account.FalconPublicKey = pub
	w.account.FalconSecretKey = secret
	return nil
}

// EnsureFalconKeys makes sure the wallet has a Falcon-512 key pair,
// generating and persisting one if the wallet predates Falcon support.
// A partially present / corrupt key pair is an error rather than being
// silently replaced, so an existing identity is never lost unnoticed.
func (w *Wallet) EnsureFalconKeys() error {
	if w == nil || w.account == nil {
		return fmt.Errorf("walletapi: wallet not open")
	}
	if w.account.ViewOnly {
		return fmt.Errorf("walletapi: view-only wallets have no Falcon-512 signing identity")
	}
	w.Lock()
	if w.hasValidFalconKeys() {
		w.Unlock()
		return nil
	}
	if len(w.account.FalconPublicKey) != 0 || len(w.account.FalconSecretKey) != 0 ||
		w.account.FalconVersion != 0 {
		w.Unlock()
		return fmt.Errorf("walletapi: stored Falcon-512 keys are incomplete or corrupt (version %d, public %d bytes, secret %d bytes)",
			w.account.FalconVersion, len(w.account.FalconPublicKey), len(w.account.FalconSecretKey))
	}
	err := w.generateFalconKeys()
	w.Unlock()
	if err != nil {
		return err
	}
	return w.Save_Wallet()
}

// FalconPublicKey returns a copy of the wallet's Falcon-512 public key
// (897 bytes), generating/persisting a key pair first if needed.
func (w *Wallet) FalconPublicKey() ([]byte, error) {
	if err := w.EnsureFalconKeys(); err != nil {
		return nil, err
	}
	w.RLock()
	defer w.RUnlock()
	pub := make([]byte, len(w.account.FalconPublicKey))
	copy(pub, w.account.FalconPublicKey)
	return pub, nil
}

// FalconFingerprint returns the SHA-256 fingerprint (hex) of a Falcon
// public key: a short, stable identifier for display/comparison.
func FalconFingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])
}

// FalconAddress returns this wallet's Falcon identity string,
// "falcon512:<sha256 fingerprint hex>", plus the full public key hex.
// This is an identity label for message signing only; it is NOT a chain
// address and cannot receive funds.
func (w *Wallet) FalconAddress() (address string, publicKeyHex string, err error) {
	pub, err := w.FalconPublicKey()
	if err != nil {
		return "", "", err
	}
	return "falcon512:" + FalconFingerprint(pub), hex.EncodeToString(pub), nil
}

// FalconSign signs msg with the wallet's Falcon-512 secret key and
// returns the 666-byte padded signature and the public key. Signing is
// randomized: repeated signatures over the same message differ.
func (w *Wallet) FalconSign(msg []byte) (signature []byte, publicKey []byte, err error) {
	if err := w.EnsureFalconKeys(); err != nil {
		return nil, nil, err
	}
	w.RLock()
	secret := make([]byte, len(w.account.FalconSecretKey))
	copy(secret, w.account.FalconSecretKey)
	publicKey = make([]byte, len(w.account.FalconPublicKey))
	copy(publicKey, w.account.FalconPublicKey)
	w.RUnlock()

	signature, err = falcon512.Sign(secret, msg)
	if err != nil {
		return nil, nil, fmt.Errorf("walletapi: Falcon-512 sign: %w", err)
	}
	return signature, publicKey, nil
}

// FalconVerify reports whether signature is a valid Falcon-512 signature
// of msg under publicKey. It needs no wallet, so anyone can verify.
func FalconVerify(publicKey, msg, signature []byte) bool {
	return falcon512.Verify(publicKey, msg, signature)
}
