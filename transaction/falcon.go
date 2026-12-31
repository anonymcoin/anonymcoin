// Copyright 2026 Iury Lee (Anonymcoin). Original DERO Project credits preserved.
// Falcon-512 consensus transaction signatures for Anonymcoin.
//
// Design (hybrid, see CHANGELOG_ANONYMCOIN.md):
//   - Every non-coinbase transaction carries a Falcon-512 public key
//     (897 bytes) and signature (666 bytes) in a trailer after the
//     RingCT signature: [0x01 version][pubkey][signature].
//   - The transaction Extra contains TX_EXTRA_FALCON_PUBKEY_HASH:
//     Keccak256(falcon_pubkey). Extra is part of the tx prefix, which
//     the existing RingCT signature signs, so the classical spend
//     signature commits to exactly one Falcon key.
//   - The Falcon signature is over FalconSigningBytes(): the full
//     serialized transaction without the Falcon trailer (header +
//     RingCT base + RingCT prunable), domain-separated.
//   - Nodes reject non-coinbase transactions with a missing/invalid
//     Falcon signature or a pubkey that does not match the Extra
//     commitment, in mempool admission and block validation
//     (Verify_Transaction_NonCoinbase).
//   - Coinbase/genesis are exempt: they have no sender spending
//     inputs; their validity comes from PoW/emission rules.
//
// Honest scope: this is a hybrid. The Anonymcoin ring signature
// (CryptoNote/MLSAG lineage, domain-separated under
// "Anonymcoin-Spend-v1" so it is distinct from and incompatible
// with Dero's) proves spend authority; Falcon-512 adds post-quantum
// authentication that the transaction, as committed, was authorized
// by the holder of the committed Falcon key and cannot be altered
// afterwards. A future quantum attacker who breaks the classical
// scheme could still forge the classical part with their own Falcon
// key; fully quantum-proof spends would require replacing the ring
// signature with a post-quantum anonymous scheme. Both signatures
// are required; neither alone suffices.
package transaction

import (
	"bytes"
	"fmt"

	"github.com/deroproject/derosuite/anonymnet/falcon512"
	"github.com/deroproject/derosuite/crypto"
)

// FalconTrailerVersion is the version byte of the Falcon trailer.
const FalconTrailerVersion = byte(0x01)

// FalconTrailerSize is the exact serialized size of the trailer.
const FalconTrailerSize = 1 + falcon512.PublicKeySize + falcon512.SignatureSize

var falconDomain = []byte("Anonymcoin Falcon-512 tx signature v1\x00")

// FalconPubkeyHash is the commitment stored in tx Extra.
func FalconPubkeyHash(pubkey []byte) crypto.Hash {
	return crypto.Keccak256(pubkey)
}

// FalconSigningBytes returns the canonical bytes the Falcon
// signature covers: domain separator + serialized tx without the
// Falcon trailer.
func (tx *Transaction) FalconSigningBytes() []byte {
	buf := make([]byte, 0, len(falconDomain)+4096)
	buf = append(buf, falconDomain...)
	buf = append(buf, tx.SerializeHeader()...)
	if tx.RctSignature != nil {
		buf = append(buf, tx.RctSignature.SerializeBase()...)
		buf = append(buf, tx.RctSignature.SerializePrunable()...)
	}
	return buf
}

// SignFalcon signs the transaction with the given Falcon-512 key
// pair and attaches pubkey+signature. The caller must already have
// placed FalconPubkeyHash(pubkey) in Extra (Extra_map
// TX_EXTRA_FALCON_PUBKEY_HASH) and serialized Extra before the
// RingCT signature was created, so the Anonymcoin ring signature commits
// to this Falcon key.
func (tx *Transaction) SignFalcon(secretKey, pubkey []byte) error {
	if len(pubkey) != falcon512.PublicKeySize {
		return fmt.Errorf("falcon: public key %d bytes, want %d", len(pubkey), falcon512.PublicKeySize)
	}
	sig, err := falcon512.Sign(secretKey, tx.FalconSigningBytes())
	if err != nil {
		return err
	}
	tx.FalconPublicKey = append([]byte(nil), pubkey...)
	tx.FalconSignature = sig
	return nil
}

// VerifyFalcon checks the consensus Falcon-512 requirement for a
// non-coinbase transaction. Coinbase transactions are exempt and
// return nil. Any missing/invalid element is an error.
func (tx *Transaction) VerifyFalcon() error {
	if len(tx.Vin) > 0 && tx.IsCoinbase() {
		return nil
	}
	if len(tx.FalconPublicKey) != falcon512.PublicKeySize {
		return fmt.Errorf("falcon: missing/invalid public key (%d bytes)", len(tx.FalconPublicKey))
	}
	if len(tx.FalconSignature) != falcon512.SignatureSize {
		return fmt.Errorf("falcon: missing/invalid signature (%d bytes)", len(tx.FalconSignature))
	}
	if !tx.Parse_Extra() {
		return fmt.Errorf("falcon: tx extra does not parse")
	}
	commitment, ok := tx.Extra_map[TX_EXTRA_FALCON_PUBKEY_HASH].(crypto.Hash)
	if !ok {
		return fmt.Errorf("falcon: missing pubkey-hash commitment in tx extra")
	}
	if commitment != FalconPubkeyHash(tx.FalconPublicKey) {
		return fmt.Errorf("falcon: public key does not match extra commitment")
	}
	if !falcon512.Verify(tx.FalconPublicKey, tx.FalconSigningBytes(), tx.FalconSignature) {
		return fmt.Errorf("falcon: signature verification failed")
	}
	return nil
}

// serializeFalconTrailer returns the trailer bytes, or nil for
// coinbase / unsigned transactions.
func (tx *Transaction) serializeFalconTrailer() []byte {
	if len(tx.FalconPublicKey) != falcon512.PublicKeySize || len(tx.FalconSignature) != falcon512.SignatureSize {
		return nil
	}
	buf := bytes.NewBuffer(make([]byte, 0, FalconTrailerSize))
	buf.WriteByte(FalconTrailerVersion)
	buf.Write(tx.FalconPublicKey)
	buf.Write(tx.FalconSignature)
	return buf.Bytes()
}

// parseFalconTrailer parses trailing bytes after the RingCT
// signature. Empty trailing bytes leave the fields empty (consensus
// verification then rejects non-coinbase txs); malformed trailing
// bytes are an error.
func (tx *Transaction) parseFalconTrailer(rest []byte) error {
	if len(rest) == 0 {
		return nil
	}
	if len(rest) != FalconTrailerSize {
		return fmt.Errorf("falcon: trailing %d bytes, want 0 or %d", len(rest), FalconTrailerSize)
	}
	if rest[0] != FalconTrailerVersion {
		return fmt.Errorf("falcon: unknown trailer version %d", rest[0])
	}
	tx.FalconPublicKey = append([]byte(nil), rest[1:1+falcon512.PublicKeySize]...)
	tx.FalconSignature = append([]byte(nil), rest[1+falcon512.PublicKeySize:]...)
	return nil
}
