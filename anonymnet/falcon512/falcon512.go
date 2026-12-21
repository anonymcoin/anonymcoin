// Package falcon512 provides Falcon-512 post-quantum signatures:
// 897-byte public keys, 1281-byte secret keys, and fixed 666-byte
// signatures in Falcon's padded format.
//
// Implementation: this is real Falcon, not a placeholder. The
// lattice signature code is Thomas Pornin's pure-Go FN-DSA
// implementation (github.com/pornin/go-fn-dsa v0.1.0, released into
// the public domain), vendored in-tree under internal/fndsa with
// its upstream tests, including known-answer tests. This wrapper
// invokes it in its original-Falcon mode (hash-to-point is
// SHAKE256(nonce || message), header bytes 0x09/0x59/0x39 for
// public key / secret key / signature), i.e. classic Falcon-512 as
// submitted to NIST, not the prospective FN-DSA domain-separated
// variant. See STATUS.md in this directory for the exact status,
// caveats, and what has and has not been verified.
package falcon512

import (
	"crypto"
	"fmt"

	"github.com/deroproject/derosuite/anonymnet/falcon512/internal/fndsa"
)

// Falcon-512 encoded sizes, in bytes.
const (
	PublicKeySize = 897
	SecretKeySize = 1281
	// SignatureSize is the fixed size of a Falcon-512 signature in
	// padded format (the compressed format averages ~666 bytes and
	// is variable-length; padded is always exactly 666).
	SignatureSize = 666
)

// logn is log2 of the Falcon degree: 2^9 = 512.
const logn = 9

// falconModeID selects the original Falcon hash-to-point in the
// vendored implementation (see internal/fndsa util.go).
const falconModeID = crypto.Hash(0xFFFFFFFF)

// GenerateKey creates a new Falcon-512 key pair using the operating
// system's cryptographic RNG.
func GenerateKey() (publicKey, secretKey []byte, err error) {
	secretKey, publicKey, err = fndsa.KeyGen(logn, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("falcon512: key generation: %w", err)
	}
	if len(publicKey) != PublicKeySize || len(secretKey) != SecretKeySize {
		return nil, nil, fmt.Errorf("falcon512: unexpected key sizes pk=%d sk=%d",
			len(publicKey), len(secretKey))
	}
	return publicKey, secretKey, nil
}

// Sign signs msg with a Falcon-512 secret key and returns a
// 666-byte padded-format signature. Signing is randomized; two
// signatures over the same message differ.
func Sign(secretKey, msg []byte) ([]byte, error) {
	if len(secretKey) != SecretKeySize {
		return nil, fmt.Errorf("falcon512: secret key is %d bytes, want %d",
			len(secretKey), SecretKeySize)
	}
	sig, err := fndsa.Sign(nil, secretKey, fndsa.DOMAIN_NONE, falconModeID, msg)
	if err != nil {
		return nil, fmt.Errorf("falcon512: sign: %w", err)
	}
	if len(sig) != SignatureSize {
		return nil, fmt.Errorf("falcon512: unexpected signature size %d", len(sig))
	}
	return sig, nil
}

// Verify reports whether sig is a valid Falcon-512 signature of msg
// under publicKey. Malformed keys or signatures return false.
func Verify(publicKey, msg, sig []byte) bool {
	if len(publicKey) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	return fndsa.Verify(publicKey, fndsa.DOMAIN_NONE, falconModeID, msg, sig)
}
