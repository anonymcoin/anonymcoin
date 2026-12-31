package ringct

import (
	"testing"

	"github.com/deroproject/derosuite/crypto"
)

// Anonymcoin ring signature: valid under Anonymcoin domain, invalid
// under old (Dero) domain and vice versa, tampering fails, and the
// Anonymcoin key image differs from the old-domain key image.
func TestAnonymcoinSpendDomainSeparation(t *testing.T) {
	cols, rows, index := 4, 2, 1
	pk := make([][]crypto.Key, cols)
	var xx []crypto.Key
	for i := 0; i < cols; i++ {
		pk[i] = make([]crypto.Key, rows)
		for j := 0; j < rows; j++ {
			sk := crypto.SkGen()
			pk[i][j] = *sk.PublicKey()
			if i == index {
				xx = append(xx, sk)
			}
		}
	}
	message := crypto.Key(crypto.Keccak256([]byte("anonymcoin spend test")))

	sig := MLSAG_Gen(message, pk, xx, index, 1)
	if !MLSAG_Ver(message, pk, &sig, 1, nil) {
		t.Fatalf("Anonymcoin ring signature must verify under Anonymcoin domain")
	}
	if mlsagVer(message, pk, &sig, 1, nil, false) {
		t.Fatalf("Anonymcoin ring signature must NOT verify under old Dero domain")
	}

	oldSig := mlsagGen(message, pk, xx, index, 1, false)
	if !mlsagVer(message, pk, &oldSig, 1, nil, false) {
		t.Fatalf("old-domain signature should verify under old domain (test sanity)")
	}
	if MLSAG_Ver(message, pk, &oldSig, 1, nil) {
		t.Fatalf("old Dero-domain signature must NOT verify as Anonymcoin spend")
	}

	tampered := sig
	tampered.ss = make([][]crypto.Key, len(sig.ss))
	for i := range sig.ss {
		tampered.ss[i] = append([]crypto.Key(nil), sig.ss[i]...)
	}
	tampered.ss[0][0][0] ^= 1
	if MLSAG_Ver(message, pk, &tampered, 1, nil) {
		t.Fatalf("tampered Anonymcoin ring signature must fail")
	}

	// Key image: Anonymcoin domain differs from old domain, and the
	// signature's key image matches GenerateKeyImage (wallet path).
	ki := crypto.GenerateKeyImage(pk[index][0], xx[0])
	if ki != sig.II[0] {
		t.Fatalf("wallet key image does not match ring signature key image")
	}
	oldHi := pk[index][0].HashToPoint()
	oldKI := *crypto.ScalarMultKey(&oldHi, &xx[0])
	if ki == oldKI {
		t.Fatalf("Anonymcoin key image must differ from old Dero key image")
	}
}
