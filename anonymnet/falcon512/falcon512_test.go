package falcon512

import "testing"

func TestSignVerifyRoundtrip(t *testing.T) {
	pk, sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(pk) != PublicKeySize {
		t.Fatalf("public key %d bytes, want %d", len(pk), PublicKeySize)
	}
	if len(sk) != SecretKeySize {
		t.Fatalf("secret key %d bytes, want %d", len(sk), SecretKeySize)
	}
	// Classic Falcon-512 header bytes.
	if pk[0] != 0x09 || sk[0] != 0x59 {
		t.Fatalf("key headers pk=%#x sk=%#x, want 0x09/0x59", pk[0], sk[0])
	}
	msg := []byte("anonymcoin falcon-512 test message")
	sig, err := Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize {
		t.Fatalf("signature %d bytes, want %d", len(sig), SignatureSize)
	}
	if sig[0] != 0x39 {
		t.Fatalf("signature header %#x, want 0x39 (padded Falcon-512)", sig[0])
	}
	if !Verify(pk, msg, sig) {
		t.Fatal("valid signature rejected")
	}
}

func TestTamperRejection(t *testing.T) {
	pk, sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("transfer 10 COIN")
	sig, err := Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(pk, []byte("transfer 1000 COIN"), sig) {
		t.Fatal("signature accepted for different message")
	}
	bad := append([]byte{}, sig...)
	bad[100] ^= 0x01
	if Verify(pk, msg, bad) {
		t.Fatal("tampered signature accepted")
	}
	otherPK, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if Verify(otherPK, msg, sig) {
		t.Fatal("signature accepted under wrong public key")
	}
	if Verify(pk, msg, sig[:len(sig)-1]) {
		t.Fatal("truncated signature accepted")
	}
	if Verify(pk[:100], msg, sig) {
		t.Fatal("truncated public key accepted")
	}
}

func TestSignBadKey(t *testing.T) {
	if _, err := Sign([]byte("short"), []byte("msg")); err == nil {
		t.Fatal("expected error signing with short secret key")
	}
}
