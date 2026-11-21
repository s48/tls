package curve25519

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

func decode(t *testing.T, s string) [32]byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	var out [32]byte
	if len(b) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(b))
	}
	copy(out[:], b)
	return out
}

// RFC 7748 section 5.2.
func TestRFC7748Vectors(t *testing.T) {
	cases := []struct {
		scalar, pointT, result string
	}{
		{
			"a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
			"e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
			"c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
		},
		{
			"4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
			"e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
			"95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
		},
	}

	for i, c := range cases {
		scalar := decode(t, c.scalar)
		pointT := decode(t, c.pointT)
		want := decode(t, c.result)
		got := X25519(scalar, pointT)
		if got != want {
			t.Errorf("case %d: got %x, want %x", i, got, want)
		}
	}
}

// RFC 7748 section 5.2 iterated self-test.
func TestRFC7748Iterated(t *testing.T) {
	k := [32]byte{9}
	u := [32]byte{9}

	step := func() {
		next := X25519(k, u)
		u = k
		k = next
	}

	for i := 0; i < 1; i++ {
		step()
	}
	want1 := decode(t, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
	if k != want1 {
		t.Fatalf("after 1 iteration: got %x, want %x", k, want1)
	}

	for i := 1; i < 1000; i++ {
		step()
	}
	want1000 := decode(t, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
	if k != want1000 {
		t.Fatalf("after 1000 iterations: got %x, want %x", k, want1000)
	}

	if testing.Short() {
		return
	}
	for i := 1000; i < 1000000; i++ {
		step()
	}
	want1000000 := decode(t, "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424")
	if k != want1000000 {
		t.Fatalf("after 1000000 iterations: got %x, want %x", k, want1000000)
	}
}

// Cross-check real two-party key agreement against Go's stdlib crypto/ecdh.
func TestAgreementWithStdlib(t *testing.T) {
	for i := 0; i < 20; i++ {
		var aSecret, bSecret [32]byte
		rand.Read(aSecret[:])
		rand.Read(bSecret[:])
		aSecret = trimScalar(aSecret)
		bSecret = trimScalar(bSecret)

		aPub := X25519PublicKey(aSecret)
		bPub := X25519PublicKey(bSecret)

		ours1 := X25519(aSecret, bPub)
		ours2 := X25519(bSecret, aPub)
		if ours1 != ours2 {
			t.Fatalf("iteration %d: our own two sides disagree", i)
		}

		curve := ecdh.X25519()
		aPriv, err := curve.NewPrivateKey(aSecret[:])
		if err != nil {
			t.Fatalf("stdlib rejected our A private key: %v", err)
		}
		bPriv, err := curve.NewPrivateKey(bSecret[:])
		if err != nil {
			t.Fatalf("stdlib rejected our B private key: %v", err)
		}

		if !bytesEqual(aPriv.PublicKey().Bytes(), aPub[:]) {
			t.Fatalf("iteration %d: our public key for A disagrees with stdlib", i)
		}
		if !bytesEqual(bPriv.PublicKey().Bytes(), bPub[:]) {
			t.Fatalf("iteration %d: our public key for B disagrees with stdlib", i)
		}

		stdShared, err := aPriv.ECDH(bPriv.PublicKey())
		if err != nil {
			t.Fatalf("stdlib ECDH failed: %v", err)
		}
		if !bytesEqual(stdShared, ours1[:]) {
			t.Fatalf("iteration %d: shared secret disagrees with stdlib", i)
		}
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// BenchmarkX25519 measures one full X25519 call -- the Montgomery
// ladder end to end, not just the underlying field multiply (see
// crypto/bignum's own BenchmarkMulModOld/BenchmarkMulModMont for
// that number in isolation).
func BenchmarkX25519(b *testing.B) {
	var scalar, point [32]byte
	rand.Read(scalar[:])
	point[0] = 9

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		X25519(scalar, point)
	}
}
