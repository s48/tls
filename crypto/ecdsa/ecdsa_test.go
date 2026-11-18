package ecdsa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"math/big"
	"testing"
)

func TestNamedVectors(t *testing.T) {
	for _, v := range namedVectors {
		if !Verify(v.curve, v.pub, v.r, v.s, v.h) {
			t.Errorf("%s: expected valid signature to verify", v.name)
		}
	}
}

func TestManyVectors(t *testing.T) {
	var wrong int
	for i, v := range manyVectors {
		got := Verify(v.curve, v.pub, v.r, v.s, v.h)
		if got != v.ok {
			wrong++
			if wrong < 10 {
				t.Errorf("case %d: curve=%v Verify=%v want=%v", i, v.curve, got, v.ok)
			}
		}
	}
	if 0 < wrong {
		t.Fatalf("%d/%d cases wrong", wrong, len(manyVectors))
	}
}

// -- r/s range-check refusals --

func TestRangeChecks(t *testing.T) {
	v := namedVectors[0] // a known-valid P-256 case
	cv := curveFor(v.curve)
	nb := cv.bytes

	zero := make([]byte, nb)
	nBytes := make([]byte, nb)
	bytesFromLimbs(nBytes, cv.n, nb)

	cases := []struct {
		name string
		r, s []byte
	}{
		{"r=0", zero, v.s},
		{"s=0", v.r, zero},
		{"r=n", nBytes, v.s},
		{"s=n", v.r, nBytes},
	}
	for _, c := range cases {
		if Verify(v.curve, v.pub, c.r, c.s, v.h) {
			t.Errorf("%s: expected refusal, got accept", c.name)
		}
	}
}

func bytesFromLimbs(out []byte, limbs []uint32, nb int) {
	nl := len(limbs)
	for i := 0; i < nl; i++ {
		b := (nl - 1 - i) * 4
		out[b] = byte(limbs[i] >> 24)
		out[b+1] = byte(limbs[i] >> 16)
		out[b+2] = byte(limbs[i] >> 8)
		out[b+3] = byte(limbs[i])
	}
	_ = nb
}

// -- cross-check against Go stdlib crypto/ecdsa (test code only) --

type ecdsaSigT struct{ R, S *big.Int }

func stdlibCurve(c CurveT) elliptic.Curve {
	if c == P384 {
		return elliptic.P384()
	}
	return elliptic.P256()
}

func uncompressedPoint(curve elliptic.Curve, x, y *big.Int) []byte {
	return elliptic.Marshal(curve, x, y)
}

func TestCrossCheckAgainstStdlib(t *testing.T) {
	for _, c := range []CurveT{P256, P384} {
		ec := stdlibCurve(c)
		priv, err := ecdsa.GenerateKey(ec, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub := uncompressedPoint(ec, priv.PublicKey.X, priv.PublicKey.Y)

		var hash []byte
		if c == P384 {
			h := sha512.Sum384([]byte("hello, ecdsa cross-check"))
			hash = h[:]
		} else {
			h := sha256.Sum256([]byte("hello, ecdsa cross-check"))
			hash = h[:]
		}

		r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
		if err != nil {
			t.Fatal(err)
		}
		nb := PointLen(c) / 2
		rb := make([]byte, nb)
		sb := make([]byte, nb)
		r.FillBytes(rb)
		s.FillBytes(sb)

		if !Verify(c, pub, rb, sb, hash) {
			t.Errorf("curve %v: valid stdlib-generated signature failed to verify", c)
		}

		// Reject: wrong hash.
		badHash := make([]byte, len(hash))
		copy(badHash, hash)
		badHash[0] ^= 0xFF
		if Verify(c, pub, rb, sb, badHash) {
			t.Errorf("curve %v: signature verified against wrong hash", c)
		}

		// Reject: tampered s.
		badS := make([]byte, len(sb))
		copy(badS, sb)
		badS[len(badS)-1] ^= 0x01
		if Verify(c, pub, rb, badS, hash) {
			t.Errorf("curve %v: signature verified with tampered s", c)
		}

		// Reject: wrong public key.
		priv2, _ := ecdsa.GenerateKey(ec, rand.Reader)
		pub2 := uncompressedPoint(ec, priv2.PublicKey.X, priv2.PublicKey.Y)
		if Verify(c, pub2, rb, sb, hash) {
			t.Errorf("curve %v: signature verified against wrong public key", c)
		}
	}
}

// Agreement test the other direction: have THIS package's Verify accept a
// DER-decoded, stdlib-signed signature, to make sure byte-level r/s handling
// (leading zeros, short values) matches a real-world DER signature shape.
func TestDERStyleSignature(t *testing.T) {
	ec := elliptic.P256()
	priv, _ := ecdsa.GenerateKey(ec, rand.Reader)
	pub := uncompressedPoint(ec, priv.PublicKey.X, priv.PublicKey.Y)
	h := sha256.Sum256([]byte("der shape test"))

	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(ecdsaSigT{R: r, S: s})
	if err != nil {
		t.Fatal(err)
	}
	var sig ecdsaSigT
	_, err = asn1.Unmarshal(der, &sig)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(P256, pub, sig.R.Bytes(), sig.S.Bytes(), h[:]) {
		t.Fatal("DER round-tripped signature failed to verify")
	}
}
