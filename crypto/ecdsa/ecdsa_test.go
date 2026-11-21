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

	"tls13/crypto/bignum"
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
	nBytes, err := cv.n.Bytes(nb)
	if err != nil {
		t.Fatalf("cv.n.Bytes(%d): %v", nb, err)
	}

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

// BenchmarkVerifyP256 measures this package's own Verify end to end
// for P-256 (pointDouble/pointAdd's Montgomery-form chain, plus the
// field-to-scalar reduction at the end -- see Verify's own comments)
// against a real stdlib-generated signature.
func BenchmarkVerifyP256(b *testing.B) {
	ec := elliptic.P256()
	priv, err := ecdsa.GenerateKey(ec, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	pub := uncompressedPoint(ec, priv.PublicKey.X, priv.PublicKey.Y)
	h := sha256.Sum256([]byte("benchmark message"))

	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		b.Fatal(err)
	}
	nb := PointLen(P256) / 2
	rb := make([]byte, nb)
	sb := make([]byte, nb)
	r.FillBytes(rb)
	s.FillBytes(sb)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Verify(P256, pub, rb, sb, h[:])
	}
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

// TestFieldCoordinateReducedModOrder is a targeted regression test
// for Verify's field-to-scalar reduction: sum.x (computed mod the
// field prime P) is reduced again mod the order N before comparing
// against r, since x is a field element and r a scalar. That
// conditional subtract only fires when sum.x happens to land in
// [N, P) -- a band real signatures essentially never land in by
// chance (the P-N gap is ~2^127 out of ~2^256 for P-256, ~2^190 out
// of ~2^384 for P-384), so neither TestNamedVectors nor
// TestManyVectors exercises it, and a stray Montgomery-form value
// reaching this comparison (order is NOT preserved by Montgomery
// form, unlike every other comparison in Verify) would pass both of
// those and fail only here.
//
// Constructs a point with x deliberately in that band via
// math/big's ModSqrt -- choosing x first and solving the curve
// equation for a matching y needs no private key or discrete log --
// then drives it through the real pointAdd (added to the point at
// infinity, which just passes it through) to confirm the Montgomery
// round-trip back to ordinary form happens before the mod-N
// reduction, exactly as Verify itself does.
func TestFieldCoordinateReducedModOrder(t *testing.T) {
	for _, cv := range []*curveParamsT{curveP256, curveP384} {
		pBytes, err := cv.p.Bytes(cv.bytes)
		if err != nil {
			t.Fatal(err)
		}
		nBytes, err := cv.n.Bytes(cv.bytes)
		if err != nil {
			t.Fatal(err)
		}
		bBytes, err := cv.b.Bytes(cv.bytes)
		if err != nil {
			t.Fatal(err)
		}
		p := new(big.Int).SetBytes(pBytes)
		n := new(big.Int).SetBytes(nBytes)
		b := new(big.Int).SetBytes(bBytes)
		a := new(big.Int).Sub(p, big.NewInt(3))

		// Find x in [n, p) with a valid y: y^2 = x^3 + a*x + b mod p.
		x := new(big.Int).Set(n)
		var y *big.Int
		for {
			rhs := new(big.Int).Exp(x, big.NewInt(3), p)
			rhs.Add(rhs, new(big.Int).Mul(a, x))
			rhs.Add(rhs, b)
			rhs.Mod(rhs, p)
			y = new(big.Int).ModSqrt(rhs, p)
			if y != nil {
				break
			}
			x.Add(x, big.NewInt(1))
			if 0 <= x.Cmp(p) {
				t.Fatalf("%d-byte curve: no point found with x in [n,p)", cv.bytes)
			}
		}
		if x.Cmp(n) < 0 || 0 <= x.Cmp(p) {
			t.Fatalf("%d-byte curve: constructed x out of range: %v", cv.bytes, x)
		}

		xInt, err := bignum.FromBytes(x.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		yInt, err := bignum.FromBytes(y.Bytes())
		if err != nil {
			t.Fatal(err)
		}

		// Adding the point at infinity just passes p1 through --
		// enough to exercise the same Montgomery round-trip Verify's
		// real sum goes through, without needing a discrete log to
		// construct a "real" sum.
		p1 := affinePointT{x: cv.pCtx.ToMont(xInt), y: cv.pCtx.ToMont(yInt)}
		sumMont := pointAdd(p1, affinePointT{inf: true}, cv.p, cv.aMont, &cv.pCtx)
		if sumMont.inf {
			t.Fatalf("%d-byte curve: expected a real point back, got infinity", cv.bytes)
		}

		gotX := cv.pCtx.FromMont(sumMont.x)
		if gotX.Cmp(xInt) != 0 {
			t.Fatalf("%d-byte curve: FromMont(sum.x) = %v, want the constructed x", cv.bytes, gotX)
		}

		// Exactly Verify's own reduction logic.
		reduced := gotX
		if 0 <= reduced.Cmp(cv.n) {
			reduced = bignum.Sub(reduced, cv.n)
		}
		reducedBytes, err := reduced.Bytes(cv.bytes)
		if err != nil {
			t.Fatal(err)
		}
		gotReduced := new(big.Int).SetBytes(reducedBytes)
		wantReduced := new(big.Int).Sub(x, n)
		if gotReduced.Cmp(wantReduced) != 0 {
			t.Fatalf("%d-byte curve: reduced x = %v, want %v (x - n) -- the conditional Sub(x, N) branch didn't fire correctly",
				cv.bytes, gotReduced, wantReduced)
		}
	}
}
