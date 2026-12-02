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

	"github.com/s48/tls/crypto/bignum"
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
	if !cv.n.PutBE(nBytes) {
		t.Fatalf("cv.n does not fit in %d bytes", nb)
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

// BenchmarkVerifyP256 measures a whole Verify.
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

// Verify a DER-decoded signature from stdlib, as a check on the
// handling of leading zeros and short values.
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

// TestFieldCoordinateReducedModOrder checks Verify's reduction of x mod
// n, which only matters when x is in [n, p), and almost never is in a
// real signature. It constructs such a point with math/big and passes
// it through pointAdd, by adding infinity, to check that x is out of
// Montgomery form before it is compared.
func TestFieldCoordinateReducedModOrder(t *testing.T) {
	for _, cv := range []*curveParamsT{curveP256, curveP384} {
		pBytes := make([]byte, cv.bytes)
		nBytes := make([]byte, cv.bytes)
		bBytes := make([]byte, cv.bytes)
		if !cv.p.PutBE(pBytes) || !cv.n.PutBE(nBytes) || !cv.b.PutBE(bBytes) {
			t.Fatalf("%d-byte curve: parameters do not fit", cv.bytes)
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

		var xInt, yInt bignum.IntT
		if !xInt.SetBE(x.Bytes()) || !yInt.SetBE(y.Bytes()) {
			t.Fatal("constructed point does not fit")
		}

		// Adding infinity just passes p1 through.
		var w workT
		w.init(cv)
		var p1, inf, sum affinePointT
		w.fp.ToMont(&p1.x, &xInt)
		w.fp.ToMont(&p1.y, &yInt)
		inf.inf = true
		pointAdd(&w, &sum, &p1, &inf)
		if sum.inf {
			t.Fatalf("%d-byte curve: expected a real point back, got infinity", cv.bytes)
		}

		var gotX bignum.IntT
		w.fp.FromMont(&gotX, &sum.x)
		if gotX.Cmp(&xInt) != 0 {
			t.Fatalf("%d-byte curve: FromMont(sum.x) = %v, want the constructed x", cv.bytes, gotX)
		}

		// Verify's reduction.
		var reduced bignum.IntT
		reduceX(&w, &reduced, &sum)
		reducedBytes := make([]byte, cv.bytes)
		if !reduced.PutBE(reducedBytes) {
			t.Fatal("reduced x does not fit")
		}
		gotReduced := new(big.Int).SetBytes(reducedBytes)
		wantReduced := new(big.Int).Sub(x, n)
		if gotReduced.Cmp(wantReduced) != 0 {
			t.Fatalf("%d-byte curve: reduced x = %v, want %v (x - n) -- the conditional Sub(x, N) branch didn't fire correctly",
				cv.bytes, gotReduced, wantReduced)
		}
	}
}
