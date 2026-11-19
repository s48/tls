package ecdsa

// This file exists only to answer a one-off question (the same one
// crypto/curve25519/naive_bench_test.go answers for X25519): how much
// speed does the production Verify -- Jacobian coordinates, Solinas
// field reduction, Montgomery arithmetic mod n, and Shamir's trick
// for the combined u1*G + u2*Q -- buy over the textbook way to check
// an ECDSA signature.
//
// verifyNaive is SEC1's verification algorithm with every step done
// in affine coordinates and every field/scalar operation handed to
// math/big: a full modular inverse on every point addition and
// doubling (Jacobian coordinates exist specifically to avoid that),
// and the two scalar multiplications done separately rather than in
// one combined pass. It makes no constant-time claim and exists
// purely as a speed comparison, not as an implementation worth
// keeping.

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"
)

func limbsToBig(limbs []uint32) *big.Int {
	v := new(big.Int)
	for i := len(limbs) - 1; 0 <= i; i-- {
		v.Lsh(v, 32)
		v.Or(v, new(big.Int).SetUint64(uint64(limbs[i])))
	}
	return v
}

type affinePointT struct {
	x, y *big.Int
	inf  bool
}

// pointDoubleNaive doubles p using the textbook affine formula,
// including the one modular inverse (2y)^-1 that Jacobian
// coordinates exist to defer.
func pointDoubleNaive(p affinePointT, P, a *big.Int) affinePointT {
	if p.inf || p.y.Sign() == 0 {
		return affinePointT{inf: true}
	}

	num := new(big.Int).Mul(p.x, p.x)
	num.Mul(num, big.NewInt(3))
	num.Add(num, a)
	den := new(big.Int).Lsh(p.y, 1)
	den.ModInverse(den, P)
	lambda := new(big.Int).Mul(num, den)
	lambda.Mod(lambda, P)

	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, new(big.Int).Lsh(p.x, 1))
	x3.Mod(x3, P)

	y3 := new(big.Int).Sub(p.x, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, p.y)
	y3.Mod(y3, P)

	return affinePointT{x: x3, y: y3}
}

// pointAddNaive adds two distinct affine points, again paying one
// modular inverse -- (x2-x1)^-1 -- per call.
func pointAddNaive(p1, p2 affinePointT, P, a *big.Int) affinePointT {
	if p1.inf {
		return p2
	}
	if p2.inf {
		return p1
	}
	if p1.x.Cmp(p2.x) == 0 {
		sum := new(big.Int).Add(p1.y, p2.y)
		sum.Mod(sum, P)
		if sum.Sign() == 0 {
			return affinePointT{inf: true}
		}
		return pointDoubleNaive(p1, P, a)
	}

	num := new(big.Int).Sub(p2.y, p1.y)
	den := new(big.Int).Sub(p2.x, p1.x)
	den.Mod(den, P)
	den.ModInverse(den, P)
	lambda := new(big.Int).Mul(num, den)
	lambda.Mod(lambda, P)

	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, p1.x)
	x3.Sub(x3, p2.x)
	x3.Mod(x3, P)

	y3 := new(big.Int).Sub(p1.x, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, p1.y)
	y3.Mod(y3, P)

	return affinePointT{x: x3, y: y3}
}

// scalarMultNaive is a plain right-to-left double-and-add: no
// windowing, no constant-time branching, one double and up to one
// add per bit of k.
func scalarMultNaive(k *big.Int, p affinePointT, P, a *big.Int) affinePointT {
	result := affinePointT{inf: true}
	addend := p
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			result = pointAddNaive(result, addend, P, a)
		}
		addend = pointDoubleNaive(addend, P, a)
	}
	return result
}

// verifyNaive mirrors Verify's own steps (point decode, on-curve
// check, r/s range check, hash truncation, u1/u2, R = u1*G + u2*Q,
// compare R.x mod n to r) with math/big standing in for every limb
// operation Verify hand-rolls, and affine coordinates throughout.
func verifyNaive(curve CurveT, point_, r, s, hash []byte) bool {
	cv := curveFor(curve)
	if cv == nil {
		return false
	}
	nb := cv.bytes

	if len(point_) != nb*2+1 || point_[0] != 0x04 {
		return false
	}

	P := limbsToBig(cv.p)
	N := limbsToBig(cv.n)
	B := limbsToBig(cv.b)
	a := new(big.Int).Sub(P, big.NewInt(3)) // every curve here has a == -3 mod p

	qx := new(big.Int).SetBytes(point_[1 : 1+nb])
	qy := new(big.Int).SetBytes(point_[1+nb : 1+2*nb])
	if P.Cmp(qx) <= 0 || P.Cmp(qy) <= 0 {
		return false
	}

	// On the curve: y^2 == x^3 - 3x + b.
	lhs := new(big.Int).Exp(qy, big.NewInt(2), P)
	rhs := new(big.Int).Exp(qx, big.NewInt(3), P)
	rhs.Sub(rhs, new(big.Int).Mul(big.NewInt(3), qx))
	rhs.Add(rhs, B)
	rhs.Mod(rhs, P)
	if lhs.Cmp(rhs) != 0 {
		return false
	}

	r = trimLeadingZeros(r)
	s = trimLeadingZeros(s)
	if len(r) == 0 || nb < len(r) || len(s) == 0 || nb < len(s) {
		return false
	}
	R := new(big.Int).SetBytes(r)
	S := new(big.Int).SetBytes(s)
	if R.Sign() == 0 || 0 <= R.Cmp(N) {
		return false
	}
	if S.Sign() == 0 || 0 <= S.Cmp(N) {
		return false
	}

	eb := make([]byte, nb)
	if nb <= len(hash) {
		copy(eb, hash[:nb])
	} else {
		copy(eb[nb-len(hash):], hash)
	}
	e := new(big.Int).SetBytes(eb)
	if 0 <= e.Cmp(N) {
		e.Sub(e, N)
	}

	w := new(big.Int).ModInverse(S, N)
	if w == nil {
		return false
	}
	u1 := new(big.Int).Mod(new(big.Int).Mul(e, w), N)
	u2 := new(big.Int).Mod(new(big.Int).Mul(R, w), N)

	g := affinePointT{x: limbsToBig(cv.gx), y: limbsToBig(cv.gy)}
	q := affinePointT{x: qx, y: qy}

	p1 := scalarMultNaive(u1, g, P, a)
	p2 := scalarMultNaive(u2, q, P, a)
	sum := pointAddNaive(p1, p2, P, a)
	if sum.inf {
		return false
	}

	x := new(big.Int).Mod(sum.x, P)
	if 0 <= x.Cmp(N) {
		x.Sub(x, N)
	}

	return x.Cmp(R) == 0
}

// sigFixture generates a fresh stdlib-signed (pub, r, s, hash) tuple
// for curve c, in the shape both Verify and verifyNaive expect.
func sigFixture(c CurveT) (pub, r, s, hash []byte) {
	ec := stdlibCurve(c)
	priv, err := ecdsa.GenerateKey(ec, rand.Reader)
	if err != nil {
		panic(err)
	}
	pub = uncompressedPoint(ec, priv.PublicKey.X, priv.PublicKey.Y)

	h := sha256.Sum256([]byte("naive vs optimized ecdsa benchmark fixture"))
	hash = h[:]

	rr, ss, err := ecdsa.Sign(rand.Reader, priv, hash)
	if err != nil {
		panic(err)
	}
	nb := PointLen(c) / 2
	r = make([]byte, nb)
	s = make([]byte, nb)
	rr.FillBytes(r)
	ss.FillBytes(s)
	return
}

// TestVerifyNaiveMatchesOptimized confirms verifyNaive is actually
// checking the same signatures Verify does -- agreeing on a valid
// one and on a tampered one -- so the benchmark below compares two
// implementations of the same function, not two different functions.
func TestVerifyNaiveMatchesOptimized(t *testing.T) {
	for _, c := range []CurveT{P256, P384} {
		pub, r, s, hash := sigFixture(c)

		if !verifyNaive(c, pub, r, s, hash) {
			t.Errorf("curve %v: verifyNaive rejected a valid signature", c)
		}
		if Verify(c, pub, r, s, hash) != verifyNaive(c, pub, r, s, hash) {
			t.Errorf("curve %v: Verify and verifyNaive disagree on a valid signature", c)
		}

		badS := append([]byte(nil), s...)
		badS[len(badS)-1] ^= 1
		if verifyNaive(c, pub, r, badS, hash) {
			t.Errorf("curve %v: verifyNaive accepted a tampered signature", c)
		}
		if Verify(c, pub, r, badS, hash) != verifyNaive(c, pub, r, badS, hash) {
			t.Errorf("curve %v: Verify and verifyNaive disagree on a tampered signature", c)
		}
	}
}

func BenchmarkVerifyOptimizedP256(b *testing.B) {
	pub, r, s, hash := sigFixture(P256)
	for i := 0; i < b.N; i++ {
		Verify(P256, pub, r, s, hash)
	}
}

func BenchmarkVerifyNaiveP256(b *testing.B) {
	pub, r, s, hash := sigFixture(P256)
	for i := 0; i < b.N; i++ {
		verifyNaive(P256, pub, r, s, hash)
	}
}

func BenchmarkVerifyOptimizedP384(b *testing.B) {
	pub, r, s, hash := sigFixture(P384)
	for i := 0; i < b.N; i++ {
		Verify(P384, pub, r, s, hash)
	}
}

func BenchmarkVerifyNaiveP384(b *testing.B) {
	pub, r, s, hash := sigFixture(P384)
	for i := 0; i < b.N; i++ {
		verifyNaive(P384, pub, r, s, hash)
	}
}
