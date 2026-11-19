// Package ecdsa checks ECDSA signatures (SEC1) over NIST P-256 and
// P-384, for verifying a TLS peer's certificate chain.
//
// This is the "naive" implementation: affine coordinates and
// math/big for every field and scalar operation, kept deliberately
// small rather than fast. The Jacobian-coordinate, Solinas-reduced,
// Montgomery-arithmetic port of ecdsa.c that used to live here, and
// the benchmark that measured the difference, are preserved on the
// fast_crypto branch.
//
// Verify's inputs are always public (a peer's certificate and its
// signature), so unlike curve25519 and ed25519's secret-key
// operations, there is no timing-side-channel trade-off being made
// here: this package never had a constant-time requirement, with the
// fast or the naive implementation.
package ecdsa

import "math/big"

type affinePointT struct {
	x, y *big.Int
	inf  bool
}

// pointDouble doubles p using the textbook affine formula, including
// the one modular inverse (2y)^-1 that Jacobian coordinates exist to
// defer.
func pointDouble(p affinePointT, P, a *big.Int) affinePointT {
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

// pointAdd adds two distinct affine points, again paying one modular
// inverse -- (x2-x1)^-1 -- per call.
func pointAdd(p1, p2 affinePointT, P, a *big.Int) affinePointT {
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
		return pointDouble(p1, P, a)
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

// scalarMult is a plain right-to-left double-and-add: no windowing,
// no constant-time branching, one double and up to one add per bit
// of k.
func scalarMult(k *big.Int, p affinePointT, P, a *big.Int) affinePointT {
	result := affinePointT{inf: true}
	addend := p
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			result = pointAdd(result, addend, P, a)
		}
		addend = pointDouble(addend, P, a)
	}
	return result
}

func trimLeadingZeros(b []byte) []byte {
	for 0 < len(b) && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// Verify checks an ECDSA signature per SEC1's verification algorithm.
//
// point is the uncompressed SEC1 public key: 0x04 followed by X and Y
// (32 bytes each for P-256, 48 for P-384) -- the compressed form is
// refused rather than supported, since it needs a field square root
// and appears on essentially no TLS certificate.
//
// r and s are as they appear in a DER ECDSA-Sig-Value: big-endian,
// possibly with a leading zero, possibly short. Both are normalised
// here.
//
// hash may be any length. Per SEC1, the leftmost bits of it are
// taken, up to the bit length of the curve order -- so SHA-384 with
// P-256 is truncated, and SHA-256 with P-384 is used whole.
//
// Returns false on anything wrong at all: a malformed point, a point
// not on the curve, a component outside [1, n-1], or a signature
// that does not verify -- the caller's only correct response to any
// of them is to reject the certificate, so they are not
// distinguished.
//
// Verification only -- not constant time; nothing passed here may be
// secret.
func Verify(curve CurveT, point_, r, s, hash []byte) bool {
	cv := curveFor(curve)
	if cv == nil {
		return false
	}
	nb := cv.bytes

	// Uncompressed points only.
	if len(point_) != nb*2+1 || point_[0] != 0x04 {
		return false
	}

	P, N, B := cv.p, cv.n, cv.b
	a := new(big.Int).Sub(P, big.NewInt(3)) // every NIST curve here has a == -3 mod p

	qx := new(big.Int).SetBytes(point_[1 : 1+nb])
	qy := new(big.Int).SetBytes(point_[1+nb : 1+2*nb])
	if P.Cmp(qx) <= 0 || P.Cmp(qy) <= 0 {
		return false
	}

	// The point must be ON the curve: y^2 == x^3 - 3x + b.
	lhs := new(big.Int).Exp(qy, big.NewInt(2), P)
	rhs := new(big.Int).Exp(qx, big.NewInt(3), P)
	rhs.Sub(rhs, new(big.Int).Mul(big.NewInt(3), qx))
	rhs.Add(rhs, B)
	rhs.Mod(rhs, P)
	if lhs.Cmp(rhs) != 0 {
		return false
	}

	// DER INTEGERs: a leading zero may be present and the value may be
	// shorter than the curve size.
	r = trimLeadingZeros(r)
	s = trimLeadingZeros(s)
	if len(r) == 0 || nb < len(r) || len(s) == 0 || nb < len(s) {
		return false
	}
	R := new(big.Int).SetBytes(r)
	S := new(big.Int).SetBytes(s)

	// 0 < r < n and 0 < s < n. A zero or out-of-range component is
	// the classic forgery against an implementation that skips this.
	if R.Sign() == 0 || 0 <= R.Cmp(N) {
		return false
	}
	if S.Sign() == 0 || 0 <= S.Cmp(N) {
		return false
	}

	// e: the LEFTMOST bits of the hash, up to the order's bit length
	// (SEC1 4.1.4). Both orders here are a whole number of bytes, so
	// this is a byte-aligned truncation needing no bit shifting.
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

	// w = s^-1, u1 = e*w, u2 = r*w, all mod n.
	w := new(big.Int).ModInverse(S, N)
	if w == nil {
		return false
	}
	u1 := new(big.Int).Mod(new(big.Int).Mul(e, w), N)
	u2 := new(big.Int).Mod(new(big.Int).Mul(R, w), N)

	g := affinePointT{x: cv.gx, y: cv.gy}
	q := affinePointT{x: qx, y: qy}

	p1 := scalarMult(u1, g, P, a)
	p2 := scalarMult(u2, q, P, a)
	sum := pointAdd(p1, p2, P, a)
	if sum.inf {
		return false
	}

	// x is a field element and r is a scalar, so the comparison is
	// modulo n.
	x := new(big.Int).Mod(sum.x, P)
	if 0 <= x.Cmp(N) {
		x.Sub(x, N)
	}

	return x.Cmp(R) == 0
}
