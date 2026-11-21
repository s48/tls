// Package ecdsa checks ECDSA signatures (SEC1) over NIST P-256 and
// P-384, for verifying a TLS peer's certificate chain.
//
// This is the "naive" implementation: affine coordinates and
// crypto/bignum for every field and scalar operation, kept
// deliberately small rather than fast. The Jacobian-coordinate,
// Solinas-reduced, Montgomery-arithmetic port of ecdsa.c that used to
// live here, and the benchmark that measured the difference, are
// preserved on the fast_crypto branch.
//
// Verify's inputs are always public (a peer's certificate and its
// signature), so unlike curve25519 and ed25519's secret-key
// operations, there is no timing-side-channel trade-off being made
// here: this package never had a constant-time requirement, with the
// fast or the naive implementation.
package ecdsa

import "tls13/crypto/bignum"

type affinePointT struct {
	x, y bignum.IntT
	inf  bool
}

// pointDouble doubles p using the textbook affine formula, including
// the one modular inverse (2y)^-1 that Jacobian coordinates exist to
// defer.
//
// p and the result are in Montgomery form (see pointAdd's own
// comment for why, and who converts at the boundary). aMont is the
// curve coefficient a=p-3, also in Montgomery form -- it's added
// directly to a Montgomery-form product below, and Montgomery form
// is only linear under addition when BOTH sides are already in it.
func pointDouble(p affinePointT, P, aMont bignum.IntT, pCtx *bignum.MontCtx) affinePointT {
	if p.inf || p.y.IsZero() {
		return affinePointT{inf: true}
	}

	xx := pCtx.MulMod(p.x, p.x)
	// 3*xx via two additions, not a multiply -- avoids converting the
	// constant 3 into Montgomery form just to multiply by it once.
	threeXX := bignum.ModAdd(bignum.ModAdd(xx, xx, P), xx, P)
	num := bignum.ModAdd(threeXX, aMont, P)
	den := bignum.ModAdd(p.y, p.y, P)
	denInv, _ := bignum.ModInverse(pCtx.FromMont(den), P) // can't fail: p.y != 0, so den != 0 mod the prime P
	lambda := pCtx.MulMod(num, pCtx.ToMont(denInv))

	x3 := bignum.ModSub(pCtx.MulMod(lambda, lambda), bignum.ModAdd(p.x, p.x, P), P)
	y3 := bignum.ModSub(pCtx.MulMod(bignum.ModSub(p.x, x3, P), lambda), p.y, P)

	return affinePointT{x: x3, y: y3}
}

// pointAdd adds two distinct affine points, again paying one modular
// inverse -- (x2-x1)^-1 -- per call.
//
// p1, p2 and the result are all in Montgomery form. Every caller --
// scalarMult's own internal doubling/adding, and Verify's one direct
// call to add u1*G and u2*Q -- converts at that boundary; see each
// call site.
func pointAdd(p1, p2 affinePointT, P, aMont bignum.IntT, pCtx *bignum.MontCtx) affinePointT {
	if p1.inf {
		return p2
	}
	if p2.inf {
		return p1
	}
	if p1.x.Cmp(p2.x) == 0 {
		if bignum.ModAdd(p1.y, p2.y, P).IsZero() {
			return affinePointT{inf: true}
		}
		return pointDouble(p1, P, aMont, pCtx)
	}

	num := bignum.ModSub(p2.y, p1.y, P)
	den := bignum.ModSub(p2.x, p1.x, P)
	denInv, _ := bignum.ModInverse(pCtx.FromMont(den), P) // can't fail: p1.x != p2.x, so den != 0 mod P
	lambda := pCtx.MulMod(num, pCtx.ToMont(denInv))

	x3 := bignum.ModSub(bignum.ModSub(pCtx.MulMod(lambda, lambda), p1.x, P), p2.x, P)
	y3 := bignum.ModSub(pCtx.MulMod(bignum.ModSub(p1.x, x3, P), lambda), p1.y, P)

	return affinePointT{x: x3, y: y3}
}

// scalarMult is a plain right-to-left double-and-add: no windowing,
// no constant-time branching, one double and up to one add per bit
// of k. k is bit-extracted directly every iteration and must stay
// ordinary form; p's coordinates are converted into Montgomery form
// once here (pointAdd/pointDouble, this function's own hot loop,
// operate entirely in that form) and converted back before
// returning, so this function's own ordinary-form contract is
// unchanged for its callers.
func scalarMult(k bignum.IntT, p affinePointT, P, aMont bignum.IntT, pCtx *bignum.MontCtx) affinePointT {
	result := affinePointT{inf: true}
	addend := affinePointT{x: pCtx.ToMont(p.x), y: pCtx.ToMont(p.y)}
	for i := 0; i < k.Bits(); i++ {
		if k.Bit(i) == 1 {
			result = pointAdd(result, addend, P, aMont, pCtx)
		}
		addend = pointDouble(addend, P, aMont, pCtx)
	}
	return affinePointT{x: pCtx.FromMont(result.x), y: pCtx.FromMont(result.y), inf: result.inf}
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

	P, N := cv.p, cv.n
	pCtx, aMont := &cv.pCtx, cv.aMont

	// Can't fail: nb is 32 or 48 bytes, nowhere near bignum.MaxBits.
	qx, _ := bignum.FromBytes(point_[1 : 1+nb])
	qy, _ := bignum.FromBytes(point_[1+nb : 1+2*nb])
	if P.Cmp(qx) <= 0 || P.Cmp(qy) <= 0 {
		return false
	}

	// The point must be ON the curve: y^2 == x^3 - 3x + b. Equality
	// only, so this can run entirely in Montgomery form (using the
	// curve's precomputed bMont) with no FromMont of its own needed.
	qxMont := pCtx.ToMont(qx)
	qyMont := pCtx.ToMont(qy)
	lhs := pCtx.MulMod(qyMont, qyMont)
	qx2 := pCtx.MulMod(qxMont, qxMont)
	qx3 := pCtx.MulMod(qx2, qxMont)
	threeX := bignum.ModAdd(bignum.ModAdd(qxMont, qxMont, P), qxMont, P) // 3*qx via addition, as in pointDouble
	rhs := bignum.ModAdd(bignum.ModSub(qx3, threeX, P), cv.bMont, P)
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
	R, err := bignum.FromBytes(r)
	if err != nil {
		return false
	}
	S, err := bignum.FromBytes(s)
	if err != nil {
		return false
	}

	// 0 < r < n and 0 < s < n. A zero or out-of-range component is
	// the classic forgery against an implementation that skips this.
	if R.IsZero() || 0 <= R.Cmp(N) {
		return false
	}
	if S.IsZero() || 0 <= S.Cmp(N) {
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
	e, err := bignum.FromBytes(eb) // same "can't fail" width as qx/qy above
	if err != nil {
		return false
	}
	if 0 <= e.Cmp(N) {
		e = bignum.Sub(e, N)
	}

	// w = s^-1, u1 = e*w, u2 = r*w, all mod n. S is already confirmed
	// nonzero and < N above, and N is prime, so w is always a genuine
	// inverse -- ModInverse's "returns 0 for a non-invertible input"
	// case (see its own doc comment) cannot arise here. e and r are
	// bit-extracted by scalarMult right below, so u1/u2 must come out
	// ordinary -- w is converted to Montgomery form once and reused
	// for both of the single multiplies that need it.
	w, err := bignum.ModInverse(S, N)
	if err != nil {
		return false
	}
	nCtx := &cv.nCtx
	wMont := nCtx.ToMont(w)
	u1 := nCtx.FromMont(nCtx.MulMod(nCtx.ToMont(e), wMont))
	u2 := nCtx.FromMont(nCtx.MulMod(nCtx.ToMont(R), wMont))

	g := affinePointT{x: cv.gx, y: cv.gy}
	q := affinePointT{x: qx, y: qy}

	// p1/p2 come back ordinary (scalarMult's own contract), but
	// pointAdd takes and returns Montgomery form (see its own
	// comment) -- this direct call needs the same ToMont/FromMont
	// bracket scalarMult's internal pointAdd calls get for free.
	p1 := scalarMult(u1, g, P, aMont, pCtx)
	p2 := scalarMult(u2, q, P, aMont, pCtx)
	sumMont := pointAdd(
		affinePointT{x: pCtx.ToMont(p1.x), y: pCtx.ToMont(p1.y), inf: p1.inf},
		affinePointT{x: pCtx.ToMont(p2.x), y: pCtx.ToMont(p2.y), inf: p2.inf},
		P, aMont, pCtx,
	)
	if sumMont.inf {
		return false
	}

	// sum.x is already reduced mod P (every step above keeps its
	// result in [0, P)) -- but x is a field element and r is a
	// scalar, so the comparison below is modulo n, not p. p and n are
	// close enough on both curves that at most one subtraction is
	// needed. This is an ORDER comparison against a DIFFERENT
	// modulus, not an equality check against the same one -- unlike
	// every other comparison in this function, Montgomery form does
	// NOT preserve order, so x must be ordinary here, not Montgomery.
	x := pCtx.FromMont(sumMont.x)
	if 0 <= x.Cmp(N) {
		x = bignum.Sub(x, N)
	}

	return x.Cmp(R) == 0
}
