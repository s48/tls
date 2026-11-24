// Package ecdsa checks ECDSA signatures (SEC1) over P-256 and P-384, in
// affine coordinates over crypto/bignum, chosen for size over speed.
// The fast_crypto branch has a fast version.
//
// It is not constant time, and need not be, as all of its inputs are
// public.
package ecdsa

import "tls13/crypto/bignum"

type affinePointT struct {
	x, y bignum.IntT
	inf  bool
}

// pointDouble doubles p. Points and aMont, the curve coefficient, are
// in Montgomery form.
func pointDouble(p affinePointT, P, aMont bignum.IntT, pCtx *bignum.MontCtx) affinePointT {
	if p.inf || p.y.IsZero() {
		return affinePointT{inf: true}
	}

	xx := pCtx.MulMod(p.x, p.x)
	// Adding avoids putting 3 into Montgomery form.
	threeXX := bignum.ModAdd(bignum.ModAdd(xx, xx, P), xx, P)
	num := bignum.ModAdd(threeXX, aMont, P)
	den := bignum.ModAdd(p.y, p.y, P)
	denInv, _ := bignum.ModInverse(pCtx.FromMont(den), P) // can't fail: p.y != 0, so den != 0 mod the prime P
	lambda := pCtx.MulMod(num, pCtx.ToMont(denInv))

	x3 := bignum.ModSub(pCtx.MulMod(lambda, lambda), bignum.ModAdd(p.x, p.x, P), P)
	y3 := bignum.ModSub(pCtx.MulMod(bignum.ModSub(p.x, x3, P), lambda), p.y, P)

	return affinePointT{x: x3, y: y3}
}

// pointAdd adds two points in Montgomery form.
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

// scalarMult is plain double-and-add. k, p and the result are in
// ordinary form.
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

// Verify checks an ECDSA signature. point is an uncompressed SEC1
// public key. r and s are as in a DER ECDSA-Sig-Value: big-endian,
// perhaps short or with a leading zero. hash may be any length; its
// leftmost bits are used, up to the size of the curve order.
//
// It returns false for anything malformed, as well as for a signature
// that does not verify.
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

	// Can't fail: nb is well under MaxBits.
	qx, _ := bignum.FromBytes(point_[1 : 1+nb])
	qy, _ := bignum.FromBytes(point_[1+nb : 1+2*nb])
	if P.Cmp(qx) <= 0 || P.Cmp(qy) <= 0 {
		return false
	}

	// The point must be on the curve: y^2 == x^3 - 3x + b.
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

	// Normalise the DER INTEGERs.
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

	// A zero or out-of-range component is a classic forgery.
	if R.IsZero() || 0 <= R.Cmp(N) {
		return false
	}
	if S.IsZero() || 0 <= S.Cmp(N) {
		return false
	}

	// e is the leftmost bits of the hash (SEC1 section 4.1.4). Both orders
	// are a whole number of bytes.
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

	// w = s^-1, u1 = e*w, u2 = r*w, all mod n. s is invertible, as n is
	// prime.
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

	// scalarMult returns ordinary form; pointAdd takes Montgomery form.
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

	// Compare x mod n with r. One subtraction is enough, as p and n are
	// close. x must be in ordinary form, as Montgomery form does not
	// preserve order.
	x := pCtx.FromMont(sumMont.x)
	if 0 <= x.Cmp(N) {
		x = bignum.Sub(x, N)
	}

	return x.Cmp(R) == 0
}
