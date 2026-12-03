// Package ecdsa checks ECDSA signatures (SEC1) over P-256 and P-384, in
// affine coordinates over crypto/bignum, chosen for size over speed.
// The fast_crypto branch has a fast version.
//
// It is not constant time, and need not be, as all of its inputs are
// public.
package ecdsa

import "github.com/s48/tls/crypto/bignum"

type affinePointT struct {
	x, y bignum.IntT
	inf  bool
}

// workT is the workspace for one Verify: a field for p and one for n,
// with their scratch space, and the working values.
type workT struct {
	cv     *curveParamsT
	fp, fn bignum.FieldT
	// pointDouble and pointAdd
	xx, num, den, lambda, x3, y3 bignum.IntT
	// scalarMult
	acc, addend affinePointT
	// Verify
	lhs, rhs, t, r, s, e, sInv, u1, u2 bignum.IntT
	q, p1, p2                          affinePointT
}

func (w *workT) init(cv *curveParamsT) {
	w.cv = cv
	w.fp.Init(cv.pCtx)
	w.fn.Init(cv.nCtx)
}

// pointDouble sets dst to 2p. Points are in Montgomery form. dst may be
// p.
func pointDouble(w *workT, dst, p *affinePointT) {
	if p.inf || p.y.IsZero() {
		dst.inf = true
		return
	}
	f := &w.fp

	// lambda = (3x^2 + a) / 2y. Adding avoids putting 3 into Montgomery
	// form.
	f.Mul(&w.xx, &p.x, &p.x)
	f.Add(&w.num, &w.xx, &w.xx)
	f.Add(&w.num, &w.num, &w.xx)
	f.Add(&w.num, &w.num, &w.cv.aMont)
	f.Add(&w.den, &p.y, &p.y)
	f.Inverse(&w.den, &w.den) // can't fail: p.y != 0, so den != 0 mod the prime p
	f.Mul(&w.lambda, &w.num, &w.den)

	// x3 = lambda^2 - 2x, y3 = (x - x3) lambda - y
	f.Mul(&w.x3, &w.lambda, &w.lambda)
	f.Sub(&w.x3, &w.x3, &p.x)
	f.Sub(&w.x3, &w.x3, &p.x)
	f.Sub(&w.y3, &p.x, &w.x3)
	f.Mul(&w.y3, &w.y3, &w.lambda)
	f.Sub(&dst.y, &w.y3, &p.y)
	dst.x.Set(&w.x3)
	dst.inf = false
}

// pointAdd sets dst to p1 + p2. Points are in Montgomery form. dst may
// be p1 or p2.
func pointAdd(w *workT, dst, p1, p2 *affinePointT) {
	if p1.inf {
		*dst = *p2
		return
	}
	if p2.inf {
		*dst = *p1
		return
	}
	f := &w.fp
	if p1.x.Cmp(&p2.x) == 0 {
		f.Add(&w.num, &p1.y, &p2.y)
		if w.num.IsZero() {
			dst.inf = true
			return
		}
		pointDouble(w, dst, p1)
		return
	}

	// lambda = (y2 - y1) / (x2 - x1)
	f.Sub(&w.num, &p2.y, &p1.y)
	f.Sub(&w.den, &p2.x, &p1.x)
	f.Inverse(&w.den, &w.den) // can't fail: p1.x != p2.x, so den != 0 mod p
	f.Mul(&w.lambda, &w.num, &w.den)

	// x3 = lambda^2 - x1 - x2, y3 = (x1 - x3) lambda - y1
	f.Mul(&w.x3, &w.lambda, &w.lambda)
	f.Sub(&w.x3, &w.x3, &p1.x)
	f.Sub(&w.x3, &w.x3, &p2.x)
	f.Sub(&w.y3, &p1.x, &w.x3)
	f.Mul(&w.y3, &w.y3, &w.lambda)
	f.Sub(&dst.y, &w.y3, &p1.y)
	dst.x.Set(&w.x3)
	dst.inf = false
}

// scalarMult sets dst to k*p, by plain double-and-add from the low bit.
// Points are in Montgomery form. dst may be p.
func scalarMult(w *workT, dst *affinePointT, k *bignum.IntT, p *affinePointT) {
	w.acc.inf = true
	w.addend = *p
	for i := range k.Bits() {
		if k.Bit(i) == 1 {
			pointAdd(w, &w.acc, &w.acc, &w.addend)
		}
		pointDouble(w, &w.addend, &w.addend)
	}
	*dst = w.acc
}

func trimLeadingZeros(b []byte) []byte {
	i := 0
	for i < len(b) && b[i] == 0 {
		i++
	}
	return b[i:]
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

	var w workT
	w.init(cv)
	f := &w.fp

	// Can't fail: nb is well under MaxBits.
	w.q.x.SetBE(point_[1 : 1+nb])
	w.q.y.SetBE(point_[1+nb : 1+2*nb])
	if cv.p.Cmp(&w.q.x) <= 0 || cv.p.Cmp(&w.q.y) <= 0 {
		return false
	}

	// The point must be on the curve: y^2 == x^3 - 3x + b.
	f.ToMont(&w.q.x, &w.q.x)
	f.ToMont(&w.q.y, &w.q.y)
	w.q.inf = false
	f.Mul(&w.lhs, &w.q.y, &w.q.y)
	f.Mul(&w.rhs, &w.q.x, &w.q.x)
	f.Mul(&w.rhs, &w.rhs, &w.q.x)
	f.Add(&w.t, &w.q.x, &w.q.x) // 3x via addition, as in pointDouble
	f.Add(&w.t, &w.t, &w.q.x)
	f.Sub(&w.rhs, &w.rhs, &w.t)
	f.Add(&w.rhs, &w.rhs, &cv.bMont)
	if w.lhs.Cmp(&w.rhs) != 0 {
		return false
	}

	// Normalise the DER INTEGERs.
	r = trimLeadingZeros(r)
	s = trimLeadingZeros(s)
	if len(r) == 0 || nb < len(r) || len(s) == 0 || nb < len(s) {
		return false
	}
	w.r.SetBE(r) // can't fail: no longer than nb
	w.s.SetBE(s)

	// A zero or out-of-range component is a classic forgery.
	if w.r.IsZero() || 0 <= w.r.Cmp(&cv.n) {
		return false
	}
	if w.s.IsZero() || 0 <= w.s.Cmp(&cv.n) {
		return false
	}

	// e is the leftmost bits of the hash (SEC1 section 4.1.4). Both orders
	// are a whole number of bytes, and a shorter hash has the same value.
	if nb <= len(hash) {
		w.e.SetBE(hash[:nb])
	} else {
		w.e.SetBE(hash)
	}
	if 0 <= w.e.Cmp(&cv.n) {
		w.e.SubFrom(&cv.n)
	}

	// w = s^-1, u1 = e*w, u2 = r*w, all mod n. s is invertible, as n is
	// prime.
	fn := &w.fn
	fn.ToMont(&w.sInv, &w.s)
	fn.Inverse(&w.sInv, &w.sInv)
	fn.ToMont(&w.u1, &w.e)
	fn.Mul(&w.u1, &w.u1, &w.sInv)
	fn.FromMont(&w.u1, &w.u1)
	fn.ToMont(&w.u2, &w.r)
	fn.Mul(&w.u2, &w.u2, &w.sInv)
	fn.FromMont(&w.u2, &w.u2)

	scalarMult(&w, &w.p1, &w.u1, &cv.g)
	scalarMult(&w, &w.p2, &w.u2, &w.q)
	pointAdd(&w, &w.p1, &w.p1, &w.p2)
	if w.p1.inf {
		return false
	}

	// Compare x mod n with r.
	reduceX(&w, &w.t, &w.p1)
	return w.t.Cmp(&w.r) == 0
}

// reduceX sets x to p's x-coordinate mod n. One subtraction is enough,
// as p and n are close. x must be in ordinary form, as Montgomery form
// does not preserve order.
func reduceX(w *workT, x *bignum.IntT, p *affinePointT) {
	w.fp.FromMont(x, &p.x)
	if 0 <= x.Cmp(&w.cv.n) {
		x.SubFrom(&w.cv.n)
	}
}
