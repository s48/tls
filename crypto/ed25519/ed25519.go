// Package ed25519 implements Ed25519 (RFC 8032) in affine coordinates
// over crypto/bignum, chosen for size over speed.
//
// Signing is not constant time, even though its scalars are secret: an
// accepted trade for small code. The fast_crypto branch has a fast,
// constant-time version.
package ed25519

import (
	"github.com/s48/tls/crypto/bignum"
	"github.com/s48/tls/crypto/sha512"
)

// p25519 is the field prime, 2^255-19.
var p25519 = bignum.FromLimbs([]uint32{
	0xFFFFFFED, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF,
})

var p25519Ctx = bignum.NewMontCtx(&p25519)

// scalarL is L, the order of the base point: 2^252 +
// 27742317777372353535851937790883648493.
var scalarL = bignum.FromLimbs([]uint32{
	0x5CF5D3ED, 0x5812631A, 0xA2F79CD6, 0x14DEF9DE,
	0x00000000, 0x00000000, 0x00000000, 0x10000000,
})

var lCtx = bignum.NewMontCtx(&scalarL)

// sqrtExp is (p+3)/8 = 2^252-2, for square roots, and sqrtMinus1Exp
// is (p-1)/4 = 2^253-5, for the square root of -1.
var sqrtExp = bignum.FromLimbs([]uint32{
	0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x0FFFFFFF,
})
var sqrtMinus1Exp = bignum.FromLimbs([]uint32{
	0xFFFFFFFB, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x1FFFFFFF,
})

// A point, in Montgomery form.
type pointT struct{ x, y bignum.IntT }

// constantsT holds the field constants, in Montgomery form. They are
// made once and only read after that.
type constantsT struct {
	zero, one  bignum.IntT
	d          bignum.IntT // -121665/121666
	sqrtMinus1 bignum.IntT // 2^((p-1)/4)
	base       pointT      // RFC 8032 section 5.1
}

var constants = func() constantsT {
	var c constantsT
	var f bignum.FieldT
	f.Init(p25519Ctx)
	c.zero.SetUint64(0)
	c.one.SetUint64(1)
	f.ToMont(&c.one, &c.one)
	var num, den bignum.IntT
	num.SetUint64(121665)
	f.ToMont(&num, &num)
	f.Sub(&num, &c.zero, &num)
	den.SetUint64(121666)
	f.ToMont(&den, &den)
	f.Inverse(&den, &den) // can't fail: 121666 mod p25519 != 0
	f.Mul(&c.d, &num, &den)
	c.sqrtMinus1.SetUint64(2)
	f.ToMont(&c.sqrtMinus1, &c.sqrtMinus1)
	f.Exp(&c.sqrtMinus1, &c.sqrtMinus1, &sqrtMinus1Exp)
	baseX := bignum.FromLimbs([]uint32{
		0x8F25D51A, 0xC9562D60, 0x9525A7B2, 0x692CC760,
		0xFDD6DC5C, 0xC0A4E231, 0xCD6E53FE, 0x216936D3,
	})
	baseY := bignum.FromLimbs([]uint32{
		0x66666658, 0x66666666, 0x66666666, 0x66666666,
		0x66666666, 0x66666666, 0x66666666, 0x66666666,
	})
	f.ToMont(&c.base.x, &baseX)
	f.ToMont(&c.base.y, &baseY)
	return c
}()

// workT is the workspace for one PublicKey, Sign or Verify: a field
// for p and one for L, with their scratch space, and the working
// values.
type workT struct {
	fp, fl bignum.FieldT
	// pointAdd
	x1y2, y1x2, y1y2, x1x2, dxxyy, xNum, xDen, yNum, yDen, prod, inv bignum.IntT
	// scalarMult
	acc pointT
	// decodePoint and encodePoint
	y2, num, den, cand, check bignum.IntT
	tmp                       [32]byte
	// PublicKey, Sign and Verify
	hInt               bignum.IntT
	a, r, k, s, ka     bignum.IntT
	aBytes, rBytes     [32]byte
	p1, p2, pubA, sigR pointT
}

func (w *workT) init() {
	w.fp.Init(p25519Ctx)
	w.fl.Init(lCtx)
}

// pointAdd sets dst to p1 + p2, with the complete twisted-Edwards
// addition law, so it also doubles. One inverse, of the product of the
// two denominators, yields both inverses. dst may be p1 or p2: they are
// only read before dst is written.
func pointAdd(w *workT, dst, p1, p2 *pointT) {
	f := &w.fp
	f.Mul(&w.x1y2, &p1.x, &p2.y)
	f.Mul(&w.y1x2, &p1.y, &p2.x)
	f.Mul(&w.y1y2, &p1.y, &p2.y)
	f.Mul(&w.x1x2, &p1.x, &p2.x)
	f.Mul(&w.dxxyy, &w.x1x2, &w.y1y2)
	f.Mul(&w.dxxyy, &constants.d, &w.dxxyy)

	f.Add(&w.xNum, &w.x1y2, &w.y1x2)
	f.Add(&w.xDen, &constants.one, &w.dxxyy)
	f.Add(&w.yNum, &w.y1y2, &w.x1x2) // curve parameter a == -1
	f.Sub(&w.yDen, &constants.one, &w.dxxyy)

	// Can't be zero: d is not a square, so neither denominator vanishes for
	// points on the curve.
	f.Mul(&w.prod, &w.xDen, &w.yDen)
	f.Inverse(&w.inv, &w.prod)
	f.Mul(&dst.x, &w.xNum, &w.yDen)
	f.Mul(&dst.x, &dst.x, &w.inv)
	f.Mul(&dst.y, &w.yNum, &w.xDen)
	f.Mul(&dst.y, &dst.y, &w.inv)
}

// scalarMult sets dst to k*p, by plain double-and-add. dst may be p.
func scalarMult(w *workT, dst *pointT, k *bignum.IntT, p *pointT) {
	acc := &w.acc
	acc.x.Set(&constants.zero) // the identity
	acc.y.Set(&constants.one)
	for i := k.Bits() - 1; 0 <= i; i-- {
		pointAdd(w, acc, acc, acc)
		if k.Bit(i) == 1 {
			pointAdd(w, acc, acc, p)
		}
	}
	*dst = *acc
}

// decodePoint decodes a compressed point (RFC 8032 section 5.1.3) into
// dst: y in the low 255 bits and the parity of x in the top bit.
func decodePoint(w *workT, dst *pointT, b []byte) bool {
	if len(b) != 32 {
		return false
	}
	f := &w.fp
	for i := range 32 {
		w.tmp[i] = b[i]
	}
	signBit := uint32(w.tmp[31] >> 7)
	w.tmp[31] &= 0x7F

	dst.y.SetLE(w.tmp[:]) // can't fail: 32 bytes is well under MaxBits
	if 0 <= dst.y.Cmp(&p25519) {
		return false
	}

	// x^2 = (y^2 - 1) / (d y^2 + 1)
	f.ToMont(&dst.y, &dst.y)
	f.Mul(&w.y2, &dst.y, &dst.y)
	f.Sub(&w.num, &w.y2, &constants.one)
	f.Mul(&w.den, &constants.d, &w.y2)
	f.Add(&w.den, &w.den, &constants.one)
	if w.den.IsZero() {
		return false
	}
	f.Inverse(&w.den, &w.den)
	f.Mul(&w.num, &w.num, &w.den)

	// As p is 5 mod 8, a square root of x^2 is x^2^((p+3)/8) or that
	// times sqrt(-1) (RFC 8032 section 5.1.3). If neither squares to x^2,
	// it is not a square.
	f.Exp(&w.cand, &w.num, &sqrtExp)
	f.Mul(&w.check, &w.cand, &w.cand)
	if w.check.Cmp(&w.num) != 0 {
		f.Mul(&w.cand, &w.cand, &constants.sqrtMinus1)
		f.Mul(&w.check, &w.cand, &w.cand)
		if w.check.Cmp(&w.num) != 0 {
			return false
		}
	}

	// The sign bit is the parity of x in ordinary form.
	f.FromMont(&w.check, &w.cand)
	if w.check.IsZero() && signBit == 1 {
		return false
	}
	if signBit != w.check.Bit(0) {
		f.Sub(&w.cand, &constants.zero, &w.cand)
	}
	dst.x.Set(&w.cand)
	return true
}

func encodePoint(w *workT, out *[32]byte, p *pointT) {
	f := &w.fp
	f.FromMont(&w.check, &p.y)
	w.check.PutLE(out[:]) // can't fail: every value here is < 2^255
	f.FromMont(&w.check, &p.x)
	if w.check.Bit(0) == 1 {
		out[31] |= 0x80
	}
}

// hashReduce sets dst to SHA-512(a||b||c) reduced modulo L.
func hashReduce(w *workT, dst *bignum.IntT, a, b, c []byte) {
	d := sha512.New()
	d.Write(a)
	d.Write(b)
	d.Write(c)
	w.hInt.SetLE(d.Sum()) // can't fail: 64 bytes is under MaxBits
	bignum.ModReduce(dst, &w.hInt, &scalarL)
}

// clampScalar clamps a scalar (RFC 8032 section 5.1.5).
func clampScalar(in [32]byte) [32]byte {
	out := in
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

// expandSeed sets w.a to the clamped secret scalar and returns the
// prefix, the second half of the seed's hash.
func expandSeed(w *workT, seed [32]byte) []byte {
	h := sha512.Sum512(seed[:])
	a := clampScalar([32]byte(h[:32]))
	w.a.SetLE(a[:])
	return h[32:]
}

// PublicKey derives the public key for a seed.
func PublicKey(seed [32]byte) [32]byte {
	var w workT
	w.init()
	expandSeed(&w, seed)
	scalarMult(&w, &w.p1, &w.a, &constants.base)
	var out [32]byte
	encodePoint(&w, &out, &w.p1)
	return out
}

// Sign signs message itself, not a hash of it (RFC 8032 section 5.1.6).
func Sign(seed [32]byte, message []byte) [64]byte {
	var w workT
	w.init()
	prefix := expandSeed(&w, seed)

	scalarMult(&w, &w.p1, &w.a, &constants.base)
	encodePoint(&w, &w.aBytes, &w.p1)

	hashReduce(&w, &w.r, prefix, message, nil)
	scalarMult(&w, &w.p1, &w.r, &constants.base)
	encodePoint(&w, &w.rBytes, &w.p1)

	hashReduce(&w, &w.k, w.rBytes[:], w.aBytes[:], message)

	// s = k*a + r mod L. Montgomery is much faster than a bit-at-a-time
	// reduction even for one multiply.
	fl := &w.fl
	fl.ToMont(&w.k, &w.k)
	fl.ToMont(&w.ka, &w.a)
	fl.Mul(&w.ka, &w.k, &w.ka)
	fl.FromMont(&w.ka, &w.ka)
	fl.Add(&w.s, &w.ka, &w.r)

	var sig [64]byte
	copy(sig[:32], w.rBytes[:])
	w.s.PutLE(sig[32:]) // can't fail: s < L < 2^253
	return sig
}

// Verify checks a signature over message. It checks s*B == R + h*A, not
// the slightly looser cofactored form.
func Verify(publicKey, message, sig []byte) bool {
	if len(publicKey) != 32 || len(sig) != 64 {
		return false
	}
	var w workT
	w.init()

	if !decodePoint(&w, &w.pubA, publicKey) {
		return false
	}
	if !decodePoint(&w, &w.sigR, sig[:32]) {
		return false
	}

	w.s.SetLE(sig[32:64]) // can't fail: 32 bytes is well under MaxBits
	if 0 <= w.s.Cmp(&scalarL) {
		return false
	}

	hashReduce(&w, &w.k, sig[:32], publicKey, message)

	scalarMult(&w, &w.p1, &w.s, &constants.base)
	scalarMult(&w, &w.p2, &w.k, &w.pubA)
	pointAdd(&w, &w.p2, &w.sigR, &w.p2)

	// Both sides are reduced mod p, so equal points have equal
	// Montgomery forms.
	return w.p1.x.Cmp(&w.p2.x) == 0 && w.p1.y.Cmp(&w.p2.y) == 0
}
