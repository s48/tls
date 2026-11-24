// Package ed25519 implements Ed25519 (RFC 8032) in affine coordinates
// over crypto/bignum, chosen for size over speed.
//
// Signing is not constant time, even though its scalars are secret: an
// accepted trade for small code. The fast_crypto branch has a fast,
// constant-time version.
package ed25519

import (
	"tls13/crypto/bignum"
	"tls13/crypto/sha512"
)

// p25519 is the field prime, 2^255-19.
var p25519 = bignum.FromLimbs([]uint32{
	0xFFFFFFED, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF,
})

// p25519Ctx is for fast multiplication mod p25519.
var p25519Ctx = bignum.MustMontCtx(p25519)
var oneMont = p25519Ctx.ToMont(bignum.FromUint64(1))

// fieldAdd and fieldSub work on ordinary or Montgomery form; fieldMul
// needs Montgomery form.
func fieldAdd(a, b bignum.IntT) bignum.IntT { return bignum.ModAdd(a, b, p25519) }
func fieldSub(a, b bignum.IntT) bignum.IntT { return bignum.ModSub(a, b, p25519) }
func fieldMul(a, b bignum.IntT) bignum.IntT { return p25519Ctx.MulMod(a, b) }

// scalarL is L, the order of the base point: 2^252 +
// 27742317777372353535851937790883648493.
var scalarL = bignum.FromLimbs([]uint32{
	0x5CF5D3ED, 0x5812631A, 0xA2F79CD6, 0x14DEF9DE,
	0x00000000, 0x00000000, 0x00000000, 0x10000000,
})

// lCtx is for fast multiplication mod scalarL.
var lCtx = bignum.MustMontCtx(scalarL)

// The standard Ed25519 base point (RFC 8032 section 5.1).
var baseX = bignum.FromLimbs([]uint32{
	0x8F25D51A, 0xC9562D60, 0x9525A7B2, 0x692CC760,
	0xFDD6DC5C, 0xC0A4E231, 0xCD6E53FE, 0x216936D3,
})
var baseY = bignum.FromLimbs([]uint32{
	0x66666658, 0x66666666, 0x66666666, 0x66666666,
	0x66666666, 0x66666666, 0x66666666, 0x66666666,
})

// curveD is the curve constant d = -121665/121666 mod p.
var curveD = func() bignum.IntT {
	num := bignum.Sub(p25519, bignum.FromUint64(121665))
	den, _ := bignum.ModInverse(bignum.FromUint64(121666), p25519) // can't fail: 121666 mod p25519 != 0
	return bignum.MulMod(num, den, p25519)
}()
var curveDMont = p25519Ctx.ToMont(curveD)

// twoTo returns 2^n.
func twoTo(n int) bignum.IntT {
	v := bignum.FromUint64(1)
	for i := 0; i < n; i++ {
		v = bignum.Add(v, v)
	}
	return v
}

// sqrtCandidateExp is (p+3)/8 = 2^252-2.
var sqrtCandidateExp = bignum.Sub(twoTo(252), bignum.FromUint64(2))

// sqrtMinus1 is a square root of -1: 2^((p-1)/4), with (p-1)/4 =
// 2^253-5.
var sqrtMinus1 = func() bignum.IntT {
	exp := bignum.Sub(twoTo(253), bignum.FromUint64(5))
	v, _ := bignum.ModExp(bignum.FromUint64(2), exp, p25519) // can't fail: 2 < p25519, p25519 prime
	return v
}()
var sqrtMinus1Mont = p25519Ctx.ToMont(sqrtMinus1)

// sqrtMod5Mod8 computes a square root of a mod p25519, which is 5 mod
// 8: either a^((p+3)/8) or that times sqrtMinus1 (RFC 8032 section
// 5.1.3). It returns false if a is not a square.
func sqrtMod5Mod8(a bignum.IntT) (bignum.IntT, bool) {
	cand, _ := bignum.ModExp(a, sqrtCandidateExp, p25519) // can't fail: a < p25519, checked by every caller

	// Compare in Montgomery form, which preserves equality.
	aMont := p25519Ctx.ToMont(a)
	candMont := p25519Ctx.ToMont(cand)
	if fieldMul(candMont, candMont).Cmp(aMont) == 0 {
		return cand, true
	}
	cand2Mont := fieldMul(candMont, sqrtMinus1Mont)
	if fieldMul(cand2Mont, cand2Mont).Cmp(aMont) == 0 {
		return p25519Ctx.FromMont(cand2Mont), true
	}
	return bignum.IntT{}, false
}

type pointT struct{ x, y bignum.IntT }

// pointAdd adds two points in Montgomery form, with the complete
// twisted-Edwards addition law, so it also doubles. One ModInverse, of
// the product of the two denominators, yields both inverses.
func pointAdd(p1, p2 pointT) pointT {
	x1y2 := fieldMul(p1.x, p2.y)
	y1x2 := fieldMul(p1.y, p2.x)
	y1y2 := fieldMul(p1.y, p2.y)
	x1x2 := fieldMul(p1.x, p2.x)
	dxxyy := fieldMul(curveDMont, fieldMul(x1x2, y1y2))

	xNum := fieldAdd(x1y2, y1x2)
	xDen := fieldAdd(oneMont, dxxyy)
	yNum := fieldAdd(y1y2, x1x2) // curve parameter a == -1
	yDen := fieldSub(oneMont, dxxyy)

	// Can't be zero: d is not a square, so neither denominator vanishes for
	// points on the curve.
	prod := fieldMul(xDen, yDen)
	prodInv, _ := bignum.ModInverse(p25519Ctx.FromMont(prod), p25519)
	prodInvMont := p25519Ctx.ToMont(prodInv)
	xDenInv := fieldMul(prodInvMont, yDen)
	yDenInv := fieldMul(prodInvMont, xDen)

	x3 := fieldMul(xNum, xDenInv)
	y3 := fieldMul(yNum, yDenInv)

	return pointT{x3, y3}
}

// scalarMult is plain double-and-add. k, p and the result are in
// ordinary form.
func scalarMult(k bignum.IntT, p pointT) pointT {
	pMont := pointT{p25519Ctx.ToMont(p.x), p25519Ctx.ToMont(p.y)}
	result := pointT{bignum.FromUint64(0), oneMont} // the identity, in Montgomery form
	for i := k.Bits() - 1; 0 <= i; i-- {
		result = pointAdd(result, result)
		if k.Bit(i) == 1 {
			result = pointAdd(result, pMont)
		}
	}
	return pointT{p25519Ctx.FromMont(result.x), p25519Ctx.FromMont(result.y)}
}

func leBytesToInt(b []byte) bignum.IntT {
	be := make([]byte, len(b))
	for i, c := range b {
		be[len(b)-1-i] = c
	}
	v, _ := bignum.FromBytes(be) // can't fail: every caller passes 32 or 64 bytes
	return v
}

func intToLE32(v bignum.IntT) [32]byte {
	be, _ := v.Bytes(32) // can't fail: every value here is < 2^255
	var out [32]byte
	for i, c := range be {
		out[len(be)-1-i] = c
	}
	return out
}

// decodePoint decodes a compressed point (RFC 8032 section 5.1.3): y in
// the low 255 bits and the parity of x in the top bit.
func decodePoint(b []byte) (pointT, bool) {
	if len(b) != 32 {
		return pointT{}, false
	}
	tmp := ([32]byte)(b)
	signBit := tmp[31] >> 7
	tmp[31] &= 0x7F

	y := leBytesToInt(tmp[:])
	if 0 <= y.Cmp(p25519) {
		return pointT{}, false
	}

	yMont := p25519Ctx.ToMont(y)
	y2Mont := fieldMul(yMont, yMont)
	numMont := fieldSub(y2Mont, oneMont)
	denMont := fieldAdd(fieldMul(curveDMont, y2Mont), oneMont)
	if denMont.IsZero() {
		return pointT{}, false
	}
	denInv, _ := bignum.ModInverse(p25519Ctx.FromMont(denMont), p25519) // can't fail: den != 0, just checked
	x2 := p25519Ctx.FromMont(fieldMul(numMont, p25519Ctx.ToMont(denInv)))

	x, ok := sqrtMod5Mod8(x2)
	if !ok {
		return pointT{}, false
	}
	if x.IsZero() && signBit == 1 {
		return pointT{}, false
	}
	if uint32(signBit) != x.Bit(0) {
		x = bignum.Sub(p25519, x)
	}

	return pointT{x, y}, true
}

func encodePoint(p pointT) [32]byte {
	out := intToLE32(p.y)
	if p.x.Bit(0) == 1 {
		out[31] |= 0x80
	}
	return out
}

// hashReduce computes SHA-512(a||b||c) reduced modulo L.
func hashReduce(a, b, c []byte) [32]byte {
	d := sha512.New()
	d.Write(a)
	d.Write(b)
	d.Write(c)
	sum := d.Sum()

	n := leBytesToInt(sum)
	n = bignum.Mod(n, scalarL)
	return intToLE32(n)
}

// clampScalar clamps a scalar (RFC 8032 section 5.1.5).
func clampScalar(in [32]byte) [32]byte {
	out := in
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

// PublicKey derives the public key for a seed.
func PublicKey(seed [32]byte) [32]byte {
	h := sha512.Sum512(seed[:])
	a := clampScalar([32]byte(h[:32]))
	A := scalarMult(leBytesToInt(a[:]), pointT{baseX, baseY})
	return encodePoint(A)
}

// Sign signs message itself, not a hash of it (RFC 8032 section 5.1.6).
func Sign(seed [32]byte, message []byte) [64]byte {
	h := sha512.Sum512(seed[:])
	a := clampScalar([32]byte(h[:32]))
	prefix := h[32:64]
	aInt := leBytesToInt(a[:])

	A := scalarMult(aInt, pointT{baseX, baseY})
	ABytes := encodePoint(A)

	rBytes := hashReduce(prefix, message, nil)
	rInt := leBytesToInt(rBytes[:])
	R := scalarMult(rInt, pointT{baseX, baseY})
	RBytes := encodePoint(R)

	kBytes := hashReduce(RBytes[:], ABytes[:], message)
	kInt := leBytesToInt(kBytes[:])

	// Montgomery is much faster than MulMod even for one multiply.
	kaMont := lCtx.MulMod(lCtx.ToMont(kInt), lCtx.ToMont(aInt))
	s := bignum.ModAdd(lCtx.FromMont(kaMont), rInt, scalarL)
	SBytes := intToLE32(s)

	var sig [64]byte
	copy(sig[:32], RBytes[:])
	copy(sig[32:], SBytes[:])
	return sig
}

// Verify checks a signature over message. It checks s*B == R + h*A, not
// the slightly looser cofactored form.
func Verify(publicKey, message, sig []byte) bool {
	if len(publicKey) != 32 || len(sig) != 64 {
		return false
	}

	A, ok := decodePoint(publicKey)
	if !ok {
		return false
	}
	R, ok := decodePoint(sig[:32])
	if !ok {
		return false
	}

	s := leBytesToInt(sig[32:64])
	if 0 <= s.Cmp(scalarL) {
		return false
	}

	h := hashReduce(sig[:32], publicKey, message)
	hInt := leBytesToInt(h[:])

	b := pointT{baseX, baseY}
	sB := scalarMult(s, b)
	hA := scalarMult(hInt, A)

	// pointAdd takes and returns Montgomery form; R and hA are ordinary.
	rhsMont := pointAdd(
		pointT{p25519Ctx.ToMont(R.x), p25519Ctx.ToMont(R.y)},
		pointT{p25519Ctx.ToMont(hA.x), p25519Ctx.ToMont(hA.y)},
	)
	rhs := pointT{p25519Ctx.FromMont(rhsMont.x), p25519Ctx.FromMont(rhsMont.y)}

	return sB.x.Cmp(rhs.x) == 0 && sB.y.Cmp(rhs.y) == 0
}
