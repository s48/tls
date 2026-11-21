// Package ed25519 implements Ed25519 (RFC 8032) signing and
// verification: the TLS CertificateVerify signature algorithm this
// project signs with, and the one it must be able to check when a
// peer's certificate carries an Ed25519 key.
//
// This is the "naive" implementation: affine twisted-Edwards
// coordinates, crypto/bignum for every field operation (including a
// closed-form square root for this specific prime, in place of a
// fixed invsqrt exponentiation chain), and no precomputed window
// tables -- kept deliberately small rather than fast. The extended-
// coordinate, windowed-table port of Monocypher's implementation that
// used to live here, and the benchmark that measured the difference,
// are preserved on the fast_crypto branch.
//
// Sign and PublicKey multiply the base point by secret scalars (the
// derived private scalar and the per-signature nonce). bignum's
// operations are not constant-time, and this package's scalar
// multiplication branches on the scalar's bits directly -- a
// deliberate, accepted trade of resistance to private-key timing
// side-channels for code size. See the fast_crypto branch for the
// constant-time version. Verify's inputs are always public, so it
// carries no such trade-off.
package ed25519

import (
	"tls13/crypto/bignum"
	"tls13/crypto/sha512"
)

// p25519 is 2^255-19, the same field prime curve25519 uses --
// duplicated here, not imported, per this package's existing
// precedent of not sharing code with curve25519 (see field.go's
// original header comment).
var p25519 = bignum.FromLimbs([]uint32{
	0xFFFFFFED, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF,
})

// p25519Ctx precomputes what repeated multiplication mod p25519
// needs (see bignum.MontCtx) -- pointAdd's hot loop (scalarMult) does
// one per limb pair instead of bit-at-a-time long division for every
// fieldMul. lCtx is the same thing for scalarL, used only by Sign's
// single s = k*a + r mod L line -- still a large win even there (see
// that call site's own comment).
var p25519Ctx = bignum.MustMontCtx(p25519)
var oneMont = p25519Ctx.ToMont(bignum.FromUint64(1))

// fieldAdd/fieldSub work whether their operands are ordinary values
// or both already in Montgomery form -- Montgomery form is linear
// under addition/subtraction, so ModAdd/ModSub need no
// Montgomery-specific version (see bignum.MontCtx's own doc).
// fieldMul does need one: every real call site below uses it on two
// Montgomery-form operands.
func fieldAdd(a, b bignum.IntT) bignum.IntT { return bignum.ModAdd(a, b, p25519) }
func fieldSub(a, b bignum.IntT) bignum.IntT { return bignum.ModSub(a, b, p25519) }
func fieldMul(a, b bignum.IntT) bignum.IntT { return p25519Ctx.MulMod(a, b) }

// scalarL is L, the order of the base point's prime-order subgroup
// (RFC 8032 section 5.1): 2^252 + 27742317777372353535851937790883648493.
var scalarL = bignum.FromLimbs([]uint32{
	0x5CF5D3ED, 0x5812631A, 0xA2F79CD6, 0x14DEF9DE,
	0x00000000, 0x00000000, 0x00000000, 0x10000000,
})

// lCtx is p25519Ctx's counterpart for scalarL -- see Sign's own
// comment for the one place it's used.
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

// curveD is the twisted-Edwards curve constant d = -121665/121666 mod
// p, derived rather than transcribed as a 77-digit literal.
var curveD = func() bignum.IntT {
	num := bignum.Sub(p25519, bignum.FromUint64(121665))
	den, _ := bignum.ModInverse(bignum.FromUint64(121666), p25519) // can't fail: 121666 mod p25519 != 0
	return bignum.MulMod(num, den, p25519)
}()
var curveDMont = p25519Ctx.ToMont(curveD)

// twoTo returns 2^n as an IntT, by repeated doubling -- used below to
// derive exponents from p25519 without transcribing them as separate
// magic numbers.
func twoTo(n int) bignum.IntT {
	v := bignum.FromUint64(1)
	for i := 0; i < n; i++ {
		v = bignum.Add(v, v)
	}
	return v
}

// sqrtCandidateExp is (p+3)/8 = 2^252-2: curve25519's prime is ≡5
// (mod 8), which is what lets a square root be computed with one
// fixed exponent instead of the general Tonelli-Shanks algorithm
// (RFC 8032 section 5.1.3).
var sqrtCandidateExp = bignum.Sub(twoTo(252), bignum.FromUint64(2))

// sqrtMinus1 is a square root of -1 mod p25519 (2^((p-1)/4) mod p,
// (p-1)/4 = 2^253-5), used to correct a sqrt candidate's sign when the
// first guess is wrong (RFC 8032 section 5.1.3).
var sqrtMinus1 = func() bignum.IntT {
	exp := bignum.Sub(twoTo(253), bignum.FromUint64(5))
	v, _ := bignum.ModExp(bignum.FromUint64(2), exp, p25519) // can't fail: 2 < p25519, p25519 prime
	return v
}()
var sqrtMinus1Mont = p25519Ctx.ToMont(sqrtMinus1)

// sqrtMod5Mod8 computes a square root of a mod p25519, using the
// closed-form recipe valid for any prime ≡5 (mod 8): a candidate
// a^((p+3)/8) is right up to sign, corrected (if needed) by
// multiplying by sqrtMinus1 (RFC 8032 section 5.1.3). Reports false
// if a is not a square at all.
func sqrtMod5Mod8(a bignum.IntT) (bignum.IntT, bool) {
	cand, _ := bignum.ModExp(a, sqrtCandidateExp, p25519) // can't fail: a < p25519, checked by every caller

	// cand/cand2 themselves stay ordinary (every caller needs them
	// that way), but the squaring-then-compare is still worth doing
	// in Montgomery form: equality is preserved under the a -> aR mod
	// m bijection, so the comparison needs no FromMont of its own.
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

// pointAdd adds two affine twisted-Edwards points with the complete
// (Hisil et al.) addition law -- valid for doubling too, since
// curveD is not a square mod p, so this one function is all
// scalarMult needs.
//
// The two denominators are independent of each other, so rather than
// a separate ModInverse per call (each a full ModExp -- by far the
// most expensive thing here), this uses Montgomery's two-value batch
// inversion: one ModInverse of their product, plus two cheap
// multiplies to recover each individual inverse from it
// (xDenInv = (xDen*yDen)^-1 * yDen, and symmetrically for yDenInv,
// since the unwanted factor cancels). Exactly what extended
// coordinates exist to avoid paying at all, just halved instead.
//
// p1, p2 and the result are all in Montgomery form. Every caller --
// scalarMult's own internal doubling/adding, and Verify's one direct
// call to add R and h*A -- converts at that boundary; see each call
// site. ModInverse needs ordinary form, so the product is converted
// out and the combined inverse converted back in around the one call
// here.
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

	// Can't fail: d is not a square mod p, so neither 1+d*x1x2y1y2
	// nor 1-d*x1x2y1y2 vanishes for two points actually on the
	// curve, so neither does their product.
	prod := fieldMul(xDen, yDen)
	prodInv, _ := bignum.ModInverse(p25519Ctx.FromMont(prod), p25519)
	prodInvMont := p25519Ctx.ToMont(prodInv)
	xDenInv := fieldMul(prodInvMont, yDen)
	yDenInv := fieldMul(prodInvMont, xDen)

	x3 := fieldMul(xNum, xDenInv)
	y3 := fieldMul(yNum, yDenInv)

	return pointT{x3, y3}
}

// scalarMult is a plain left-to-right double-and-add. k is
// bit-extracted directly every iteration and must stay ordinary
// form; p's coordinates are converted into Montgomery form once
// here (pointAdd, this function's own hot loop, operates entirely in
// that form) and converted back before returning, so this function's
// own ordinary-form contract is unchanged for its callers.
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

// decodePoint decodes a 32-byte little-endian compressed point (RFC
// 8032 section 5.1.3): the low 255 bits are y, the top bit is x's
// parity. x is recovered via sqrtMod5Mod8.
func decodePoint(b []byte) (pointT, bool) {
	if len(b) != 32 {
		return pointT{}, false
	}
	var tmp [32]byte
	copy(tmp[:], b)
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
	sum := d.Sum(nil)

	n := leBytesToInt(sum)
	n = bignum.Mod(n, scalarL)
	return intToLE32(n)
}

// clampScalar clamps a 32-byte scalar per RFC 8032 section 5.1.5
// (clear the low 3 bits, clear bit 255, set bit 254).
func clampScalar(in [32]byte) [32]byte {
	out := in
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

// PublicKey derives the 32-byte Ed25519 public key for a 32-byte
// seed.
func PublicKey(seed [32]byte) [32]byte {
	h := sha512.Sum512(seed[:])
	a := clampScalar([32]byte(h[:32]))
	A := scalarMult(leBytesToInt(a[:]), pointT{baseX, baseY})
	return encodePoint(A)
}

// Sign computes a deterministic Ed25519 signature (RFC 8032 section
// 5.1.6, the plain variant -- no context string, no prehashing) of
// message under seed. The output is exactly what this package's own
// Verify checks: message signed directly, not a hash of it.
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

	// A single multiply, not a hot loop -- but still a large win via
	// lCtx: 3 montMul calls versus the bit-at-a-time Mod's ~506
	// iterations each doing an 8-limb Add/Cmp/Sub, roughly 60x fewer
	// word operations for this one line.
	kaMont := lCtx.MulMod(lCtx.ToMont(kInt), lCtx.ToMont(aInt))
	s := bignum.ModAdd(lCtx.FromMont(kaMont), rInt, scalarL)
	SBytes := intToLE32(s)

	var sig [64]byte
	copy(sig[:32], RBytes[:])
	copy(sig[32:], SBytes[:])
	return sig
}

// Verify checks an Ed25519 signature (RFC 8032, plain variant -- no
// dom2 prefix, no prehashing) over message, for publicKey. This is
// the only Ed25519 operation the TLS client needs for checking a
// peer's CertificateVerify.
//
// It checks the plain equation s*B == R + h*A, not the cofactored
// [8](s*B - h*A - R) == identity form some implementations use --
// marginally stricter (it would reject a signature with a low-order
// component that the cofactored form accepts), which affects no
// signature any real peer produces.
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

	// pointAdd takes and returns Montgomery-form points (see its own
	// comment) -- R and hA are both ordinary here (scalarMult's
	// external contract), so they need converting in, and the sum
	// back out, around this one direct call. scalarMult's own
	// internal pointAdd calls need no such bracket, since they never
	// leave Montgomery form in the first place.
	rhsMont := pointAdd(
		pointT{p25519Ctx.ToMont(R.x), p25519Ctx.ToMont(R.y)},
		pointT{p25519Ctx.ToMont(hA.x), p25519Ctx.ToMont(hA.y)},
	)
	rhs := pointT{p25519Ctx.FromMont(rhsMont.x), p25519Ctx.FromMont(rhsMont.y)}

	return sB.x.Cmp(rhs.x) == 0 && sB.y.Cmp(rhs.y) == 0
}
