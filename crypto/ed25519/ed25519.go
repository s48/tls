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

// scalarL is L, the order of the base point's prime-order subgroup
// (RFC 8032 section 5.1): 2^252 + 27742317777372353535851937790883648493.
var scalarL = bignum.FromLimbs([]uint32{
	0x5CF5D3ED, 0x5812631A, 0xA2F79CD6, 0x14DEF9DE,
	0x00000000, 0x00000000, 0x00000000, 0x10000000,
})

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

// sqrtMod5Mod8 computes a square root of a mod p25519, using the
// closed-form recipe valid for any prime ≡5 (mod 8): a candidate
// a^((p+3)/8) is right up to sign, corrected (if needed) by
// multiplying by sqrtMinus1 (RFC 8032 section 5.1.3). Reports false
// if a is not a square at all.
func sqrtMod5Mod8(a bignum.IntT) (bignum.IntT, bool) {
	cand, _ := bignum.ModExp(a, sqrtCandidateExp, p25519) // can't fail: a < p25519, checked by every caller
	if bignum.MulMod(cand, cand, p25519).Cmp(a) == 0 {
		return cand, true
	}
	cand2 := bignum.MulMod(cand, sqrtMinus1, p25519)
	if bignum.MulMod(cand2, cand2, p25519).Cmp(a) == 0 {
		return cand2, true
	}
	return bignum.IntT{}, false
}

type pointT struct{ x, y bignum.IntT }

// pointAdd adds two affine twisted-Edwards points with the complete
// (Hisil et al.) addition law -- valid for doubling too, since
// curveD is not a square mod p, so this one function is all
// scalarMult needs. One modular inverse per call, for each of the
// two denominators: exactly what extended coordinates exist to avoid
// paying.
func pointAdd(p1, p2 pointT) pointT {
	x1y2 := bignum.MulMod(p1.x, p2.y, p25519)
	y1x2 := bignum.MulMod(p1.y, p2.x, p25519)
	y1y2 := bignum.MulMod(p1.y, p2.y, p25519)
	x1x2 := bignum.MulMod(p1.x, p2.x, p25519)
	dxxyy := bignum.MulMod(curveD, bignum.MulMod(x1x2, y1y2, p25519), p25519)

	xNum := bignum.ModAdd(x1y2, y1x2, p25519)
	xDen := bignum.ModAdd(bignum.FromUint64(1), dxxyy, p25519)
	// Can't fail: d is not a square mod p, so 1+d*x1*x2*y1*y2 never
	// vanishes for two points actually on the curve.
	xDenInv, _ := bignum.ModInverse(xDen, p25519)
	x3 := bignum.MulMod(xNum, xDenInv, p25519)

	yNum := bignum.ModAdd(y1y2, x1x2, p25519) // curve parameter a == -1
	yDen := bignum.ModSub(bignum.FromUint64(1), dxxyy, p25519)
	yDenInv, _ := bignum.ModInverse(yDen, p25519) // can't fail, same reason as xDenInv
	y3 := bignum.MulMod(yNum, yDenInv, p25519)

	return pointT{x3, y3}
}

// scalarMult is a plain left-to-right double-and-add.
func scalarMult(k bignum.IntT, p pointT) pointT {
	result := pointT{bignum.FromUint64(0), bignum.FromUint64(1)} // the identity
	for i := k.Bits() - 1; 0 <= i; i-- {
		result = pointAdd(result, result)
		if k.Bit(i) == 1 {
			result = pointAdd(result, p)
		}
	}
	return result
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

	y2 := bignum.MulMod(y, y, p25519)
	num := bignum.ModSub(y2, bignum.FromUint64(1), p25519)
	den := bignum.ModAdd(bignum.MulMod(curveD, y2, p25519), bignum.FromUint64(1), p25519)
	if den.IsZero() {
		return pointT{}, false
	}
	denInv, _ := bignum.ModInverse(den, p25519) // can't fail: den != 0, just checked
	x2 := bignum.MulMod(num, denInv, p25519)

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

	s := bignum.ModAdd(bignum.MulMod(kInt, aInt, scalarL), rInt, scalarL)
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
	rhs := pointAdd(R, hA)

	return sB.x.Cmp(rhs.x) == 0 && sB.y.Cmp(rhs.y) == 0
}
