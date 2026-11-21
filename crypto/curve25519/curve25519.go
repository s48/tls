// Package curve25519 implements X25519 (RFC 7748) key agreement.
//
// This is the "naive" implementation: the textbook Montgomery ladder
// with crypto/bignum doing every field operation, kept deliberately
// small rather than fast. The limb-based, hand-optimized port of
// Monocypher's implementation (radix 2^25.5, lazy carrying) that used
// to live here, and the benchmark that measured the difference, are
// preserved on the fast_crypto branch.
//
// X25519 is used for ephemeral ECDH key exchange, so the scalar
// passed to it is secret. bignum's own operations are not
// constant-time, and this ladder's conditional swap is an ordinary Go
// branch on a secret-derived flag -- a deliberate, accepted trade of
// resistance to private-key timing side-channels for code size. See
// the fast_crypto branch for the constant-time version.
package curve25519

import "tls13/crypto/bignum"

// p25519 is 2^255-19, Curve25519's field prime.
var p25519 = bignum.FromLimbs([]uint32{
	0xFFFFFFED, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF,
})

// p25519Ctx precomputes what repeated multiplication mod p25519
// needs (see bignum.MontCtx) -- the ladder below does one per limb
// pair instead of bit-at-a-time long division for every mulMod.
var p25519Ctx = bignum.MustMontCtx(p25519)

var a24 = bignum.FromUint64(121665)
var a24Mont = p25519Ctx.ToMont(a24)

// trimScalar clamps a 32-byte scalar per RFC 7748 section 5 (clear
// the low 3 bits, clear bit 255, set bit 254).
func trimScalar(in [32]byte) [32]byte {
	out := in
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

func scalarBit(s []byte, i int) int32 {
	return int32((s[i>>3] >> uint(i&7)) & 1)
}

// decodeU decodes a 32-byte little-endian u-coordinate (RFC 7748
// section 5): the top bit is cleared before interpreting the rest as
// a number, since the field is only 255 bits wide.
func decodeU(b [32]byte) bignum.IntT {
	b[31] &= 0x7F
	be := make([]byte, 32)
	for i := range b {
		be[31-i] = b[i]
	}
	// Can't fail: 32 bytes is nowhere near bignum.MaxBits.
	v, _ := bignum.FromBytes(be)
	return v
}

func encodeU(v bignum.IntT) [32]byte {
	// Can't fail: every field element here is below 2^255, which
	// fits in 32 bytes.
	be, _ := v.Bytes(32)
	var out [32]byte
	for i, c := range be {
		out[len(be)-1-i] = c
	}
	return out
}

func cswap(flag int, a, b bignum.IntT) (bignum.IntT, bignum.IntT) {
	if flag == 1 {
		return b, a
	}
	return a, b
}

// addMod/subMod work whether their operands are ordinary values or
// both already in Montgomery form -- Montgomery form is linear under
// addition/subtraction, so ModAdd/ModSub need no Montgomery-specific
// version (see crypto/bignum's own MontCtx doc). mulMod does need
// one: it's always called on two Montgomery-form operands in the
// ladder below, and p25519Ctx.MulMod is what makes that fast.
func addMod(a, b bignum.IntT) bignum.IntT { return bignum.ModAdd(a, b, p25519) }
func subMod(a, b bignum.IntT) bignum.IntT { return bignum.ModSub(a, b, p25519) }
func mulMod(a, b bignum.IntT) bignum.IntT { return p25519Ctx.MulMod(a, b) }

// X25519 computes the X25519 shared secret for a (possibly ephemeral)
// scalar and the peer's public point, per RFC 7748's Montgomery
// ladder pseudocode. scalar is clamped internally; callers pass the
// raw 32-byte secret.
//
// x2/z2/x3/z3 are carried through the ladder in Montgomery form (see
// mulMod above), so every value entering it needs ToMont -- including
// the constants 1 (x2, z3) and the decoded input x1 (x3), not just
// values that look "computed." Only 0 (z2) is representation-
// invariant and needs no conversion.
func X25519(scalar, pointT [32]byte) [32]byte {
	k := trimScalar(scalar)
	x1 := decodeU(pointT)
	x1Mont := p25519Ctx.ToMont(x1)
	oneMont := p25519Ctx.ToMont(bignum.FromUint64(1))

	x2 := oneMont
	z2 := bignum.FromUint64(0)
	x3 := x1Mont
	z3 := oneMont
	swap := 0

	for t := 254; 0 <= t; t-- {
		kt := int(scalarBit(k[:], t))
		swap ^= kt
		x2, x3 = cswap(swap, x2, x3)
		z2, z3 = cswap(swap, z2, z3)
		swap = kt

		a := addMod(x2, z2)
		aa := mulMod(a, a)
		b := subMod(x2, z2)
		bb := mulMod(b, b)
		e := subMod(aa, bb)
		c := addMod(x3, z3)
		d := subMod(x3, z3)
		da := mulMod(d, a)
		cb := mulMod(c, b)
		x3 = mulMod(addMod(da, cb), addMod(da, cb))
		z3 = mulMod(x1Mont, mulMod(subMod(da, cb), subMod(da, cb)))
		x2 = mulMod(aa, bb)
		z2 = mulMod(e, addMod(aa, mulMod(a24Mont, e)))
	}
	x2, x3 = cswap(swap, x2, x3)
	z2, _ = cswap(swap, z2, z3)

	// z2's inverse. ModInverse needs ordinary form; its result needs
	// converting back before the final mulMod. Can't fail: p25519 is
	// prime, so ModInverse errors only on an even or zero modulus,
	// neither of which this fixed constant is.
	zInv, _ := bignum.ModInverse(p25519Ctx.FromMont(z2), p25519)
	x2 = mulMod(x2, p25519Ctx.ToMont(zInv))
	return encodeU(p25519Ctx.FromMont(x2))
}

// X25519PublicKey derives the public point for a raw 32-byte secret
// key, using the standard base point (u = 9).
func X25519PublicKey(secret [32]byte) [32]byte {
	return X25519(secret, [32]byte{9})
}
