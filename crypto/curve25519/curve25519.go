// Package curve25519 implements X25519 (RFC 7748) with a textbook
// Montgomery ladder over crypto/bignum, chosen for size over speed.
//
// It is not constant time, even though the scalar is secret: an
// accepted trade for small code. The fast_crypto branch has a fast,
// constant-time version.
package curve25519

import "tls13/crypto/bignum"

// p25519 is 2^255-19, Curve25519's field prime.
var p25519 = bignum.FromLimbs([]uint32{
	0xFFFFFFED, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF,
})

// p25519Ctx is for fast multiplication mod p25519.
var p25519Ctx = bignum.MustMontCtx(p25519)

var a24 = bignum.FromUint64(121665)
var a24Mont = p25519Ctx.ToMont(a24)

// trimScalar clamps a scalar (RFC 7748 section 5).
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

// decodeU decodes a little-endian u-coordinate, ignoring the top bit
// (RFC 7748 section 5).
func decodeU(b [32]byte) bignum.IntT {
	b[31] &= 0x7F
	be := make([]byte, 32)
	for i := range b {
		be[31-i] = b[i]
	}
	// Can't fail: 32 bytes is well under MaxBits.
	v, _ := bignum.FromBytes(be)
	return v
}

func encodeU(v bignum.IntT) [32]byte {
	// Can't fail: every field element is below 2^255.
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

// addMod and subMod work on ordinary or Montgomery form; mulMod needs
// Montgomery form.
func addMod(a, b bignum.IntT) bignum.IntT { return bignum.ModAdd(a, b, p25519) }
func subMod(a, b bignum.IntT) bignum.IntT { return bignum.ModSub(a, b, p25519) }
func mulMod(a, b bignum.IntT) bignum.IntT { return p25519Ctx.MulMod(a, b) }

// X25519 computes the shared secret for a raw 32-byte scalar, which it
// clamps, and the peer's public point (RFC 7748 section 5). The ladder
// runs in Montgomery form.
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

	// ModInverse needs ordinary form. It can't fail, as p25519 is an odd
	// prime.
	zInv, _ := bignum.ModInverse(p25519Ctx.FromMont(z2), p25519)
	x2 = mulMod(x2, p25519Ctx.ToMont(zInv))
	return encodeU(p25519Ctx.FromMont(x2))
}

// X25519PublicKey derives the public point for a raw secret key.
func X25519PublicKey(secret [32]byte) [32]byte {
	return X25519(secret, [32]byte{9})
}
