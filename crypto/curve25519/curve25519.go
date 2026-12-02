// Package curve25519 implements X25519 (RFC 7748) with a textbook
// Montgomery ladder over crypto/bignum, chosen for size over speed.
//
// It is not constant time, even though the scalar is secret: an
// accepted trade for small code. The fast_crypto branch has a fast,
// constant-time version.
package curve25519

import "github.com/s48/tls/crypto/bignum"

// p25519 is 2^255-19, Curve25519's field prime.
var p25519 = bignum.FromLimbs([]uint32{
	0xFFFFFFED, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF,
})

var p25519Ctx = bignum.NewMontCtx(&p25519)

// a24Mont is (A-2)/4 = 121665, in Montgomery form.
var a24Mont = func() bignum.IntT {
	var f bignum.FieldT
	f.Init(p25519Ctx)
	var a bignum.IntT
	a.SetUint64(121665)
	f.ToMont(&a, &a)
	return a
}()

// ladderT is the workspace for one X25519: the field's scratch space
// and the ladder's values, all in Montgomery form.
type ladderT struct {
	f                                                 bignum.FieldT
	x1, x2, z2, x3, z3, a, aa, b, bb, e, c, d, da, cb bignum.IntT
}

// trimScalar clamps a scalar (RFC 7748 section 5).
func trimScalar(in [32]byte) [32]byte {
	out := in
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

// X25519 computes the shared secret for a raw 32-byte scalar, which it
// clamps, and the peer's public point (RFC 7748 section 5). The ladder
// runs in Montgomery form, in a workspace of its own.
func X25519(scalar, point [32]byte) [32]byte {
	var w ladderT
	f := &w.f
	f.Init(p25519Ctx)
	k := trimScalar(scalar)

	// The u-coordinate is little-endian, and its top bit is ignored.
	point[31] &= 0x7F
	w.x1.SetLE(point[:]) // can't fail: 32 bytes is well under MaxBits
	f.ToMont(&w.x1, &w.x1)
	w.x2.SetUint64(1)
	f.ToMont(&w.x2, &w.x2)
	w.z2.SetUint64(0)
	w.x3.Set(&w.x1)
	w.z3.Set(&w.x2)
	swap := 0

	for t := 254; 0 <= t; t-- {
		kt := int((k[t>>3] >> uint(t&7)) & 1)
		swap ^= kt
		f.CSwap(swap, &w.x2, &w.x3)
		f.CSwap(swap, &w.z2, &w.z3)
		swap = kt

		f.Add(&w.a, &w.x2, &w.z2)
		f.Mul(&w.aa, &w.a, &w.a)
		f.Sub(&w.b, &w.x2, &w.z2)
		f.Mul(&w.bb, &w.b, &w.b)
		f.Sub(&w.e, &w.aa, &w.bb)
		f.Add(&w.c, &w.x3, &w.z3)
		f.Sub(&w.d, &w.x3, &w.z3)
		f.Mul(&w.da, &w.d, &w.a)
		f.Mul(&w.cb, &w.c, &w.b)
		f.Add(&w.x3, &w.da, &w.cb) // x3 = (da + cb)^2
		f.Mul(&w.x3, &w.x3, &w.x3)
		f.Sub(&w.z3, &w.da, &w.cb) // z3 = x1 (da - cb)^2
		f.Mul(&w.z3, &w.z3, &w.z3)
		f.Mul(&w.z3, &w.z3, &w.x1)
		f.Mul(&w.x2, &w.aa, &w.bb)
		f.Mul(&w.z2, &a24Mont, &w.e) // z2 = e (aa + a24 e)
		f.Add(&w.z2, &w.z2, &w.aa)
		f.Mul(&w.z2, &w.z2, &w.e)
	}
	f.CSwap(swap, &w.x2, &w.x3)
	f.CSwap(swap, &w.z2, &w.z3)

	// x2/z2. The inverse can't fail, as p25519 is prime.
	f.Inverse(&w.z2, &w.z2)
	f.Mul(&w.x2, &w.x2, &w.z2)
	f.FromMont(&w.x2, &w.x2)
	var out [32]byte
	w.x2.PutLE(out[:]) // can't fail: every field element is below 2^255
	return out
}

// X25519PublicKey derives the public point for a raw secret key.
func X25519PublicKey(secret [32]byte) [32]byte {
	return X25519(secret, [32]byte{9})
}
