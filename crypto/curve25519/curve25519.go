// Package curve25519 implements X25519 (RFC 7748) key agreement.
//
// This is the "naive" implementation: the textbook Montgomery ladder
// with math/big doing every field operation, kept deliberately small
// rather than fast. The limb-based, hand-optimized port of
// Monocypher's implementation (radix 2^25.5, lazy carrying) that used
// to live here, and the benchmark that measured the difference, are
// preserved on the fast_crypto branch.
//
// X25519 is used for ephemeral ECDH key exchange, so the scalar
// passed to it is secret. math/big's own operations are not
// constant-time, and this ladder's conditional swap is an ordinary Go
// branch on a secret-derived flag -- a deliberate, accepted trade of
// resistance to private-key timing side-channels for code size. See
// the fast_crypto branch for the constant-time version.
package curve25519

import "math/big"

var p25519 = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}()

var a24 = big.NewInt(121665)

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
func decodeU(b [32]byte) *big.Int {
	b[31] &= 0x7F
	be := make([]byte, 32)
	for i := range b {
		be[31-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

func encodeU(v *big.Int) [32]byte {
	be := v.Bytes()
	var out [32]byte
	for i, c := range be {
		out[len(be)-1-i] = c
	}
	return out
}

func cswap(flag int, a, b *big.Int) (*big.Int, *big.Int) {
	if flag == 1 {
		return b, a
	}
	return a, b
}

func addMod(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Add(a, b), p25519) }
func subMod(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Sub(a, b), p25519) }
func mulMod(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Mul(a, b), p25519) }

// X25519 computes the X25519 shared secret for a (possibly ephemeral)
// scalar and the peer's public point, per RFC 7748's Montgomery
// ladder pseudocode. scalar is clamped internally; callers pass the
// raw 32-byte secret.
func X25519(scalar, pointT [32]byte) [32]byte {
	k := trimScalar(scalar)
	x1 := decodeU(pointT)

	x2 := big.NewInt(1)
	z2 := big.NewInt(0)
	x3 := new(big.Int).Set(x1)
	z3 := big.NewInt(1)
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
		z3 = mulMod(x1, mulMod(subMod(da, cb), subMod(da, cb)))
		x2 = mulMod(aa, bb)
		z2 = mulMod(e, addMod(aa, mulMod(a24, e)))
	}
	x2, x3 = cswap(swap, x2, x3)
	z2, _ = cswap(swap, z2, z3)

	zInv := new(big.Int).Exp(z2, new(big.Int).Sub(p25519, big.NewInt(2)), p25519)
	return encodeU(mulMod(x2, zInv))
}

// X25519PublicKey derives the public point for a raw 32-byte secret
// key, using the standard base point (u = 9).
func X25519PublicKey(secret [32]byte) [32]byte {
	return X25519(secret, [32]byte{9})
}
