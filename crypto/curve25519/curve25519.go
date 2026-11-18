// Package curve25519 implements X25519 (RFC 7748) key agreement, ported
// from Monocypher's monocypher.c (the "fe" field-arithmetic and scalarmult
// code, taken there from SUPERCOP's ref10 implementation). The field
// representation (radix 2^25.5, limbs [10]int32) and algorithms (the
// invsqrt-based field inversion, the standard Montgomery ladder) are kept
// exactly as Monocypher implements them.
package curve25519

// feT is a field element modulo 2^255-19, represented in radix 2^25.5:
// limbs alternate between 26-bit and 25-bit significance
// (h = h[0] + h[1]*2^26 + h[2]*2^51 + h[3]*2^77 + ... ).
type feT [10]int32

var feOneVal = feT{1}

// sqrt(-1) mod 2^255-19.
var sqrtm1 = feT{
	-32595792, -7943725, 9377950, 3500415, 12389472,
	-272473, -25146209, -2005654, 326686, 11406482,
}

func feZero(h *feT) { *h = feT{} }
func feOne(h *feT)  { *h = feOneVal }

func feCopy(h, f *feT) { *h = *f }
func feNeg(h, f *feT) {
	for i := 0; i < 10; i++ {
		h[i] = -f[i]
	}
}
func feAdd(h, f, g *feT) {
	for i := 0; i < 10; i++ {
		h[i] = f[i] + g[i]
	}
}
func feSub(h, f, g *feT) {
	for i := 0; i < 10; i++ {
		h[i] = f[i] - g[i]
	}
}

// feCswap conditionally swaps f and g in constant time: b must be 0 or 1.
// This operates on secret scalar-derived state during the Montgomery
// ladder and must stay branchless.
func feCswap(f, g *feT, b int32) {
	mask := -b
	for i := 0; i < 10; i++ {
		x := (f[i] ^ g[i]) & mask
		f[i] ^= x
		g[i] ^= x
	}
}

// feCcopy conditionally copies g into f in constant time: b must be 0 or 1.
func feCcopy(f, g *feT, b int32) {
	mask := -b
	for i := 0; i < 10; i++ {
		x := (f[i] ^ g[i]) & mask
		f[i] ^= x
	}
}

func load32le(s []byte) uint32 {
	return uint32(s[0]) | uint32(s[1])<<8 | uint32(s[2])<<16 | uint32(s[3])<<24
}

func load24le(s []byte) uint32 {
	return uint32(s[0]) | uint32(s[1])<<8 | uint32(s[2])<<16
}

func store32le(dst []byte, v uint32) {
	dst[0] = byte(v)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v >> 16)
	dst[3] = byte(v >> 24)
}

// feCarry performs Monocypher's signed carry propagation, turning ten
// loosely-bounded accumulators into a properly-bounded field element.
func feCarry(h *feT, t [10]int64) {
	var c int64
	c = (t[0] + (1 << 25)) >> 26
	t[0] -= c << 26
	t[1] += c
	c = (t[4] + (1 << 25)) >> 26
	t[4] -= c << 26
	t[5] += c
	c = (t[1] + (1 << 24)) >> 25
	t[1] -= c << 25
	t[2] += c
	c = (t[5] + (1 << 24)) >> 25
	t[5] -= c << 25
	t[6] += c
	c = (t[2] + (1 << 25)) >> 26
	t[2] -= c << 26
	t[3] += c
	c = (t[6] + (1 << 25)) >> 26
	t[6] -= c << 26
	t[7] += c
	c = (t[3] + (1 << 24)) >> 25
	t[3] -= c << 25
	t[4] += c
	c = (t[7] + (1 << 24)) >> 25
	t[7] -= c << 25
	t[8] += c
	c = (t[4] + (1 << 25)) >> 26
	t[4] -= c << 26
	t[5] += c
	c = (t[8] + (1 << 25)) >> 26
	t[8] -= c << 26
	t[9] += c
	c = (t[9] + (1 << 24)) >> 25
	t[9] -= c << 25
	t[0] += c * 19
	c = (t[0] + (1 << 25)) >> 26
	t[0] -= c << 26
	t[1] += c
	for i := 0; i < 10; i++ {
		h[i] = int32(t[i])
	}
}

// feFromBytesMask decodes a field element from a byte buffer; nbMask
// specifies how many high bits of the top byte to ignore (1 normally; 2 is
// used elsewhere in Monocypher for Elligator, not needed here).
func feFromBytesMask(h *feT, s []byte, nbMask uint) {
	mask := uint32(0xffffff) >> nbMask
	t := [10]int64{
		int64(load32le(s[0:])),
		int64(load24le(s[4:])) << 6,
		int64(load24le(s[7:])) << 5,
		int64(load24le(s[10:])) << 3,
		int64(load24le(s[13:])) << 2,
		int64(load32le(s[16:])),
		int64(load24le(s[20:])) << 7,
		int64(load24le(s[23:])) << 5,
		int64(load24le(s[26:])) << 4,
		int64(load24le(s[29:])&mask) << 2,
	}
	feCarry(h, t)
}

func feFromBytes(h *feT, s []byte) { feFromBytesMask(h, s, 1) }

func feToBytes(s []byte, h *feT) {
	var t [10]int32
	copy(t[:], h[:])
	q := (19*t[9] + (1 << 24)) >> 25
	for i := 0; i < 5; i++ {
		q += t[2*i]
		q >>= 26
		q += t[2*i+1]
		q >>= 25
	}
	q *= 19
	for i := 0; i < 5; i++ {
		t[i*2] += q
		q = t[i*2] >> 26
		t[i*2] -= q << 26
		t[i*2+1] += q
		q = t[i*2+1] >> 25
		t[i*2+1] -= q << 25
	}

	store32le(s[0:], uint32(t[0])>>0|uint32(t[1])<<26)
	store32le(s[4:], uint32(t[1])>>6|uint32(t[2])<<19)
	store32le(s[8:], uint32(t[2])>>13|uint32(t[3])<<13)
	store32le(s[12:], uint32(t[3])>>19|uint32(t[4])<<6)
	store32le(s[16:], uint32(t[5])>>0|uint32(t[6])<<25)
	store32le(s[20:], uint32(t[6])>>7|uint32(t[7])<<19)
	store32le(s[24:], uint32(t[7])>>13|uint32(t[8])<<12)
	store32le(s[28:], uint32(t[8])>>20|uint32(t[9])<<6)
}

func feMulSmall(h, f *feT, g int32) {
	var t [10]int64
	for i := 0; i < 10; i++ {
		t[i] = int64(f[i]) * int64(g)
	}
	feCarry(h, t)
}

func feMul(h, f, g *feT) {
	f0, f1, f2, f3, f4 := f[0], f[1], f[2], f[3], f[4]
	f5, f6, f7, f8, f9 := f[5], f[6], f[7], f[8], f[9]
	g0, g1, g2, g3, g4 := g[0], g[1], g[2], g[3], g[4]
	g5, g6, g7, g8, g9 := g[5], g[6], g[7], g[8], g[9]
	F1, F3, F5, F7, F9 := f1*2, f3*2, f5*2, f7*2, f9*2
	G1, G2, G3 := g1*19, g2*19, g3*19
	G4, G5, G6 := g4*19, g5*19, g6*19
	G7, G8, G9 := g7*19, g8*19, g9*19

	t0 := int64(f0)*int64(g0) + int64(F1)*int64(G9) + int64(f2)*int64(G8) + int64(F3)*int64(G7) + int64(f4)*int64(G6) +
		int64(F5)*int64(G5) + int64(f6)*int64(G4) + int64(F7)*int64(G3) + int64(f8)*int64(G2) + int64(F9)*int64(G1)
	t1 := int64(f0)*int64(g1) + int64(f1)*int64(g0) + int64(f2)*int64(G9) + int64(f3)*int64(G8) + int64(f4)*int64(G7) +
		int64(f5)*int64(G6) + int64(f6)*int64(G5) + int64(f7)*int64(G4) + int64(f8)*int64(G3) + int64(f9)*int64(G2)
	t2 := int64(f0)*int64(g2) + int64(F1)*int64(g1) + int64(f2)*int64(g0) + int64(F3)*int64(G9) + int64(f4)*int64(G8) +
		int64(F5)*int64(G7) + int64(f6)*int64(G6) + int64(F7)*int64(G5) + int64(f8)*int64(G4) + int64(F9)*int64(G3)
	t3 := int64(f0)*int64(g3) + int64(f1)*int64(g2) + int64(f2)*int64(g1) + int64(f3)*int64(g0) + int64(f4)*int64(G9) +
		int64(f5)*int64(G8) + int64(f6)*int64(G7) + int64(f7)*int64(G6) + int64(f8)*int64(G5) + int64(f9)*int64(G4)
	t4 := int64(f0)*int64(g4) + int64(F1)*int64(g3) + int64(f2)*int64(g2) + int64(F3)*int64(g1) + int64(f4)*int64(g0) +
		int64(F5)*int64(G9) + int64(f6)*int64(G8) + int64(F7)*int64(G7) + int64(f8)*int64(G6) + int64(F9)*int64(G5)
	t5 := int64(f0)*int64(g5) + int64(f1)*int64(g4) + int64(f2)*int64(g3) + int64(f3)*int64(g2) + int64(f4)*int64(g1) +
		int64(f5)*int64(g0) + int64(f6)*int64(G9) + int64(f7)*int64(G8) + int64(f8)*int64(G7) + int64(f9)*int64(G6)
	t6 := int64(f0)*int64(g6) + int64(F1)*int64(g5) + int64(f2)*int64(g4) + int64(F3)*int64(g3) + int64(f4)*int64(g2) +
		int64(F5)*int64(g1) + int64(f6)*int64(g0) + int64(F7)*int64(G9) + int64(f8)*int64(G8) + int64(F9)*int64(G7)
	t7 := int64(f0)*int64(g7) + int64(f1)*int64(g6) + int64(f2)*int64(g5) + int64(f3)*int64(g4) + int64(f4)*int64(g3) +
		int64(f5)*int64(g2) + int64(f6)*int64(g1) + int64(f7)*int64(g0) + int64(f8)*int64(G9) + int64(f9)*int64(G8)
	t8 := int64(f0)*int64(g8) + int64(F1)*int64(g7) + int64(f2)*int64(g6) + int64(F3)*int64(g5) + int64(f4)*int64(g4) +
		int64(F5)*int64(g3) + int64(f6)*int64(g2) + int64(F7)*int64(g1) + int64(f8)*int64(g0) + int64(F9)*int64(G9)
	t9 := int64(f0)*int64(g9) + int64(f1)*int64(g8) + int64(f2)*int64(g7) + int64(f3)*int64(g6) + int64(f4)*int64(g5) +
		int64(f5)*int64(g4) + int64(f6)*int64(g3) + int64(f7)*int64(g2) + int64(f8)*int64(g1) + int64(f9)*int64(g0)

	feCarry(h, [10]int64{t0, t1, t2, t3, t4, t5, t6, t7, t8, t9})
}

func feSq(h, f *feT) {
	f0, f1, f2, f3, f4 := f[0], f[1], f[2], f[3], f[4]
	f5, f6, f7, f8, f9 := f[5], f[6], f[7], f[8], f[9]
	f0_2, f1_2, f2_2, f3_2 := f0*2, f1*2, f2*2, f3*2
	f4_2, f5_2, f6_2, f7_2 := f4*2, f5*2, f6*2, f7*2
	f5_38, f6_19, f7_38 := f5*38, f6*19, f7*38
	f8_19, f9_38 := f8*19, f9*38

	t0 := int64(f0)*int64(f0) + int64(f1_2)*int64(f9_38) + int64(f2_2)*int64(f8_19) +
		int64(f3_2)*int64(f7_38) + int64(f4_2)*int64(f6_19) + int64(f5)*int64(f5_38)
	t1 := int64(f0_2)*int64(f1) + int64(f2)*int64(f9_38) + int64(f3_2)*int64(f8_19) +
		int64(f4)*int64(f7_38) + int64(f5_2)*int64(f6_19)
	t2 := int64(f0_2)*int64(f2) + int64(f1_2)*int64(f1) + int64(f3_2)*int64(f9_38) +
		int64(f4_2)*int64(f8_19) + int64(f5_2)*int64(f7_38) + int64(f6)*int64(f6_19)
	t3 := int64(f0_2)*int64(f3) + int64(f1_2)*int64(f2) + int64(f4)*int64(f9_38) +
		int64(f5_2)*int64(f8_19) + int64(f6)*int64(f7_38)
	t4 := int64(f0_2)*int64(f4) + int64(f1_2)*int64(f3_2) + int64(f2)*int64(f2) +
		int64(f5_2)*int64(f9_38) + int64(f6_2)*int64(f8_19) + int64(f7)*int64(f7_38)
	t5 := int64(f0_2)*int64(f5) + int64(f1_2)*int64(f4) + int64(f2_2)*int64(f3) +
		int64(f6)*int64(f9_38) + int64(f7_2)*int64(f8_19)
	t6 := int64(f0_2)*int64(f6) + int64(f1_2)*int64(f5_2) + int64(f2_2)*int64(f4) +
		int64(f3_2)*int64(f3) + int64(f7_2)*int64(f9_38) + int64(f8)*int64(f8_19)
	t7 := int64(f0_2)*int64(f7) + int64(f1_2)*int64(f6) + int64(f2_2)*int64(f5) +
		int64(f3_2)*int64(f4) + int64(f8)*int64(f9_38)
	t8 := int64(f0_2)*int64(f8) + int64(f1_2)*int64(f7_2) + int64(f2_2)*int64(f6) +
		int64(f3_2)*int64(f5_2) + int64(f4)*int64(f4) + int64(f9)*int64(f9_38)
	t9 := int64(f0_2)*int64(f9) + int64(f1_2)*int64(f8) + int64(f2_2)*int64(f7) +
		int64(f3_2)*int64(f6) + int64(f4)*int64(f5_2)

	feCarry(h, [10]int64{t0, t1, t2, t3, t4, t5, t6, t7, t8, t9})
}

// verify32 is a constant-time byte-slice equality check (returns true iff
// equal), mirroring Monocypher's crypto_verify32.
func verify32(a, b []byte) bool {
	var diff byte
	for i := 0; i < 32; i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func feIsEqual(f, g *feT) bool {
	var fs, gs [32]byte
	feToBytes(fs[:], f)
	feToBytes(gs[:], g)
	return verify32(fs[:], gs[:])
}

// invSqrt computes isr such that:
//   - isr = sqrt(1/x)        if x is a non-zero square
//   - isr = sqrt(sqrt(-1)/x) if x is not a square
//   - isr = 0                if x is zero
//
// It returns true iff x is a square (or zero). The sign of the result is
// not guaranteed. See Monocypher's monocypher.c for the derivation.
func invSqrt(isr, x *feT) bool {
	var t0, t1, t2 feT

	feSq(&t0, x)
	feSq(&t1, &t0)
	feSq(&t1, &t1)
	feMul(&t1, x, &t1)
	feMul(&t0, &t0, &t1)
	feSq(&t0, &t0)
	feMul(&t0, &t1, &t0)
	feSq(&t1, &t0)
	for i := 1; i < 5; i++ {
		feSq(&t1, &t1)
	}
	feMul(&t0, &t1, &t0)
	feSq(&t1, &t0)
	for i := 1; i < 10; i++ {
		feSq(&t1, &t1)
	}
	feMul(&t1, &t1, &t0)
	feSq(&t2, &t1)
	for i := 1; i < 20; i++ {
		feSq(&t2, &t2)
	}
	feMul(&t1, &t2, &t1)
	feSq(&t1, &t1)
	for i := 1; i < 10; i++ {
		feSq(&t1, &t1)
	}
	feMul(&t0, &t1, &t0)
	feSq(&t1, &t0)
	for i := 1; i < 50; i++ {
		feSq(&t1, &t1)
	}
	feMul(&t1, &t1, &t0)
	feSq(&t2, &t1)
	for i := 1; i < 100; i++ {
		feSq(&t2, &t2)
	}
	feMul(&t1, &t2, &t1)
	feSq(&t1, &t1)
	for i := 1; i < 50; i++ {
		feSq(&t1, &t1)
	}
	feMul(&t0, &t1, &t0)
	feSq(&t0, &t0)
	for i := 1; i < 2; i++ {
		feSq(&t0, &t0)
	}
	feMul(&t0, &t0, x)

	quartic := &t1
	feSq(quartic, &t0)
	feMul(quartic, quartic, x)

	check := &t2
	var zeroFE feT
	z0 := feIsEqual(x, &zeroFE)
	feOne(check)
	p1 := feIsEqual(quartic, check)
	feNeg(check, check)
	m1 := feIsEqual(quartic, check)
	feNeg(check, &sqrtm1)
	ms := feIsEqual(quartic, check)

	feMul(isr, &t0, &sqrtm1)
	var b int32 = 1
	if m1 || ms {
		b = 0
	}
	feCcopy(isr, &t0, b)

	return p1 || m1 || z0
}

// feInvert computes out = 1/x using the identity 1/x = x * invsqrt(x^2)^2,
// which costs two extra squarings but avoids a dedicated exponentiation
// chain for inversion.
func feInvert(out, x *feT) {
	var tmp feT
	feSq(&tmp, x)
	invSqrt(&tmp, &tmp)
	feSq(&tmp, &tmp)
	feMul(out, &tmp, x)
}

// trimScalar clamps a 32-byte scalar per RFC 7748 (clear the low 3 bits,
// clear bit 255, set bit 254), matching Monocypher's
// crypto_eddsa_trim_scalar.
func trimScalar(in [32]byte) [32]byte {
	out := in
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

func scalarBit(s []byte, i int) int32 {
	if i < 0 {
		return 0
	}
	return int32((s[i>>3] >> uint(i&7)) & 1)
}

// scalarMult is the Montgomery ladder taken from SUPERCOP's ref10
// implementation (via Monocypher). q, scalar and p must each be 32 bytes.
func scalarMult(q, scalar, p []byte, nbBits int) {
	var x1 feT
	feFromBytes(&x1, p)

	var x2, z2, x3, z3, t0, t1 feT
	feOne(&x2)
	feZero(&z2)
	feCopy(&x3, &x1)
	feOne(&z3)

	var swap int32
	for pos := nbBits - 1; 0 <= pos; pos-- {
		b := scalarBit(scalar, pos)
		swap ^= b
		feCswap(&x2, &x3, swap)
		feCswap(&z2, &z3, swap)
		swap = b

		feSub(&t0, &x3, &z3)
		feSub(&t1, &x2, &z2)
		feAdd(&x2, &x2, &z2)
		feAdd(&z2, &x3, &z3)
		feMul(&z3, &t0, &x2)
		feMul(&z2, &z2, &t1)
		feSq(&t0, &t1)
		feSq(&t1, &x2)
		feAdd(&x3, &z3, &z2)
		feSub(&z2, &z3, &z2)
		feMul(&x2, &t1, &t0)
		feSub(&t1, &t1, &t0)
		feSq(&z2, &z2)
		feMulSmall(&z3, &t1, 121666)
		feSq(&x3, &x3)
		feAdd(&t0, &t0, &z3)
		feMul(&z3, &x1, &z2)
		feMul(&z2, &t1, &t0)
	}
	feCswap(&x2, &x3, swap)
	feCswap(&z2, &z3, swap)

	feInvert(&z2, &z2)
	feMul(&x2, &x2, &z2)
	feToBytes(q, &x2)
}

// X25519 computes the X25519 shared secret for a (possibly ephemeral)
// scalar and the peer's public point, per RFC 7748. scalar is clamped
// internally; callers pass the raw 32-byte secret.
func X25519(scalar, pointT [32]byte) [32]byte {
	e := trimScalar(scalar)
	var out [32]byte
	scalarMult(out[:], e[:], pointT[:], 255)
	return out
}

// X25519PublicKey derives the public point for a raw 32-byte secret key,
// using the standard base point (u = 9).
func X25519PublicKey(secret [32]byte) [32]byte {
	basePoint := [32]byte{9}
	return X25519(secret, basePoint)
}
