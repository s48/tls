package ecdsa

// Fast reduction modulo the field prime p (Solinas), ported from ecdsa.c.
//
// Both primes are chosen so that reduction mod p is a handful of additions
// of rearranged words of the product, with no multiplication at all:
//
//	p256 = 2^256 - 2^224 + 2^192 + 2^96 - 1
//	p384 = 2^384 - 2^128 - 2^96 + 2^32 - 1
//
// P-256 reduces via a transcribed table (FIPS 186-4 D.2.3); P-384 reduces by
// folding the prime's own bit structure directly, since its 2^224-sized term
// in the table form would need many more fold passes than P-256's.

const termSkip = 0xFF

var p256Terms = [9][8]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7},                                 // s1
	{termSkip, termSkip, termSkip, 11, 12, 13, 14, 15},       // s2, doubled
	{termSkip, termSkip, termSkip, 12, 13, 14, 15, termSkip}, // s3, doubled
	{8, 9, 10, termSkip, termSkip, termSkip, 14, 15},         // s4
	{9, 10, 11, 13, 14, 15, 13, 8},                           // s5
	{11, 12, 13, termSkip, termSkip, termSkip, 8, 10},        // s6, subtracted
	{12, 13, 14, 15, termSkip, termSkip, 9, 11},              // s7, subtracted
	{13, 14, 15, 8, 9, 10, termSkip, 12},                     // s8, subtracted
	{14, 15, termSkip, 9, 10, 11, termSkip, 13},              // s9, subtracted
}
var p256Signs = [9]int64{1, 2, 2, 1, 1, -1, -1, -1, -1}

func feReduceP256(c, p []uint32) []uint32 {
	var acc [8]int64

	for t := 0; t < 9; t++ {
		sgn := p256Signs[t]
		for i := 0; i < 8; i++ {
			w := p256Terms[t][i]
			if w == termSkip {
				continue
			}
			acc[i] += sgn * int64(c[w])
		}
	}

	out := make([]uint32, 8)
	var carry int64
	for i := 0; i < 8; i++ {
		v := acc[i] + carry
		out[i] = uint32(v)
		carry = v >> 32 // arithmetic: keeps the sign
	}

	// carry is a small signed multiple of 2^256. Fold it with
	// 2^256 == 2^224 - 2^192 - 2^96 + 1 (mod p), then correct.
	f := []uint32{1, 0, 0, 0, 0, 0, 0, 0}
	g := []uint32{0, 0, 0, 0, 0, 0, 0, 1} // 2^224
	h := []uint32{0, 0, 0, 0, 0, 0, 1, 0} // 2^192
	k := []uint32{0, 0, 0, 1, 0, 0, 0, 0} // 2^96
	for 0 < carry {
		out = modAdd(out, f, p)
		out = modAdd(out, g, p)
		out = modSub(out, h, p)
		out = modSub(out, k, p)
		carry--
	}
	for carry < 0 {
		out = modSub(out, f, p)
		out = modSub(out, g, p)
		out = modAdd(out, h, p)
		out = modAdd(out, k, p)
		carry++
	}

	for 0 <= cmpN(out, p) {
		out, _ = subN(out, p)
	}
	return out
}

// feReduceP384 reduces by folding, not a table: 2^384 = 2^128 + 2^96 - 2^32
// + 1 (mod p), so in 32-bit words, word 12+j folds onto words 4+j, 3+j
// (added), 1+j (subtracted) and 0+j (added). Two folds, then the carry out
// of word 11 folded once more.
func feReduceP384(c, p []uint32) []uint32 {
	var acc [24]int64
	for i := 0; i < 24; i++ {
		acc[i] = int64(c[i])
	}

	for pass := 0; pass < 3; pass++ {
		var hi [12]int64
		any := false
		for j := 0; j < 12; j++ {
			hi[j] = acc[12+j]
			acc[12+j] = 0
			if hi[j] != 0 {
				any = true
			}
		}
		if !any && pass != 0 {
			break
		}

		for j := 0; j < 12; j++ {
			v := hi[j]
			if v == 0 {
				continue
			}
			acc[4+j] += v
			acc[3+j] += v
			acc[1+j] -= v
			acc[0+j] += v
		}

		var carry int64
		for i := 0; i < 12; i++ {
			t := acc[i] + carry
			acc[i] = int64(uint32(t))
			carry = t >> 32 // arithmetic: keeps the sign
		}
		acc[12] += carry
	}

	out := make([]uint32, 12)
	for i := 0; i < 12; i++ {
		out[i] = uint32(acc[i])
	}

	for 0 <= cmpN(out, p) {
		out, _ = subN(out, p)
	}
	return out
}

func feReduce(c []uint32, cv *curveParamsT) []uint32 {
	if cv.nl == 12 {
		return feReduceP384(c, cv.p)
	}
	return feReduceP256(c, cv.p)
}

// feMul is schoolbook multiply then Solinas-reduce. Scalars mod n still use
// Montgomery (limbs.go) since n is not a Solinas prime.
func feMul(cv *curveParamsT, a, b []uint32) []uint32 {
	nl := cv.nl
	c := make([]uint32, 2*nl)
	for i := 0; i < nl; i++ {
		var carry uint32
		for j := 0; j < nl; j++ {
			pr := uint64(a[i])*uint64(b[j]) + uint64(c[i+j]) + uint64(carry)
			c[i+j] = uint32(pr)
			carry = uint32(pr >> 32)
		}
		c[i+nl] = carry
	}
	return feReduce(c, cv)
}

// feInv is the field inverse: out of plain representation via invMod
// (public values only), back in. The software path's field representation
// is plain integers (no Montgomery form, unlike the scalar field mod n), so
// this is just invMod against the curve's prime p.
func feInv(cv *curveParamsT, a []uint32) []uint32 {
	return invMod(a, cv.p)
}
