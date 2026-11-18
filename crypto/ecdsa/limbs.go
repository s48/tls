// Package ecdsa implements ECDSA signature verification on NIST P-256 and
// P-384, ported from the Zeitlos TLS client's ecdsa.c (software path only --
// the original's optional hardware-accelerator path is not ported).
//
// Verification only: no signing, no key generation, no ECDH. Every value
// handled here during a verification is public (a signature, a hash, a
// certificate's public key), so none of this is constant time, and nothing
// here may ever be used with a secret.
package ecdsa

// Little-endian limb arrays throughout: limb 0 is the least significant word.

func addN(a, b []uint32) ([]uint32, uint32) {
	nl := len(a)
	r := make([]uint32, nl)
	var carry uint64
	for i := 0; i < nl; i++ {
		s := uint64(a[i]) + uint64(b[i]) + carry
		r[i] = uint32(s)
		carry = s >> 32
	}
	return r, uint32(carry)
}

func subN(a, b []uint32) ([]uint32, uint32) {
	nl := len(a)
	r := make([]uint32, nl)
	var borrow uint64
	for i := 0; i < nl; i++ {
		d := uint64(a[i]) - uint64(b[i]) - borrow
		r[i] = uint32(d)
		if d>>32 != 0 {
			borrow = 1
		} else {
			borrow = 0
		}
	}
	return r, uint32(borrow)
}

func cmpN(a, b []uint32) int {
	for i := len(a) - 1; 0 <= i; i-- {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func isZeroN(a []uint32) bool {
	var acc uint32
	for _, w := range a {
		acc |= w
	}
	return acc == 0
}

func isOneN(a []uint32) bool {
	if a[0] != 1 {
		return false
	}
	for i := 1; i < len(a); i++ {
		if a[i] != 0 {
			return false
		}
	}
	return true
}

func cloneLimbs(a []uint32) []uint32 {
	r := make([]uint32, len(a))
	copy(r, a)
	return r
}

func zeroLimbs(nl int) []uint32 { return make([]uint32, nl) }

func oneLimbs(nl int) []uint32 {
	r := make([]uint32, nl)
	r[0] = 1
	return r
}

func modAdd(a, b, m []uint32) []uint32 {
	r, carry := addN(a, b)
	if carry != 0 || 0 <= cmpN(r, m) {
		r, _ = subN(r, m)
	}
	return r
}

func modSub(a, b, m []uint32) []uint32 {
	r, borrow := subN(a, b)
	if borrow != 0 {
		r, _ = addN(r, m)
	}
	return r
}

// -- Montgomery arithmetic (used only for the scalar field mod n; the
// field mod p is handled by Solinas reduction in field.go instead) --

type montCtxT struct {
	m     []uint32
	n0inv uint32
	rr    []uint32 // R^2 mod m
}

func n0invOf(m0 uint32) uint32 {
	x := uint32(1)
	for i := 0; i < 5; i++ {
		x *= 2 - m0*x
	}
	return 0 - x
}

// montMul computes a*b*R^-1 mod mc.m via CIOS (interleaved multiply-reduce).
func montMul(a, b []uint32, mc *montCtxT) []uint32 {
	nl := len(mc.m)
	t := make([]uint32, nl+2)

	for i := 0; i < nl; i++ {
		var carry uint64
		for j := 0; j < nl; j++ {
			pr := uint64(a[i])*uint64(b[j]) + uint64(t[j]) + carry
			t[j] = uint32(pr)
			carry = pr >> 32
		}
		s := uint64(t[nl]) + carry
		t[nl] = uint32(s)
		t[nl+1] += uint32(s >> 32)

		mi := t[0] * mc.n0inv
		carry = 0
		for j := 0; j < nl; j++ {
			pr := uint64(mi)*uint64(mc.m[j]) + uint64(t[j]) + carry
			t[j] = uint32(pr)
			carry = pr >> 32
		}
		s = uint64(t[nl]) + carry
		t[nl] = uint32(s)
		t[nl+1] += uint32(s >> 32)

		for j := 0; j <= nl; j++ {
			t[j] = t[j+1]
		}
		t[nl+1] = 0
	}

	out := make([]uint32, nl)
	copy(out, t[:nl])
	// The overflow limb must take part in the comparison: t can exceed
	// m while its low limbs alone look smaller.
	if t[nl] != 0 || 0 <= cmpN(out, mc.m) {
		out, _ = subN(out, mc.m)
	}
	return out
}

func montSetup(m []uint32) *montCtxT {
	nl := len(m)
	mc := &montCtxT{m: m, n0inv: n0invOf(m[0])}

	// R^2 mod m by doubling from 1, 2*32*nl times: 32*nl doublings reach
	// R, the rest reach R^2. Shifts, compares and subtracts only --
	// deliberately does NOT assume the top bit of m is set (that
	// assumption was a real bug in bignum.c for an unnormalised modulus).
	r := zeroLimbs(nl)
	r[0] = 1
	for i := 0; i < 2*32*nl; i++ {
		var carry uint32
		for j := 0; j < nl; j++ {
			hi := r[j] >> 31
			r[j] = (r[j] << 1) | carry
			carry = hi
		}
		if carry != 0 || 0 <= cmpN(r, m) {
			r, _ = subN(r, m)
		}
	}
	mc.rr = r
	return mc
}

func toMont(a []uint32, mc *montCtxT) []uint32   { return montMul(a, mc.rr, mc) }
func fromMont(a []uint32, mc *montCtxT) []uint32 { return montMul(a, oneLimbs(len(mc.m)), mc) }

// -- modular inversion --
//
// Binary extended Euclid (HAC 14.61, for an odd modulus): shifts and
// subtractions only. VARIABLE TIME -- every value inverted here is public
// (from a signature, a hash, a point being checked), and nothing secret may
// ever be passed to it.

// shr1N shifts x right by one bit, shifting `top` into the most significant
// bit of the result.
func shr1N(x []uint32, top uint32) {
	nl := len(x)
	for i := 0; i < nl; i++ {
		var hi uint32
		if i+1 < nl {
			hi = x[i+1] & 1
		} else {
			hi = top
		}
		x[i] = (x[i] >> 1) | (hi << 31)
	}
}

// halfMod computes x/2 mod m in place, for 0 <= x < m, m odd.
func halfMod(x, m []uint32) {
	if x[0]&1 != 0 {
		sum, c := addN(x, m)
		copy(x, sum)
		shr1N(x, c)
	} else {
		shr1N(x, 0)
	}
}

// invMod returns a^-1 mod m: m odd, 0 < a < m, gcd(a, m) = 1 -- true of both
// curve primes p and both orders n here, and every nonzero value below them.
// Given 0 (or a shared factor) it returns 0 rather than looping forever.
func invMod(a, m []uint32) []uint32 {
	nl := len(a)
	u := cloneLimbs(a)
	v := cloneLimbs(m)
	x1 := oneLimbs(nl)
	x2 := zeroLimbs(nl)

	for !isOneN(u) && !isOneN(v) {
		if isZeroN(u) || isZeroN(v) {
			return zeroLimbs(nl)
		}
		for u[0]&1 == 0 {
			shr1N(u, 0)
			halfMod(x1, m)
		}
		for v[0]&1 == 0 {
			shr1N(v, 0)
			halfMod(x2, m)
		}
		if 0 <= cmpN(u, v) {
			r, _ := subN(u, v)
			u = r
			x1 = modSub(x1, x2, m)
		} else {
			r, _ := subN(v, u)
			v = r
			x2 = modSub(x2, x1, m)
		}
	}
	if isOneN(u) {
		return x1
	}
	return x2
}

// montInv returns the inverse of a Montgomery-form value, in Montgomery form.
func montInv(a []uint32, mc *montCtxT) []uint32 {
	x := fromMont(a, mc)
	x = invMod(x, mc.m)
	return toMont(x, mc)
}
