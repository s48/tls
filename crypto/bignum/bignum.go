// Package bignum implements big-integer arithmetic for this project's
// two uses of it: verifying an RSA signature (this file -- modular
// exponentiation with a small public exponent, a Go port of
// bignum.c from the zeitlos project, sw/apps/web/bignum.c), and the
// naive elliptic-curve packages' field/scalar arithmetic (arith.go --
// general add/subtract/multiply/reduce, built without division or
// GCD, which is what lets this stay in that original Go port's
// spirit despite growing well past verifying one RSA signature).
//
// Deliberately not constant time: everything bignum.go touches during
// RSA signature verification is PUBLIC -- a public modulus, a public
// exponent, a signature that arrived over the wire, and a hash of
// data the attacker already has. There is no secret to leak here, so
// constant-time discipline buys nothing. ModExp requires an odd
// modulus and documents that rather than growing a "private" flag.
// arith.go's functions make the same non-constant-time trade for a
// different, explicitly accepted reason -- see its own header
// comment.
//
// Uses Montgomery reduction (CIOS, interleaved multiply-and-reduce) because
// division is the expensive part of modular exponentiation and Montgomery
// reduction replaces it with another multiply.
package bignum

import "errors"

// MaxBits is the largest modulus this package supports: 4096 bits.
// RSA-2048 is the overwhelming majority of what is on the web, RSA-4096
// exists on a few roots, and anything larger is not a key this client
// needs to interoperate with.
const MaxBits = 4096

// MaxLimbs is MaxBits worth of 32-bit limbs.
const MaxLimbs = MaxBits / 32

// IntT is an arbitrary-precision non-negative integer, up to MaxBits bits.
// The zero value is the integer 0.
type IntT struct {
	v [MaxLimbs]uint32 // little-endian limbs
	n int              // limbs in use
}

func (a *IntT) trim() {
	for 0 < a.n && a.v[a.n-1] == 0 {
		a.n--
	}
}

// FromBytes decodes a big-endian byte string (as it appears in DER) into
// an IntT. Leading zero bytes are dropped. It returns an error if the
// value is wider than MaxBits.
func FromBytes(data []byte) (IntT, error) {
	var a IntT

	// Leading zeros carry no value and would otherwise inflate the limb
	// count -- which matters because DER integers are routinely padded
	// with one to keep them positive.
	for 0 < len(data) && data[0] == 0 {
		data = data[1:]
	}

	if MaxLimbs*4 < len(data) {
		return IntT{}, errors.New("bignum: value wider than MaxBits")
	}

	for i, b := range data {
		byteFromEnd := len(data) - 1 - i
		a.v[byteFromEnd/4] |= uint32(b) << (8 * uint(byteFromEnd%4))
	}
	a.n = (len(data) + 3) / 4
	a.trim()

	return a, nil
}

// Bytes encodes a as big-endian bytes, left-padded with zeros to exactly
// length bytes. It returns an error if the value does not fit, which for
// a signature check means the result is not a valid encoded message and
// the caller must reject it rather than truncate it.
func (a IntT) Bytes(length int) ([]byte, error) {
	need := (a.Bits() + 7) / 8
	if length < need {
		return nil, errors.New("bignum: value does not fit in requested length")
	}

	out := make([]byte, length)
	for i := 0; i < need; i++ {
		byteFromEnd := i
		out[length-1-i] = byte(a.v[byteFromEnd/4] >> (8 * uint(byteFromEnd%4)))
	}
	return out, nil
}

// Bits returns the number of significant bits in a.
func (a IntT) Bits() int {
	if a.n == 0 {
		return 0
	}
	top := a.v[a.n-1]
	bits := (a.n - 1) * 32
	for top != 0 {
		bits++
		top >>= 1
	}
	return bits
}

// Cmp returns -1, 0 or 1 as a is less than, equal to, or greater than b.
func (a IntT) Cmp(b IntT) int {
	n := a.n
	if n < b.n {
		n = b.n
	}
	for i := n - 1; 0 <= i; i-- {
		var x, y uint32
		if i < a.n {
			x = a.v[i]
		}
		if i < b.n {
			y = b.v[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// -- primitives on raw limb slices ----------------------------------
//
// These work on plain []uint32 rather than IntT because the Montgomery
// inner loop needs an n+2-limb accumulator that is not a valid IntT.

// limbsSub computes r -= m in place, assuming r >= m, over the low n
// limbs of each slice. It returns the final borrow, which the caller uses
// to decide whether the subtraction should have happened at all.
func limbsSub(r, m []uint32, n int) uint32 {
	var borrow uint64
	for i := 0; i < n; i++ {
		d := uint64(r[i]) - uint64(m[i]) - borrow
		r[i] = uint32(d)
		if d>>32 != 0 {
			borrow = 1
		} else {
			borrow = 0
		}
	}
	return uint32(borrow)
}

func limbsCmp(a, b []uint32, n int) int {
	for i := n - 1; 0 <= i; i-- {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// montN0Inv computes -n0^-1 mod 2^32 by Newton iteration, where n0 is the
// low limb of an odd modulus. Each step doubles the number of correct
// bits, so five steps take the initial 2 bits of accuracy past 32.
// Requires n0 to be odd.
func montN0Inv(n0 uint32) uint32 {
	x := uint32(1)
	for i := 0; i < 5; i++ {
		x *= 2 - n0*x
	}
	return 0 - x
}

// montMul computes out = a * b * R^-1 mod m, where R = 2^(32n), using
// CIOS (interleaved multiply-and-reduce): one pass, one temporary, no
// intermediate 2n-limb product to hold. out, a, b and m must each have at
// least n valid limbs; out may alias a and/or b (the accumulator t is a
// separate array and is only copied into out at the very end, after a and
// b have been fully read, exactly as in the original C).
func montMul(out, a, b, m []uint32, n int, n0inv uint32) {
	var t [MaxLimbs + 2]uint32

	for i := 0; i < n; i++ {
		var carry uint32

		// t += a[i] * b
		for j := 0; j < n; j++ {
			p := uint64(a[i])*uint64(b[j]) + uint64(t[j]) + uint64(carry)
			t[j] = uint32(p)
			carry = uint32(p >> 32)
		}
		{
			s := uint64(t[n]) + uint64(carry)
			t[n] = uint32(s)
			t[n+1] += uint32(s >> 32)
		}

		// t += (t[0] * n0inv) * m, which makes the low limb zero.
		mi := t[0] * n0inv
		carry = 0
		for j := 0; j < n; j++ {
			p := uint64(mi)*uint64(m[j]) + uint64(t[j]) + uint64(carry)
			t[j] = uint32(p)
			carry = uint32(p >> 32)
		}
		{
			s := uint64(t[n]) + uint64(carry)
			t[n] = uint32(s)
			t[n+1] += uint32(s >> 32)
		}

		// shift down one limb
		for j := 0; j <= n; j++ {
			t[j] = t[j+1]
		}
		t[n+1] = 0
	}

	// The result is below 2m, so at most one subtraction is needed. The
	// overflow limb has to be part of that decision: t can exceed m
	// while its low n limbs compare as smaller.
	if t[n] != 0 || 0 <= limbsCmp(t[:n], m[:n], n) {
		limbsSub(t[:n], m[:n], n)
	}

	copy(out[:n], t[:n])
}

// montSetup computes n0inv and R^2 mod m, the two things entering
// Montgomery form needs. m must be odd with n significant limbs,
// both already checked by the caller.
//
// R^2 mod m is computed by doubling 64n times starting from 1: that
// reaches 2^(32n) = R after the first 32n doublings, and R * 2^(32n)
// = R^2 after the rest. Only shifts, compares and subtracts -- no
// division, which is the whole reason for using Montgomery here.
//
// The obvious shortcut is to write R mod m as R - m, since a single
// subtraction lands in range. THAT IS ONLY TRUE WHEN THE TOP BIT OF
// THE TOP LIMB IS SET. Every RSA modulus satisfies it -- their bit
// lengths are multiples of 8 and the high bit is always on -- but a
// modulus like 497 or 2^2000+1 does not, and taking the shortcut
// unconditionally silently produces zero for those. The shortcut
// below is GUARDED on that bit: it is taken only when the modulus
// is normalised, and the general (slower but always correct) path
// runs otherwise. An RSA modulus is always normalised; the scalar
// fields this package may also be asked to serve are not
// necessarily.
func montSetup(m IntT, n int) (n0inv uint32, rr [MaxLimbs]uint32) {
	n0inv = montN0Inv(m.v[0])

	normalised := m.v[n-1]&0x80000000 != 0
	var start int

	if normalised {
		// rr = R - m, computed as (0 - m) in n limbs, which is
		// exactly 2^(32n) - m.
		var borrow uint64
		for j := 0; j < n; j++ {
			d := uint64(0) - uint64(m.v[j]) - borrow
			rr[j] = uint32(d)
			if d>>32 != 0 {
				borrow = 1
			} else {
				borrow = 0
			}
		}
		start = 32 * n
	} else {
		rr[0] = 1
		start = 0
	}

	// A modulus of 1 makes everything zero and this loop spins
	// harmlessly; nothing valid reaches here with one.
	for i := start; i < 64*n; i++ {
		var carry uint32
		for j := 0; j < n; j++ {
			hi := rr[j] >> 31
			rr[j] = (rr[j] << 1) | carry
			carry = hi
		}
		if carry != 0 || 0 <= limbsCmp(rr[:n], m.v[:n], n) {
			limbsSub(rr[:n], m.v[:n], n)
		}
	}

	return n0inv, rr
}

// MontCtx precomputes what repeated modular multiplication against
// the same fixed, odd modulus needs, so that cost is paid once per
// modulus rather than once per multiplication. m must be odd -- see
// NewMontCtx. Unlike ModExp (a one-shot operation that sets this up
// for itself), MontCtx is for a caller doing many multiplications
// against the SAME modulus, such as a field or scalar group's
// arithmetic -- see ToMont/FromMont/MulMod below.
type MontCtx struct {
	m     IntT
	n     int
	n0inv uint32
	rr    [MaxLimbs]uint32 // R^2 mod m
}

// NewMontCtx builds a MontCtx for m, under the same three
// preconditions ModExp itself checks: m must be odd, nonzero, and no
// wider than MaxBits.
func NewMontCtx(m IntT) (MontCtx, error) {
	n := m.n

	if n == 0 {
		return MontCtx{}, errors.New("bignum: zero modulus")
	}
	if m.v[0]&1 == 0 {
		return MontCtx{}, errors.New("bignum: modulus must be odd")
	}
	if MaxLimbs < n {
		return MontCtx{}, errors.New("bignum: modulus wider than MaxBits")
	}

	n0inv, rr := montSetup(m, n)
	return MontCtx{m: m, n: n, n0inv: n0inv, rr: rr}, nil
}

// MustMontCtx is NewMontCtx, panicking on error -- for a package-level
// var built from a fixed, known-good modulus (a field prime, a
// curve's order), where a failure would mean the constant itself is
// wrong, not bad input.
func MustMontCtx(m IntT) MontCtx {
	ctx, err := NewMontCtx(m)
	if err != nil {
		panic("bignum: " + err.Error())
	}
	return ctx
}

// ToMont converts a (which must be < ctx's modulus) into Montgomery
// form: a*R mod m.
func (ctx *MontCtx) ToMont(a IntT) IntT {
	var av [MaxLimbs]uint32
	copy(av[:a.n], a.v[:a.n])
	var out [MaxLimbs]uint32
	montMul(out[:], av[:], ctx.rr[:], ctx.m.v[:], ctx.n, ctx.n0inv)
	return FromLimbs(out[:ctx.n])
}

// FromMont converts a Montgomery-form value (a*R mod m) back to
// ordinary form -- multiplying by 1 is exactly what undoes the R
// factor.
func (ctx *MontCtx) FromMont(a IntT) IntT {
	var av, one [MaxLimbs]uint32
	copy(av[:a.n], a.v[:a.n])
	one[0] = 1
	var out [MaxLimbs]uint32
	montMul(out[:], av[:], one[:], ctx.m.v[:], ctx.n, ctx.n0inv)
	return FromLimbs(out[:ctx.n])
}

// MulMod computes a*b*R^-1 mod m for a, b already in Montgomery form
// -- which IS their ordinary product, still in Montgomery form,
// since each operand's extra factor of R cancels exactly one of the
// R^-1 factors montMul divides out.
func (ctx *MontCtx) MulMod(a, b IntT) IntT {
	var av, bv [MaxLimbs]uint32
	copy(av[:a.n], a.v[:a.n])
	copy(bv[:b.n], b.v[:b.n])
	var out [MaxLimbs]uint32
	montMul(out[:], av[:], bv[:], ctx.m.v[:], ctx.n, ctx.n0inv)
	return FromLimbs(out[:ctx.n])
}

// ModExp computes out = base^exp mod m.
//
// m MUST BE ODD: Montgomery reduction requires it, and every RSA modulus
// is a product of two odd primes, so this costs nothing in practice -- but
// it is checked rather than assumed, because a caller that somehow
// supplies an even modulus would otherwise get a silently wrong answer,
// and a silently wrong answer here is a signature that verifies when it
// should not.
//
// ModExp returns an error if the modulus is even, zero or wider than
// MaxBits, or if base is not already less than it. The last is not a
// convenience check: for an RSA signature, s >= n is invalid, and
// reducing it instead of refusing would accept something the standard
// rejects.
func ModExp(base, exp, m IntT) (IntT, error) {
	n := m.n

	if n == 0 {
		return IntT{}, errors.New("bignum: zero modulus")
	}
	if m.v[0]&1 == 0 {
		return IntT{}, errors.New("bignum: modulus must be odd")
	}
	if MaxLimbs < n {
		return IntT{}, errors.New("bignum: modulus wider than MaxBits")
	}

	n0inv, rr := montSetup(m, n)

	// x = base mod m, in Montgomery form.
	//
	// A base at or above the modulus is REFUSED, not reduced: an RSA
	// signature must satisfy 0 <= s < n, and one that does not is
	// invalid. Reducing it instead would quietly accept a signature the
	// standard rejects. Comparing with Cmp (which compares values, not
	// limb counts) matters here -- comparing limb counts alone would let
	// through any base occupying the same number of limbs as the
	// modulus even when numerically larger.
	if 0 <= base.Cmp(m) {
		return IntT{}, errors.New("bignum: base >= modulus")
	}
	var b [MaxLimbs]uint32
	copy(b[:base.n], base.v[:base.n])

	var x [MaxLimbs]uint32
	montMul(x[:], b[:], rr[:], m.v[:], n, n0inv)

	// r = 1 in Montgomery form, i.e. R mod m. Obtained the same way
	// everything else enters Montgomery form: multiply by R^2.
	var r [MaxLimbs]uint32
	{
		var one [MaxLimbs]uint32
		one[0] = 1
		montMul(r[:], one[:], rr[:], m.v[:], n, n0inv)
	}

	// Square-and-multiply, most significant bit first.
	for bit := exp.Bits() - 1; 0 <= bit; bit-- {
		montMul(r[:], r[:], r[:], m.v[:], n, n0inv)
		if (exp.v[bit/32]>>(uint(bit)%32))&1 != 0 {
			montMul(r[:], r[:], x[:], m.v[:], n, n0inv)
		}
	}

	// Out of Montgomery form: multiply by 1.
	{
		var one [MaxLimbs]uint32
		one[0] = 1
		montMul(r[:], r[:], one[:], m.v[:], n, n0inv)
	}

	var out IntT
	copy(out.v[:n], r[:n])
	out.n = n
	out.trim()

	return out, nil
}
