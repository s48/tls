// Package ref is the original crypto/bignum, which passes and returns
// its values by value, kept as a reference for testing the current
// bignum against. Nothing outside the tests uses it.
//
// It was the big-integer arithmetic under curve25519, ecdsa and
// ed25519. Modular exponentiation uses Montgomery reduction (CIOS,
// interleaved multiply and reduce) to avoid division.
//
// Nothing here is constant time. ecdsa and the verifying half of
// ed25519 only have public inputs. X25519 and ed25519 signing do not,
// and accept the timing side channel in exchange for small code.
package ref

import "errors"

// MaxBits is the widest integer this package supports.
const MaxBits = 4096

// MaxLimbs is MaxBits worth of 32-bit limbs.
const MaxLimbs = MaxBits / 32

// IntT is a non-negative integer of up to MaxBits bits. The zero value
// is 0.
type IntT struct {
	v [MaxLimbs]uint32 // little-endian limbs
	n int              // limbs in use
}

func (a *IntT) trim() {
	for 0 < a.n && a.v[a.n-1] == 0 {
		a.n--
	}
}

// FromBytes decodes a big-endian byte string. It returns an error if
// the value is wider than MaxBits.
func FromBytes(data []byte) (IntT, error) {
	var a IntT

	// DER integers are routinely padded with a zero.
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

// Bytes encodes a as big-endian bytes, left-padded to length. It
// returns an error if a does not fit.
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

// Primitives on raw limb slices, rather than IntT, because the
// Montgomery inner loop's accumulator is not a valid IntT.

// limbsSub computes r -= m over the low n limbs and returns the borrow.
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

// montN0Inv computes -n0^-1 mod 2^32 for odd n0, by Newton iteration.
// Each step doubles the number of correct bits.
func montN0Inv(n0 uint32) uint32 {
	x := uint32(1)
	for i := 0; i < 5; i++ {
		x *= 2 - n0*x
	}
	return 0 - x
}

// montMul computes out = a * b * R^-1 mod m, where R = 2^(32n). out may
// alias a or b.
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

// montSetup computes n0inv and R^2 mod m, which Montgomery form needs.
// m must be odd, with n significant limbs.
//
// R^2 mod m is found by doubling 1 64n times. If m's top bit is set
// then R mod m is just R - m, which skips the first half; for any other
// m that shortcut would give a wrong answer.
func montSetup(m IntT, n int) (n0inv uint32, rr [MaxLimbs]uint32) {
	n0inv = montN0Inv(m.v[0])

	normalised := m.v[n-1]&0x80000000 != 0
	var start int

	if normalised {
		// rr = R - m, computed as 0 - m in n limbs.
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

// MontCtx is what repeated multiplication by the same odd modulus
// needs, computed once.
type MontCtx struct {
	m     IntT
	n     int
	n0inv uint32
	rr    [MaxLimbs]uint32 // R^2 mod m
}

// NewMontCtx makes a MontCtx for m, which must be odd.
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

// MustMontCtx is NewMontCtx for a known-good modulus. It panics on
// error.
func MustMontCtx(m IntT) MontCtx {
	ctx, err := NewMontCtx(m)
	if err != nil {
		panic("bignum: " + err.Error())
	}
	return ctx
}

// ToMont converts a, which must be below the modulus, to Montgomery
// form, a*R mod m.
func (ctx *MontCtx) ToMont(a IntT) IntT {
	var av [MaxLimbs]uint32
	copy(av[:a.n], a.v[:a.n])
	var out [MaxLimbs]uint32
	montMul(out[:], av[:], ctx.rr[:], ctx.m.v[:], ctx.n, ctx.n0inv)
	return FromLimbs(out[:ctx.n])
}

// FromMont converts from Montgomery form.
func (ctx *MontCtx) FromMont(a IntT) IntT {
	var av, one [MaxLimbs]uint32
	copy(av[:a.n], a.v[:a.n])
	one[0] = 1
	var out [MaxLimbs]uint32
	montMul(out[:], av[:], one[:], ctx.m.v[:], ctx.n, ctx.n0inv)
	return FromLimbs(out[:ctx.n])
}

// MulMod multiplies two values in Montgomery form. The product is also
// in Montgomery form.
func (ctx *MontCtx) MulMod(a, b IntT) IntT {
	var av, bv [MaxLimbs]uint32
	copy(av[:a.n], a.v[:a.n])
	copy(bv[:b.n], b.v[:b.n])
	var out [MaxLimbs]uint32
	montMul(out[:], av[:], bv[:], ctx.m.v[:], ctx.n, ctx.n0inv)
	return FromLimbs(out[:ctx.n])
}

// ModExp returns base^exp mod m. It returns an error if m is even, zero
// or wider than MaxBits, or if base is not below m.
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

	// A base that is too large is refused, not reduced.
	if 0 <= base.Cmp(m) {
		return IntT{}, errors.New("bignum: base >= modulus")
	}
	var b [MaxLimbs]uint32
	copy(b[:base.n], base.v[:base.n])

	var x [MaxLimbs]uint32
	montMul(x[:], b[:], rr[:], m.v[:], n, n0inv)

	// r = 1 in Montgomery form.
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
