// Package bignum is the big-integer arithmetic under curve25519, ecdsa
// and ed25519. Modular multiplication uses Montgomery reduction (CIOS,
// interleaved multiply and reduce) to avoid division.
//
// Values are passed by pointer, and each operation writes its result
// into a destination, which may be one of its inputs. Nothing here
// allocates, so that code using it can keep its working values in one
// workspace per operation (see FieldT). The original, value-passing
// version is internal/ref, kept for testing against.
//
// Nothing here is constant time. ecdsa and the verifying half of
// ed25519 only have public inputs. X25519 and ed25519 signing do not,
// and accept the timing side channel in exchange for small code.
package bignum

// MaxBits is enough for products of P-384 values and for Ed25519's
// 512-bit hashes.
const MaxBits = 768
const MaxLimbs = MaxBits / 32

// IntT is a non-negative integer. Limbs at and above n are zero, which
// the field operations rely on when they read a fixed number of limbs.
type IntT struct {
	v [MaxLimbs]uint32 // little-endian limbs
	n int              // limbs in use
}

// FromLimbs returns the integer with these little-endian limbs. It is
// for constants.
func FromLimbs(limbs []uint32) IntT {
	var a IntT
	for i, limb := range limbs {
		a.v[i] = limb
	}
	a.n = len(limbs)
	a.trim()
	return a
}

func (z *IntT) zero() {
	for i := range MaxLimbs {
		z.v[i] = 0
	}
	z.n = 0
}

func (a *IntT) trim() {
	for 0 < a.n && a.v[a.n-1] == 0 {
		a.n--
	}
}

func (z *IntT) Set(a *IntT) {
	z.v = a.v
	z.n = a.n
}

func (z *IntT) SetUint64(v uint64) {
	z.zero()
	z.v[0] = uint32(v)
	z.v[1] = uint32(v >> 32)
	z.n = 2
	z.trim()
}

// SetLE sets z from little-endian bytes. It returns false, leaving z
// zero, if there are more than MaxBits of them.
func (z *IntT) SetLE(b []byte) bool {
	z.zero()
	if MaxLimbs*4 < len(b) {
		return false
	}
	for i := range len(b) {
		z.v[i/4] |= uint32(b[i]) << (8 * uint(i%4))
	}
	z.n = (len(b) + 3) / 4
	z.trim()
	return true
}

// SetBE sets z from big-endian bytes. It returns false, leaving z zero,
// if there are more than MaxBits of them.
func (z *IntT) SetBE(b []byte) bool {
	z.zero()
	if MaxLimbs*4 < len(b) {
		return false
	}
	for i := range len(b) {
		fromEnd := len(b) - 1 - i
		z.v[fromEnd/4] |= uint32(b[i]) << (8 * uint(fromEnd%4))
	}
	z.n = (len(b) + 3) / 4
	z.trim()
	return true
}

// PutLE writes a into all of out, little-endian. It returns false if a
// does not fit.
func (a *IntT) PutLE(out []byte) bool {
	if len(out)*8 < a.Bits() {
		return false
	}
	for i := range len(out) {
		out[i] = 0
		if i/4 < MaxLimbs {
			out[i] = byte(a.v[i/4] >> (8 * uint(i%4)))
		}
	}
	return true
}

// PutBE writes a into all of out, big-endian. It returns false if a
// does not fit.
func (a *IntT) PutBE(out []byte) bool {
	if len(out)*8 < a.Bits() {
		return false
	}
	for i := range len(out) {
		fromEnd := len(out) - 1 - i
		out[i] = 0
		if fromEnd/4 < MaxLimbs {
			out[i] = byte(a.v[fromEnd/4] >> (8 * uint(fromEnd%4)))
		}
	}
	return true
}

func (a *IntT) IsZero() bool { return a.n == 0 }

// Bit returns bit i of a.
func (a *IntT) Bit(i int) uint32 {
	if a.n*32 <= i {
		return 0
	}
	return (a.v[i/32] >> uint(i%32)) & 1
}

// Bits returns the length of a in bits.
func (a *IntT) Bits() int {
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

// Cmp returns -1, 0 or 1 as a < b, a == b, or b < a.
func (a *IntT) Cmp(b *IntT) int {
	if a.n != b.n {
		if a.n < b.n {
			return -1
		}
		return 1
	}
	return limbsCmp(&a.v, &b.v, a.n)
}

// SubFrom sets z to z - a. a must not be greater than z.
func (z *IntT) SubFrom(a *IntT) {
	limbsSub(&z.v, &a.v, z.n)
	z.trim()
}

// ModReduce sets z to a mod m, a bit at a time, for a of any length. z
// must not be a, and m must have fewer than MaxLimbs limbs.
func ModReduce(z *IntT, a *IntT, m *IntT) {
	n := m.n
	z.zero()
	for bit := a.Bits() - 1; 0 <= bit; bit-- {
		// z = 2z + bit, over n+1 limbs.
		carry := a.Bit(bit)
		for i := 0; i <= n; i++ {
			hi := z.v[i] >> 31
			z.v[i] = (z.v[i] << 1) | carry
			carry = hi
		}
		if z.v[n] != 0 || 0 <= limbsCmp(&z.v, &m.v, n) {
			z.v[n] -= limbsSub(&z.v, &m.v, n)
		}
	}
	z.n = n
	z.trim()
}

// limbsCmp compares the low n limbs of a and b.
func limbsCmp(a *[MaxLimbs]uint32, b *[MaxLimbs]uint32, n int) int {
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

// limbsSub subtracts the low n limbs of b from those of a, and returns
// the borrow.
func limbsSub(a *[MaxLimbs]uint32, b *[MaxLimbs]uint32, n int) uint32 {
	var borrow uint64
	for i := range n {
		d := uint64(a[i]) - uint64(b[i]) - borrow
		a[i] = uint32(d)
		borrow = (d >> 32) & 1
	}
	return uint32(borrow)
}
