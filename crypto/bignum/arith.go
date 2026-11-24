// General-purpose arithmetic for curve25519, ecdsa and ed25519. Like
// the rest of the package it is division-free and not constant time.

package bignum

// FromUint64 makes an IntT from a small constant.
func FromUint64(v uint64) IntT {
	var a IntT
	a.v[0] = uint32(v)
	a.v[1] = uint32(v >> 32)
	a.n = 2
	a.trim()
	return a
}

// FromLimbs makes an IntT from at most MaxLimbs little-endian limbs.
func FromLimbs(limbs []uint32) IntT {
	var a IntT
	a.n = copy(a.v[:], limbs)
	a.trim()
	return a
}

// IsZero reports whether a is the integer 0.
func (a IntT) IsZero() bool { return a.n == 0 }

// Bit returns bit i of a, which is 0 beyond a's significant bits.
func (a IntT) Bit(i int) uint32 {
	limb := i / 32
	if a.n <= limb {
		return 0
	}
	return (a.v[limb] >> uint(i%32)) & 1
}

// Add returns a + b, which must fit within MaxBits.
func Add(a, b IntT) IntT {
	n := a.n
	if n < b.n {
		n = b.n
	}
	var out IntT
	var carry uint64
	for i := 0; i < n; i++ {
		var x, y uint32
		if i < a.n {
			x = a.v[i]
		}
		if i < b.n {
			y = b.v[i]
		}
		s := uint64(x) + uint64(y) + carry
		out.v[i] = uint32(s)
		carry = s >> 32
	}
	if carry != 0 {
		out.v[n] = uint32(carry)
		n++
	}
	out.n = n
	out.trim()
	return out
}

// Sub returns a - b, which must not be negative.
func Sub(a, b IntT) IntT {
	var out IntT
	var borrow uint64
	for i := 0; i < a.n; i++ {
		var y uint32
		if i < b.n {
			y = b.v[i]
		}
		d := uint64(a.v[i]) - uint64(y) - borrow
		out.v[i] = uint32(d)
		if d>>32 != 0 {
			borrow = 1
		} else {
			borrow = 0
		}
	}
	out.n = a.n
	out.trim()
	return out
}

// Mul returns a * b, which must fit within MaxBits.
func Mul(a, b IntT) IntT {
	var t [MaxLimbs]uint32
	for i := 0; i < a.n; i++ {
		var carry uint64
		for j := 0; j < b.n; j++ {
			p := uint64(a.v[i])*uint64(b.v[j]) + uint64(t[i+j]) + carry
			t[i+j] = uint32(p)
			carry = p >> 32
		}
		// The final carry may ripple through limbs left by earlier rows.
		k := i + b.n
		for carry != 0 {
			s := uint64(t[k]) + carry
			t[k] = uint32(s)
			carry = s >> 32
			k++
		}
	}
	var out IntT
	out.v = t
	out.n = a.n + b.n
	out.trim()
	return out
}

// Mod returns a mod m, for nonzero m, by binary long division: each bit
// of a is shifted into a remainder that is conditionally reduced.
func Mod(a, m IntT) IntT {
	var r IntT
	for bit := a.Bits() - 1; 0 <= bit; bit-- {
		r = Add(r, r)
		if a.Bit(bit) != 0 {
			r = Add(r, FromUint64(1))
		}
		if 0 <= r.Cmp(m) {
			r = Sub(r, m)
		}
	}
	return r
}

// ModAdd returns (a + b) mod m, for a and b already below m.
func ModAdd(a, b, m IntT) IntT {
	s := Add(a, b)
	if 0 <= s.Cmp(m) {
		s = Sub(s, m)
	}
	return s
}

// ModSub returns (a - b) mod m, for a and b already below m.
func ModSub(a, b, m IntT) IntT {
	if 0 <= a.Cmp(b) {
		return Sub(a, b)
	}
	return Sub(Add(a, m), b)
}

// MulMod returns (a * b) mod m.
func MulMod(a, b, m IntT) IntT { return Mod(Mul(a, b), m) }

// ModInverse returns a's inverse mod a prime m, as a^(m-2) mod m. The
// "inverse" of 0 is 0, not an error.
func ModInverse(a, m IntT) (IntT, error) {
	return ModExp(a, Sub(m, FromUint64(2)), m)
}
