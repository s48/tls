// This file adds general-purpose arithmetic to the package above --
// plain add/subtract/multiply, reduction mod an arbitrary modulus, and
// a Fermat's-little-theorem modular inverse built on bignum.go's own
// ModExp -- for the naive (math/big-free) implementations of
// curve25519, ecdsa, and ed25519's field and scalar arithmetic.
//
// Division-free, same as bignum.go: Mod reduces by shifting one bit
// of the dividend at a time into a running remainder and
// conditionally subtracting the modulus, the same technique
// bignum.go's own ModExp already uses to compute R^2 mod m without a
// division instruction, just generalized from a fixed power of two
// to an arbitrary value. ModInverse needs no GCD, because it is
// Fermat's identity (a^(m-2) mod m) rather than the extended
// Euclidean algorithm -- valid exactly because every modulus the
// naive crypto packages ever call it with is prime.
//
// Not constant time, for a different reason than bignum.go's own
// functions: curve25519.X25519 and ed25519.Sign call these on secret
// key material (an ephemeral ECDH scalar; a signing seed), and that
// is a deliberate, explicitly accepted trade of timing-side-channel
// resistance for code size -- see those packages' own header
// comments. ecdsa.Verify and ed25519.Verify, like bignum.go's own
// ModExp, only ever see public inputs.
package bignum

// FromUint64 builds an IntT from a plain machine-width value -- for
// the small constants ("2", "3", "19", ...) the naive elliptic-curve
// packages build field and curve constants from, where loading a
// byte string would be a strange way to say "two".
func FromUint64(v uint64) IntT {
	var a IntT
	a.v[0] = uint32(v)
	a.v[1] = uint32(v >> 32)
	a.n = 2
	a.trim()
	return a
}

// FromLimbs builds an IntT directly from little-endian 32-bit limbs --
// the same representation IntT stores internally, so a
// domain-parameter table already in that shape (as crypto/ecdsa's
// curve.go has) loads with a straight copy, no byte-order or decimal
// conversion needed. limbs must fit within MaxLimbs.
func FromLimbs(limbs []uint32) IntT {
	var a IntT
	a.n = copy(a.v[:], limbs)
	a.trim()
	return a
}

// IsZero reports whether a is the integer 0.
func (a IntT) IsZero() bool { return a.n == 0 }

// Bit returns bit i of a (0 or 1); 0 if i is beyond a's significant
// bits.
func (a IntT) Bit(i int) uint32 {
	limb := i / 32
	if a.n <= limb {
		return 0
	}
	return (a.v[limb] >> uint(i%32)) & 1
}

// Add returns a + b. Both operands and the result must fit within
// MaxBits -- true of every value the naive curve25519/ecdsa/ed25519
// packages pass through it, each at most 384 bits, well short of
// MaxBits (4096).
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

// Sub returns a - b. Requires a >= b: IntT has no representation for
// a negative value, so this is an internal precondition each call
// site establishes itself (with Cmp, as ModSub below does), not a
// boundary this function negotiates -- violating it produces a
// wrapped, meaningless result instead of an error.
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

// Mul returns a * b. The product's width (a.Bits()+b.Bits() bits)
// must fit within MaxBits -- true of every multiply the naive
// curve25519/ecdsa/ed25519 packages perform, whose operands are at
// most 384 bits each and so whose products are nowhere near MaxBits
// (4096).
func Mul(a, b IntT) IntT {
	var t [MaxLimbs]uint32
	for i := 0; i < a.n; i++ {
		var carry uint64
		for j := 0; j < b.n; j++ {
			p := uint64(a.v[i])*uint64(b.v[j]) + uint64(t[i+j]) + carry
			t[i+j] = uint32(p)
			carry = p >> 32
		}
		// The row's final carry may still need to ripple through
		// whatever earlier rows already left in t, not just land in
		// one fresh limb.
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

// Mod returns a mod m. m must not be zero.
//
// Computed by binary long division: one bit of a at a time, shifted
// into a running remainder that is conditionally reduced by m -- the
// same shift/compare/subtract technique bignum.go's own ModExp
// already uses to bring R^2 into range, generalized from a fixed
// power of two to an arbitrary value. No quotient-digit estimation
// and no division instruction, so this stays inside this package's
// original "no division" rule even though it is, in substance, long
// division.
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

// ModAdd returns (a + b) mod m, for a and b already in [0, m) -- the
// shape every call site in the naive crypto packages has. Add(a,b)
// for two such operands is always below 2m, so one conditional
// subtract suffices; going through the full bit-at-a-time Mod, as
// this used to, paid hundreds of iterations for what one Cmp/Sub
// already settles, exactly like ModSub below.
func ModAdd(a, b, m IntT) IntT {
	s := Add(a, b)
	if 0 <= s.Cmp(m) {
		s = Sub(s, m)
	}
	return s
}

// ModSub returns (a - b) mod m, for a and b already in [0, m) -- the
// shape every call site in the naive crypto packages has. Unlike
// Sub, this handles a < b, by adding m once before subtracting:
// sufficient, exactly because both operands are already reduced, to
// land a + m - b back in [0, m).
func ModSub(a, b, m IntT) IntT {
	if 0 <= a.Cmp(b) {
		return Sub(a, b)
	}
	return Sub(Add(a, m), b)
}

// MulMod returns (a * b) mod m.
func MulMod(a, b, m IntT) IntT { return Mod(Mul(a, b), m) }

// ModInverse returns a's multiplicative inverse mod m, via Fermat's
// little theorem (a^(m-2) mod m, through this package's own ModExp)
// rather than the extended Euclidean algorithm this package has no
// GCD to run -- valid exactly when m is prime, which is true of
// every modulus the naive crypto packages ever call this with (a
// field prime, or a curve's prime subgroup order).
//
// Unlike a GCD-based inverse, this never reports "not invertible":
// ModInverse(0, m) returns (0, nil) -- 0^(m-2) mod m, via ModExp --
// not an error. A caller that cares whether a is actually invertible
// (mod a prime, that is only true when a itself is 0) must check
// a.IsZero() itself, before calling this.
func ModInverse(a, m IntT) (IntT, error) {
	return ModExp(a, Sub(m, FromUint64(2)), m)
}
