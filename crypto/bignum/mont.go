// Montgomery arithmetic modulo an odd modulus.

package bignum

// MontCtxT holds a modulus and its Montgomery constants. It is not
// changed after NewMontCtx, so one can be shared, as a package
// variable, by any number of FieldTs at once.
type MontCtxT struct {
	m       IntT
	n       int    // limbs in m
	n0inv   uint32 // -1/m mod 2^32
	rr      IntT   // R^2 mod m, where R = 2^(32n)
	mMinus2 IntT   // the exponent for inverses
}

// NewMontCtx returns the context for m, which must be odd, at least 3,
// and have fewer than MaxLimbs limbs. Moduli are constants, so it
// panics if m is not.
func NewMontCtx(m *IntT) *MontCtxT {
	n := m.n
	if m.v[0]&1 == 0 || m.Bits() < 2 || MaxLimbs <= n {
		panic("bignum: unusable modulus")
	}
	ctx := &MontCtxT{n: n}
	ctx.m.Set(m)
	x := uint32(1)
	for range 5 {
		x *= 2 - m.v[0]*x
	}
	ctx.n0inv = 0 - x
	// rr = 2^(64n) mod m, by doubling 1.
	rr := &ctx.rr
	rr.SetUint64(1)
	for range 64 * n {
		var carry uint32
		for j := range n {
			hi := rr.v[j] >> 31
			rr.v[j] = (rr.v[j] << 1) | carry
			carry = hi
		}
		if carry != 0 || 0 <= limbsCmp(&rr.v, &m.v, n) {
			limbsSub(&rr.v, &m.v, n)
		}
	}
	rr.n = n
	rr.trim()
	var two IntT
	two.SetUint64(2)
	ctx.mMinus2.Set(m)
	ctx.mMinus2.SubFrom(&two)
	return ctx
}

// FieldT does arithmetic modulo a MontCtxT's modulus, with its own
// scratch space, so it is not reentrant: each operation that uses one
// has its own, usually in its workspace. Field elements have at most
// the modulus's number of limbs and are less than it. Montgomery form,
// a*R mod m, is what Mul expects; Add and Sub work in either form.
type FieldT struct {
	ctx *MontCtxT
	t   [MaxLimbs + 2]uint32 // montMul's product
	r   IntT                 // Exp's accumulator
	x   IntT                 // a small constant
}

func (f *FieldT) Init(ctx *MontCtxT) { f.ctx = ctx }

// Modulus returns the modulus, which must not be changed.
func (f *FieldT) Modulus() *IntT { return &f.ctx.m }

// montMul sets z to a*b/R mod m. z may be a or b, as it is written only
// at the end.
func (f *FieldT) montMul(z, a, b *IntT) {
	ctx := f.ctx
	t := &f.t
	n := ctx.n
	m := &ctx.m
	for i := range n + 2 {
		t[i] = 0
	}
	for i := range n {
		var carry uint32
		ai := uint64(a.v[i])
		for j := range n {
			p := ai*uint64(b.v[j]) + uint64(t[j]) + uint64(carry)
			t[j] = uint32(p)
			carry = uint32(p >> 32)
		}
		s := uint64(t[n]) + uint64(carry)
		t[n] = uint32(s)
		t[n+1] += uint32(s >> 32)
		mi := uint64(t[0] * ctx.n0inv)
		carry = 0
		for j := range n {
			p := mi*uint64(m.v[j]) + uint64(t[j]) + uint64(carry)
			t[j] = uint32(p)
			carry = uint32(p >> 32)
		}
		s = uint64(t[n]) + uint64(carry)
		t[n] = uint32(s)
		t[n+1] += uint32(s >> 32)
		for j := 0; j <= n; j++ {
			t[j] = t[j+1]
		}
		t[n+1] = 0
	}
	for j := range n {
		z.v[j] = t[j]
	}
	z.n = n
	if t[n] != 0 || 0 <= limbsCmp(&z.v, &m.v, n) {
		limbsSub(&z.v, &m.v, n)
	}
	z.trim()
}

// Mul sets z to a*b, in Montgomery form. z may be a or b.
func (f *FieldT) Mul(z, a, b *IntT) { f.montMul(z, a, b) }

// ToMont sets z to a in Montgomery form. a may be any value with no
// more limbs than the modulus, not only one less than it. z may be a.
func (f *FieldT) ToMont(z, a *IntT) { f.montMul(z, a, &f.ctx.rr) }

// FromMont sets z to a in ordinary form. z may be a.
func (f *FieldT) FromMont(z, a *IntT) {
	f.x.SetUint64(1)
	f.montMul(z, a, &f.x)
}

// Add sets z to a + b. z may be a or b.
func (f *FieldT) Add(z, a, b *IntT) {
	n := f.ctx.n
	var carry uint64
	for i := range n {
		s := uint64(a.v[i]) + uint64(b.v[i]) + carry
		z.v[i] = uint32(s)
		carry = s >> 32
	}
	z.n = n
	if carry != 0 || 0 <= limbsCmp(&z.v, &f.ctx.m.v, n) {
		limbsSub(&z.v, &f.ctx.m.v, n)
	}
	z.trim()
}

// Sub sets z to a - b. z may be a or b.
func (f *FieldT) Sub(z, a, b *IntT) {
	n := f.ctx.n
	var borrow uint64
	for i := range n {
		d := uint64(a.v[i]) - uint64(b.v[i]) - borrow
		z.v[i] = uint32(d)
		borrow = (d >> 32) & 1
	}
	if borrow != 0 {
		var carry uint64
		for i := range n {
			s := uint64(z.v[i]) + uint64(f.ctx.m.v[i]) + carry
			z.v[i] = uint32(s)
			carry = s >> 32
		}
	}
	z.n = n
	z.trim()
}

// Exp sets z to a^e, with a and z in Montgomery form and e an ordinary
// integer. z may be a, but neither may be e.
func (f *FieldT) Exp(z, a, e *IntT) {
	r := &f.r
	f.x.SetUint64(1)
	f.ToMont(r, &f.x)
	for bit := e.Bits() - 1; 0 <= bit; bit-- {
		f.montMul(r, r, r)
		if e.Bit(bit) != 0 {
			f.montMul(r, r, a)
		}
	}
	z.Set(r)
}

// Inverse sets z to 1/a, in Montgomery form, by Fermat's little
// theorem, so the modulus must be prime and a not zero. z may be a.
func (f *FieldT) Inverse(z, a *IntT) { f.Exp(z, a, &f.ctx.mMinus2) }

// CSwap swaps a and b if swap is 1, and not if it is 0, without
// branching on it.
func (f *FieldT) CSwap(swap int, a, b *IntT) {
	mask := 0 - uint32(swap)
	for i := range f.ctx.n {
		d := (a.v[i] ^ b.v[i]) & mask
		a.v[i] ^= d
		b.v[i] ^= d
	}
	dn := (a.n ^ b.n) & int(mask)
	a.n ^= dn
	b.n ^= dn
}
