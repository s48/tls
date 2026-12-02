package bignum

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/s48/tls/crypto/bignum/internal/ref"
)

// The moduli the curve packages use, as big-endian hex.
var testModuli = []string{
	"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",                                 // 2^255-19
	"1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",                                 // Ed25519's L
	"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",                                 // P-256 p
	"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",                                 // P-256 n
	"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", // P-384 p
	"ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", // P-384 n
}

func fromBig(t *testing.T, x *big.Int) IntT {
	var z IntT
	if !z.SetBE(x.Bytes()) {
		t.Fatalf("%v does not fit", x)
	}
	return z
}

func toBig(a *IntT) *big.Int {
	b := make([]byte, MaxLimbs*4)
	a.PutBE(b)
	return new(big.Int).SetBytes(b)
}

func toRef(t *testing.T, a *IntT) ref.IntT {
	r, err := ref.FromBytes(toBig(a).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func fromRef(t *testing.T, r ref.IntT) *big.Int {
	b, err := r.Bytes(MaxLimbs * 4)
	if err != nil {
		t.Fatal(err)
	}
	return new(big.Int).SetBytes(b)
}

func modulus(t *testing.T, s string) *big.Int {
	m, ok := new(big.Int).SetString(s, 16)
	if !ok {
		t.Fatalf("bad modulus %s", s)
	}
	return m
}

// Values below m, including the edges.
func samples(m *big.Int, rng *rand.Rand) []*big.Int {
	values := []*big.Int{
		big.NewInt(0), big.NewInt(1), big.NewInt(2),
		new(big.Int).Sub(m, big.NewInt(1)),
		new(big.Int).Sub(m, big.NewInt(2)),
		new(big.Int).Rsh(m, 1),
	}
	for range 20 {
		values = append(values, new(big.Int).Rand(rng, m))
	}
	return values
}

// Checks the field operations, in Montgomery form, against math/big
// and the original package, with each way that the destination can be
// an input.
func TestFieldOperations(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, ms := range testModuli {
		m := modulus(t, ms)
		mInt := fromBig(t, m)
		ctx := NewMontCtx(&mInt)
		refM := toRef(t, &mInt)
		refCtx := ref.MustMontCtx(refM)
		var f FieldT
		f.Init(ctx)
		if toBig(f.Modulus()).Cmp(m) != 0 {
			t.Fatalf("Modulus() is not %x", m)
		}
		values := samples(m, rng)
		for i, x := range values {
			y := values[(i*7+3)%len(values)]
			xInt, yInt := fromBig(t, x), fromBig(t, y)
			var xm, ym IntT
			f.ToMont(&xm, &xInt)
			f.ToMont(&ym, &yInt)

			// Montgomery form round trip.
			var back IntT
			f.FromMont(&back, &xm)
			if toBig(&back).Cmp(x) != 0 {
				t.Fatalf("FromMont(ToMont(%x)) = %x mod %x", x, toBig(&back), m)
			}

			check := func(name string, got *IntT, want *big.Int) {
				t.Helper()
				var g IntT
				f.FromMont(&g, got)
				if toBig(&g).Cmp(want) != 0 {
					t.Fatalf("%s(%x, %x) = %x, want %x mod %x", name, x, y, toBig(&g), want, m)
				}
			}
			mul := new(big.Int).Mod(new(big.Int).Mul(x, y), m)
			add := new(big.Int).Mod(new(big.Int).Add(x, y), m)
			sub := new(big.Int).Mod(new(big.Int).Sub(x, y), m)
			square := new(big.Int).Mod(new(big.Int).Mul(x, x), m)

			var z IntT
			f.Mul(&z, &xm, &ym)
			check("Mul", &z, mul)
			f.Add(&z, &xm, &ym)
			check("Add", &z, add)
			f.Sub(&z, &xm, &ym)
			check("Sub", &z, sub)

			// The destination as the first input, the second, and both.
			z = xm
			f.Mul(&z, &z, &ym)
			check("Mul z=a", &z, mul)
			z = ym
			f.Mul(&z, &xm, &z)
			check("Mul z=b", &z, mul)
			z = xm
			f.Mul(&z, &z, &z)
			check("Mul z=a=b", &z, square)
			z = xm
			f.Add(&z, &z, &ym)
			check("Add z=a", &z, add)
			z = ym
			f.Add(&z, &xm, &z)
			check("Add z=b", &z, add)
			z = xm
			f.Sub(&z, &z, &ym)
			check("Sub z=a", &z, sub)
			z = ym
			f.Sub(&z, &xm, &z)
			check("Sub z=b", &z, sub)

			// The same results from the original package.
			refX, refY := toRef(t, &xInt), toRef(t, &yInt)
			if fromRef(t, refCtx.FromMont(refCtx.MulMod(refCtx.ToMont(refX), refCtx.ToMont(refY)))).Cmp(mul) != 0 {
				t.Fatalf("ref MulMod disagrees for %x, %x mod %x", x, y, m)
			}
			if fromRef(t, ref.ModAdd(refX, refY, refM)).Cmp(add) != 0 {
				t.Fatalf("ref ModAdd disagrees for %x, %x mod %x", x, y, m)
			}
			if fromRef(t, ref.ModSub(refX, refY, refM)).Cmp(sub) != 0 {
				t.Fatalf("ref ModSub disagrees for %x, %x mod %x", x, y, m)
			}

			// Exp, with y as the exponent, and Inverse.
			f.Exp(&z, &xm, &yInt)
			check("Exp", &z, new(big.Int).Exp(x, y, m))
			z = xm
			f.Exp(&z, &z, &yInt)
			check("Exp z=a", &z, new(big.Int).Exp(x, y, m))
			if x.Sign() != 0 {
				inv := new(big.Int).ModInverse(x, m)
				f.Inverse(&z, &xm)
				check("Inverse", &z, inv)
				refInv, err := ref.ModInverse(refX, refM)
				if err != nil || fromRef(t, refInv).Cmp(inv) != 0 {
					t.Fatalf("ref ModInverse disagrees for %x mod %x", x, m)
				}
			}
		}
	}
}

func TestToMontWide(t *testing.T) {
	// ToMont accepts any value with no more limbs than the modulus, as
	// Ed25519 does with its clamped scalar, which may exceed L.
	m := modulus(t, testModuli[1])
	mInt := fromBig(t, m)
	var f FieldT
	f.Init(NewMontCtx(&mInt))
	x := new(big.Int).Lsh(big.NewInt(1), 255)
	x.Sub(x, big.NewInt(12345))
	xInt := fromBig(t, x)
	var z IntT
	f.ToMont(&z, &xInt)
	f.FromMont(&z, &z)
	want := new(big.Int).Mod(x, m)
	if toBig(&z).Cmp(want) != 0 {
		t.Fatalf("FromMont(ToMont(%x)) = %x, want %x", x, toBig(&z), want)
	}
}

func TestModReduce(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for _, ms := range testModuli {
		m := modulus(t, ms)
		mInt := fromBig(t, m)
		for _, bits := range []int{0, 1, 100, 256, 384, 512, MaxBits} {
			x := new(big.Int).Rand(rng, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
			xInt := fromBig(t, x)
			var z IntT
			ModReduce(&z, &xInt, &mInt)
			want := new(big.Int).Mod(x, m)
			if toBig(&z).Cmp(want) != 0 {
				t.Fatalf("ModReduce(%x, %x) = %x, want %x", x, m, toBig(&z), want)
			}
			if bits <= MaxBits/2 {
				got := fromRef(t, ref.Mod(toRef(t, &xInt), toRef(t, &mInt)))
				if got.Cmp(want) != 0 {
					t.Fatalf("ref Mod disagrees for %x mod %x", x, m)
				}
			}
		}
	}
}

func TestBytes(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for _, n := range []int{0, 1, 3, 31, 32, 48, 64, MaxLimbs * 4} {
		b := make([]byte, n)
		rng.Read(b)
		x := new(big.Int).SetBytes(b)
		var a IntT
		if !a.SetBE(b) {
			t.Fatalf("SetBE of %d bytes failed", n)
		}
		if toBig(&a).Cmp(x) != 0 {
			t.Fatalf("SetBE(%x) = %x", b, toBig(&a))
		}
		le := make([]byte, n)
		for i := range b {
			le[n-1-i] = b[i]
		}
		var c IntT
		if !c.SetLE(le) || c.Cmp(&a) != 0 {
			t.Fatalf("SetLE disagrees with SetBE for %x", b)
		}
		be := make([]byte, n)
		if !a.PutBE(be) || string(be) != string(b) {
			t.Fatalf("PutBE(%x) = %x", b, be)
		}
		le2 := make([]byte, n)
		if !a.PutLE(le2) || string(le2) != string(le) {
			t.Fatalf("PutLE(%x) = %x", b, le2)
		}
		if a.Bits() != x.BitLen() {
			t.Fatalf("Bits(%x) = %d, want %d", x, a.Bits(), x.BitLen())
		}
		for i := range a.Bits() + 2 {
			if a.Bit(i) != uint32(x.Bit(i)) {
				t.Fatalf("Bit(%x, %d) = %d", x, i, a.Bit(i))
			}
		}
	}
	var a IntT
	if a.SetBE(make([]byte, MaxLimbs*4+1)) || a.SetLE(make([]byte, MaxLimbs*4+1)) {
		t.Fatal("too many bytes were accepted")
	}
	a.SetUint64(0x1234)
	if a.PutBE(make([]byte, 1)) || a.PutLE(make([]byte, 1)) {
		t.Fatal("a value too wide for its bytes was written")
	}
}

func TestCmpSubFrom(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	limit := new(big.Int).Lsh(big.NewInt(1), MaxBits)
	for range 200 {
		x := new(big.Int).Rand(rng, limit)
		y := new(big.Int).Rand(rng, new(big.Int).Lsh(big.NewInt(1), uint(rng.Intn(MaxBits+1))))
		xInt, yInt := fromBig(t, x), fromBig(t, y)
		if xInt.Cmp(&yInt) != x.Cmp(y) {
			t.Fatalf("Cmp(%x, %x) = %d", x, y, xInt.Cmp(&yInt))
		}
		if 0 <= x.Cmp(y) {
			xInt.SubFrom(&yInt)
			if toBig(&xInt).Cmp(new(big.Int).Sub(x, y)) != 0 {
				t.Fatalf("SubFrom(%x, %x) = %x", x, y, toBig(&xInt))
			}
		}
	}
}

func TestCSwap(t *testing.T) {
	m := modulus(t, testModuli[0])
	mInt := fromBig(t, m)
	var f FieldT
	f.Init(NewMontCtx(&mInt))
	a := fromBig(t, big.NewInt(5))
	b := fromBig(t, new(big.Int).Sub(m, big.NewInt(1)))
	f.CSwap(0, &a, &b)
	if toBig(&a).Int64() != 5 {
		t.Fatal("CSwap(0) swapped")
	}
	f.CSwap(1, &a, &b)
	if toBig(&b).Int64() != 5 || toBig(&a).Cmp(new(big.Int).Sub(m, big.NewInt(1))) != 0 {
		t.Fatal("CSwap(1) did not swap")
	}
}

func TestNewMontCtxRejects(t *testing.T) {
	for _, m := range []uint64{0, 1, 4} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("NewMontCtx(%d) did not panic", m)
				}
			}()
			var mInt IntT
			mInt.SetUint64(m)
			NewMontCtx(&mInt)
		}()
	}
}
