package bignum

import (
	"crypto/rand"
	"math/big"
	"testing"
)

func randBig(t *testing.T, bits int) *big.Int {
	t.Helper()
	b := make([]byte, (bits+7)/8)
	_, err := rand.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	return new(big.Int).SetBytes(b)
}

func toIntT(t *testing.T, v *big.Int) IntT {
	t.Helper()
	a, err := FromBytes(v.Bytes())
	if err != nil {
		t.Fatalf("FromBytes(%x): %v", v, err)
	}
	return a
}

func toBig(a IntT) *big.Int {
	b, _ := a.Bytes((a.Bits() + 7) / 8)
	if b == nil {
		return big.NewInt(0)
	}
	return new(big.Int).SetBytes(b)
}

func TestFromUint64(t *testing.T) {
	cases := []uint64{0, 1, 2, 3, 19, 121665, 121666, 0xFFFFFFFF, 0x100000000, 1<<63 + 7}
	for _, c := range cases {
		got := toBig(FromUint64(c))
		if got.Cmp(new(big.Int).SetUint64(c)) != 0 {
			t.Errorf("FromUint64(%d) = %v, want %d", c, got, c)
		}
	}
}

func TestFromLimbs(t *testing.T) {
	limbs := []uint32{0xDEADBEEF, 0x12345678, 0, 0x1}
	got := toBig(FromLimbs(limbs))
	want, _ := new(big.Int).SetString("10000000012345678deadbeef", 16)
	if got.Cmp(want) != 0 {
		t.Errorf("FromLimbs = %x, want %x", got, want)
	}
}

func TestIsZero(t *testing.T) {
	if !FromUint64(0).IsZero() {
		t.Error("FromUint64(0).IsZero() = false")
	}
	if FromUint64(1).IsZero() {
		t.Error("FromUint64(1).IsZero() = true")
	}
	if Sub(FromUint64(5), FromUint64(5)).IsZero() != true {
		t.Error("5-5 is not zero")
	}
}

func TestBit(t *testing.T) {
	for i := 0; i < 2000; i++ {
		x := randBig(t, 300)
		a := toIntT(t, x)
		for bit := 0; bit < 320; bit++ {
			want := uint32(0)
			if x.Bit(bit) == 1 {
				want = 1
			}
			if got := a.Bit(bit); got != want {
				t.Fatalf("iter %d: Bit(%d) = %d, want %d (x=%x)", i, bit, got, want, x)
			}
		}
	}
}

func TestAddSub(t *testing.T) {
	for i := 0; i < 5000; i++ {
		x := randBig(t, 384)
		y := randBig(t, 384)
		a, b := toIntT(t, x), toIntT(t, y)

		gotAdd := toBig(Add(a, b))
		wantAdd := new(big.Int).Add(x, y)
		if gotAdd.Cmp(wantAdd) != 0 {
			t.Fatalf("iter %d: Add(%x,%x) = %x, want %x", i, x, y, gotAdd, wantAdd)
		}

		hi, lo := x, y
		if hi.Cmp(lo) < 0 {
			hi, lo = lo, hi
		}
		ha, la := toIntT(t, hi), toIntT(t, lo)
		gotSub := toBig(Sub(ha, la))
		wantSub := new(big.Int).Sub(hi, lo)
		if gotSub.Cmp(wantSub) != 0 {
			t.Fatalf("iter %d: Sub(%x,%x) = %x, want %x", i, hi, lo, gotSub, wantSub)
		}
	}
}

func TestMul(t *testing.T) {
	for i := 0; i < 5000; i++ {
		x := randBig(t, 384)
		y := randBig(t, 384)
		a, b := toIntT(t, x), toIntT(t, y)

		got := toBig(Mul(a, b))
		want := new(big.Int).Mul(x, y)
		if got.Cmp(want) != 0 {
			t.Fatalf("iter %d: Mul(%x,%x) = %x, want %x", i, x, y, got, want)
		}
	}
}

func TestMod(t *testing.T) {
	for i := 0; i < 2000; i++ {
		x := randBig(t, 600)
		m := randBig(t, 384)
		if m.Sign() == 0 {
			continue
		}
		a, mm := toIntT(t, x), toIntT(t, m)

		got := toBig(Mod(a, mm))
		want := new(big.Int).Mod(x, m)
		if got.Cmp(want) != 0 {
			t.Fatalf("iter %d: Mod(%x,%x) = %x, want %x", i, x, m, got, want)
		}
	}
}

func TestModAddModSubMulMod(t *testing.T) {
	for i := 0; i < 2000; i++ {
		m := randBig(t, 255)
		if m.Sign() == 0 {
			continue
		}
		x := new(big.Int).Mod(randBig(t, 300), m)
		y := new(big.Int).Mod(randBig(t, 300), m)
		a, b, mm := toIntT(t, x), toIntT(t, y), toIntT(t, m)

		gotAdd := toBig(ModAdd(a, b, mm))
		wantAdd := new(big.Int).Mod(new(big.Int).Add(x, y), m)
		if gotAdd.Cmp(wantAdd) != 0 {
			t.Fatalf("iter %d: ModAdd(%x,%x,%x) = %x, want %x", i, x, y, m, gotAdd, wantAdd)
		}

		gotSub := toBig(ModSub(a, b, mm))
		wantSub := new(big.Int).Mod(new(big.Int).Sub(x, y), m)
		if gotSub.Cmp(wantSub) != 0 {
			t.Fatalf("iter %d: ModSub(%x,%x,%x) = %x, want %x", i, x, y, m, gotSub, wantSub)
		}

		gotMul := toBig(MulMod(a, b, mm))
		wantMul := new(big.Int).Mod(new(big.Int).Mul(x, y), m)
		if gotMul.Cmp(wantMul) != 0 {
			t.Fatalf("iter %d: MulMod(%x,%x,%x) = %x, want %x", i, x, y, m, gotMul, wantMul)
		}
	}
}

// A handful of real primes this project actually uses as moduli, so
// ModInverse is exercised against the shapes it will really see, not
// just random odd numbers (most of which aren't prime).
func realPrimes(t *testing.T) []*big.Int {
	t.Helper()
	hex := []string{
		"7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED", // curve25519/ed25519 field prime
		"FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", // P-256 field prime
		"1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED", // ed25519 group order L
	}
	var out []*big.Int
	for _, h := range hex {
		v, ok := new(big.Int).SetString(h, 16)
		if !ok {
			t.Fatalf("bad hex literal %q", h)
		}
		out = append(out, v)
	}
	return out
}

func TestModInverse(t *testing.T) {
	for _, p := range realPrimes(t) {
		mm := toIntT(t, p)
		for i := 0; i < 50; i++ {
			x := new(big.Int).Mod(randBig(t, 400), p)
			a := toIntT(t, x)

			got, err := ModInverse(a, mm)
			if err != nil {
				t.Fatalf("prime %x: ModInverse(%x, p): %v", p, x, err)
			}
			gotBig := toBig(got)

			if x.Sign() == 0 {
				if !got.IsZero() {
					t.Fatalf("prime %x: ModInverse(0, p) = %x, want 0", p, gotBig)
				}
				continue
			}

			want := new(big.Int).ModInverse(x, p)
			if gotBig.Cmp(want) != 0 {
				t.Fatalf("prime %x: ModInverse(%x, p) = %x, want %x", p, x, gotBig, want)
			}

			// And it actually inverts: a * a^-1 == 1 mod p.
			check := new(big.Int).Mod(new(big.Int).Mul(x, gotBig), p)
			if check.Cmp(big.NewInt(1)) != 0 {
				t.Fatalf("prime %x: %x * %x mod p = %x, want 1", p, x, gotBig, check)
			}
		}
	}
}
