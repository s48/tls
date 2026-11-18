package bignum

import (
	"math/big"
	"math/rand"
	"testing"
)

func bigToInt(t *testing.T, x *big.Int) IntT {
	b := x.Bytes()
	if len(b) == 0 {
		b = []byte{0}
	}
	v, err := FromBytes(b)
	if err != nil {
		t.Fatalf("FromBytes(%v): %v", x, err)
	}
	return v
}

func intToBig(a IntT) *big.Int {
	b, err := a.Bytes((a.Bits() + 7) / 8)
	if err != nil {
		// Bits()==0 => 0-byte encode is fine; handle explicitly.
		return new(big.Int)
	}
	return new(big.Int).SetBytes(b)
}

// oddRandomBig returns a random odd positive integer with exactly `bits`
// significant bits (top bit set, so it is "normalised" in bignum.go's
// sense) unless normalise is false, in which case the top bit is left to
// chance.
func oddRandomBig(rng *rand.Rand, bits int, normalise bool) *big.Int {
	n := new(big.Int).Rand(rng, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
	n.SetBit(n, 0, 1) // odd
	if normalise {
		n.SetBit(n, bits-1, 1) // top bit set
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}

func TestModExpCrossCheck(t *testing.T) {
	rng := rand.New(rand.NewSource(1))

	widths := []int{64, 128, 256, 512, 1024, 2048, 3072, 4096}
	for _, bits := range widths {
		for trial := 0; trial < 5; trial++ {
			m := oddRandomBig(rng, bits, true)
			base := new(big.Int).Rand(rng, m)
			exp := big.NewInt(65537)

			want := new(big.Int).Exp(base, exp, m)

			bBase := bigToInt(t, base)
			bExp := bigToInt(t, exp)
			bMod := bigToInt(t, m)

			got, err := ModExp(bBase, bExp, bMod)
			if err != nil {
				t.Fatalf("bits=%d trial=%d: ModExp error: %v", bits, trial, err)
			}
			gotBig := intToBig(got)
			if gotBig.Cmp(want) != 0 {
				t.Fatalf("bits=%d trial=%d: ModExp(%v,%v,%v) = %v, want %v",
					bits, trial, base, exp, m, gotBig, want)
			}
		}
	}
}

func TestModExpCrossCheckRandomExponent(t *testing.T) {
	rng := rand.New(rand.NewSource(2))

	for trial := 0; trial < 10; trial++ {
		bits := 256 + rng.Intn(1024)
		m := oddRandomBig(rng, bits, true)
		base := new(big.Int).Rand(rng, m)
		exp := new(big.Int).Rand(rng, m)

		want := new(big.Int).Exp(base, exp, m)

		got, err := ModExp(bigToInt(t, base), bigToInt(t, exp), bigToInt(t, m))
		if err != nil {
			t.Fatalf("trial=%d: ModExp error: %v", trial, err)
		}
		if intToBig(got).Cmp(want) != 0 {
			t.Fatalf("trial=%d: ModExp(%v,%v,%v) = %v, want %v",
				trial, base, exp, m, intToBig(got), want)
		}
	}
}

// TestModExpUnnormalisedModulus reproduces the exact historical bug in
// bignum.c: a modulus whose top limb does not have its top bit set (i.e.
// not "normalised") must still produce a correct result. Taking the R^2
// shortcut unconditionally for such a modulus silently produced zero.
func TestModExpUnnormalisedModulus(t *testing.T) {
	cases := []struct {
		mod, base, exp int64
		want           int64
	}{
		// 497 = 7 * 71, an odd but unnormalised 9-bit modulus (needs 9
		// bits but the top bit of its top limb, bit 31, is unset since
		// 497 < 2^31). The original C bug: the unconditional shortcut
		// assumed the top bit of the top LIMB was set, which is false
		// for any modulus under 2^31.
		{497, 3, 5, 3 * 3 * 3 * 3 * 3 % 497}, // 3^5 mod 497
		{497, 10, 13, 0},                     // filled in below
		{3, 2, 10, 0},                        // tiny modulus
		{1, 0, 0, 0},                         // modulus of 1
	}
	cases[1].want = int64(new(big.Int).Exp(big.NewInt(10), big.NewInt(13), big.NewInt(497)).Int64())
	cases[2].want = int64(new(big.Int).Exp(big.NewInt(2), big.NewInt(10), big.NewInt(3)).Int64())
	cases[0].want = int64(new(big.Int).Exp(big.NewInt(3), big.NewInt(5), big.NewInt(497)).Int64())

	for _, c := range cases {
		base, _ := FromBytes(big.NewInt(c.base).Bytes())
		exp, _ := FromBytes(big.NewInt(c.exp).Bytes())
		mod, _ := FromBytes(big.NewInt(c.mod).Bytes())
		if len(big.NewInt(c.base).Bytes()) == 0 {
			base, _ = FromBytes([]byte{0})
		}
		if len(big.NewInt(c.mod).Bytes()) == 0 {
			mod, _ = FromBytes([]byte{0})
		}

		got, err := ModExp(base, exp, mod)
		if c.mod == 1 {
			// Any base/exp mod 1 is 0; mod=1 has no odd/even issue
			// (1 is odd) but is a degenerate case the C comments
			// explicitly call out as harmless.
			if err != nil {
				t.Fatalf("mod=1: unexpected error: %v", err)
			}
			if got.Bits() != 0 {
				t.Fatalf("mod=1: got %v, want 0", intToBig(got))
			}
			continue
		}
		if err != nil {
			t.Fatalf("mod=%d base=%d exp=%d: unexpected error: %v", c.mod, c.base, c.exp, err)
		}
		if intToBig(got).Int64() != c.want {
			t.Fatalf("mod=%d base=%d exp=%d: got %v, want %d",
				c.mod, c.base, c.exp, intToBig(got), c.want)
		}
	}
}

// TestModExpUnnormalisedWideModulus exercises an unnormalised modulus
// much wider than one limb (2^2000+1 has its top limb's top bit unset),
// the second historical repro case named in bignum.c's comments.
func TestModExpUnnormalisedWideModulus(t *testing.T) {
	m := new(big.Int).Lsh(big.NewInt(1), 2000)
	m.Add(m, big.NewInt(1)) // 2^2000 + 1, odd, unnormalised (bits=2001, not a multiple of 32)

	rng := rand.New(rand.NewSource(3))
	base := new(big.Int).Rand(rng, m)
	exp := big.NewInt(65537)

	want := new(big.Int).Exp(base, exp, m)

	got, err := ModExp(bigToInt(t, base), bigToInt(t, exp), bigToInt(t, m))
	if err != nil {
		t.Fatalf("ModExp error: %v", err)
	}
	if intToBig(got).Cmp(want) != 0 {
		t.Fatalf("ModExp with 2^2000+1 modulus: got %v, want %v", intToBig(got), want)
	}
}

func TestModExpRefusesBaseAtOrAboveModulus(t *testing.T) {
	m, _ := FromBytes(big.NewInt(497).Bytes())
	exp, _ := FromBytes(big.NewInt(65537).Bytes())

	for _, baseVal := range []int64{497, 498, 0xffffffff} {
		base, _ := FromBytes(big.NewInt(baseVal).Bytes())
		_, err := ModExp(base, exp, m)
		if err == nil {
			t.Fatalf("base=%d >= modulus=497: expected error, got none", baseVal)
		}
	}

	// A base strictly less than an unnormalised modulus occupying the
	// same number of limbs must NOT be refused by a limb-count-based
	// check -- regression guard matching the C's own documented first
	// bug ("the first version tested base->n > m->n").
	base, _ := FromBytes(big.NewInt(496).Bytes())
	_, err := ModExp(base, exp, m)
	if err != nil {
		t.Fatalf("base=496 < modulus=497: unexpected error: %v", err)
	}
}

func TestModExpRefusesEvenModulus(t *testing.T) {
	m, _ := FromBytes(big.NewInt(498).Bytes())
	base, _ := FromBytes(big.NewInt(3).Bytes())
	exp, _ := FromBytes(big.NewInt(5).Bytes())
	_, err := ModExp(base, exp, m)
	if err == nil {
		t.Fatal("even modulus: expected error, got none")
	}
}

func TestFromBytesTrimsLeadingZeros(t *testing.T) {
	a, err := FromBytes([]byte{0, 0, 1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Bytes(3)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{1, 2, 3}
	if string(got) != string(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestBytesPadsAndRejectsTooShort(t *testing.T) {
	a, _ := FromBytes([]byte{1, 2, 3})
	got, err := a.Bytes(5)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 1, 2, 3}
	if string(got) != string(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	_, err = a.Bytes(2)
	if err == nil {
		t.Fatal("expected error padding to a length shorter than the value")
	}
}

func TestCmp(t *testing.T) {
	a, _ := FromBytes([]byte{1, 0})
	b, _ := FromBytes([]byte{0, 0xff})
	if a.Cmp(b) <= 0 {
		t.Fatalf("expected 0x0100 > 0x00ff")
	}
	if 0 <= b.Cmp(a) {
		t.Fatalf("expected 0x00ff < 0x0100")
	}
	c, _ := FromBytes([]byte{1, 0})
	if a.Cmp(c) != 0 {
		t.Fatalf("expected equal values to compare equal")
	}
}
