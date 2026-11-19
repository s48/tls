package curve25519

// This file exists only to answer a one-off question: how much does
// the production code's radix-2^25.5 limb representation (and its
// tricks -- lazy carrying, an invsqrt-based field inversion instead
// of a Fermat exponentiation) actually buy over the textbook
// Montgomery ladder done the straightforward way, with math/big
// doing every field operation as a full bignum mod/mul.
//
// x25519Naive is not used anywhere outside this file. It makes no
// constant-time claim -- math/big's own operations are not
// constant-time -- and exists purely as a speed comparison, not as
// an alternative implementation worth keeping.

import (
	"crypto/rand"
	"math/big"
	"testing"
)

var p25519 = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}()

var a24Naive = big.NewInt(121665)

func decodeULE(b [32]byte) *big.Int {
	b[31] &= 0x7F // RFC 7748: clear the top bit before interpreting
	be := make([]byte, 32)
	for i := range b {
		be[31-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

func encodeULE(v *big.Int) [32]byte {
	be := v.Bytes()
	var out [32]byte
	for i, c := range be {
		out[len(be)-1-i] = c
	}
	return out
}

func cswapBig(flag int, a, b *big.Int) (*big.Int, *big.Int) {
	if flag == 1 {
		return b, a
	}
	return a, b
}

func addModP(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Add(a, b), p25519) }
func subModP(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Sub(a, b), p25519) }
func mulModP(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Mul(a, b), p25519) }

// x25519Naive is RFC 7748's Montgomery ladder pseudocode, transcribed
// directly: every add/sub/mul is a big.Int mod p, and the one field
// inversion at the end (z_2^(p-2), Fermat's little theorem) is
// big.Int's own Exp -- no limb tricks anywhere.
func x25519Naive(scalar, point [32]byte) [32]byte {
	k := trimScalar(scalar)
	x1 := decodeULE(point)

	x2 := big.NewInt(1)
	z2 := big.NewInt(0)
	x3 := new(big.Int).Set(x1)
	z3 := big.NewInt(1)
	swap := 0

	for t := 254; 0 <= t; t-- {
		kt := int(scalarBit(k[:], t))
		swap ^= kt
		x2, x3 = cswapBig(swap, x2, x3)
		z2, z3 = cswapBig(swap, z2, z3)
		swap = kt

		a := addModP(x2, z2)
		aa := mulModP(a, a)
		b := subModP(x2, z2)
		bb := mulModP(b, b)
		e := subModP(aa, bb)
		c := addModP(x3, z3)
		d := subModP(x3, z3)
		da := mulModP(d, a)
		cb := mulModP(c, b)
		x3 = mulModP(addModP(da, cb), addModP(da, cb))
		z3 = mulModP(x1, mulModP(subModP(da, cb), subModP(da, cb)))
		x2 = mulModP(aa, bb)
		z2 = mulModP(e, addModP(aa, mulModP(a24Naive, e)))
	}
	x2, x3 = cswapBig(swap, x2, x3)
	z2, _ = cswapBig(swap, z2, z3)

	zInv := new(big.Int).Exp(z2, new(big.Int).Sub(p25519, big.NewInt(2)), p25519)
	return encodeULE(mulModP(x2, zInv))
}

// TestX25519NaiveMatchesOptimized confirms x25519Naive is actually
// computing the same function as the production X25519, not just a
// differently-shaped way to burn CPU -- otherwise the benchmark below
// would be comparing apples to nothing.
func TestX25519NaiveMatchesOptimized(t *testing.T) {
	for i := 0; i < 20; i++ {
		var scalar, point [32]byte
		rand.Read(scalar[:])
		rand.Read(point[:])

		got := x25519Naive(scalar, point)
		want := X25519(scalar, point)
		if got != want {
			t.Fatalf("case %d: naive = %x, optimized = %x", i, got, want)
		}
	}
}

func BenchmarkX25519Optimized(b *testing.B) {
	var scalar, point [32]byte
	rand.Read(scalar[:])
	rand.Read(point[:])
	for i := 0; i < b.N; i++ {
		X25519(scalar, point)
	}
}

func BenchmarkX25519Naive(b *testing.B) {
	var scalar, point [32]byte
	rand.Read(scalar[:])
	rand.Read(point[:])
	for i := 0; i < b.N; i++ {
		x25519Naive(scalar, point)
	}
}
