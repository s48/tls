package ed25519

// This file exists only to answer a one-off question (the same one
// crypto/curve25519 and crypto/ecdsa's naive_bench_test.go answer for
// their own algorithms): how much speed does the production Verify
// -- extended twisted-Edwards coordinates, precomputed window tables,
// an invsqrt-based point decode -- buy over the textbook way to
// check an Ed25519 signature.
//
// verifyNaive checks the plain (uncofactored) RFC 8032 equation
// s*B == R + h*A with affine coordinates throughout and math/big
// doing every field operation, including a Tonelli-Shanks ModSqrt to
// decode each compressed point instead of the invsqrt trick
// production uses. It is uncofactored rather than checkEquation's
// cofactored [8](...) == identity, so it is marginally stricter
// (rejects a signature with a low-order component that checkEquation
// would accept) -- irrelevant to every signature either Sign or a
// real peer ever produces, which is all this compares against. It
// makes no constant-time claim and exists purely as a speed
// comparison, not as an implementation worth keeping.

import (
	"math/big"
	"testing"
)

var p25519Ed = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}()

// lOrder is L, the order of the base point's prime-order subgroup
// (RFC 8032 section 5.1): 2^252 + 27742317777372353535851937790883648493.
var lOrder = func() *big.Int {
	c, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	l := new(big.Int).Lsh(big.NewInt(1), 252)
	return l.Add(l, c)
}()

// dEd is the twisted-Edwards curve constant d = -121665/121666 mod p,
// derived rather than transcribed as a 77-digit literal.
var dEd = func() *big.Int {
	num := new(big.Int).Sub(p25519Ed, big.NewInt(121665))
	den := new(big.Int).ModInverse(big.NewInt(121666), p25519Ed)
	return new(big.Int).Mod(new(big.Int).Mul(num, den), p25519Ed)
}()

// The standard Ed25519 base point (RFC 8032 section 5.1).
var baseX, baseY = func() (*big.Int, *big.Int) {
	x, _ := new(big.Int).SetString(
		"15112221349535400772501151409588531511454012693041857206046113283949847762202", 10)
	y, _ := new(big.Int).SetString(
		"46316835694926478169428394003475163141307993866256225615783033603165251855960", 10)
	return x, y
}()

type edPointT struct{ x, y *big.Int }

func mulModEd(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Mul(a, b), p25519Ed) }
func addModEd(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Add(a, b), p25519Ed) }
func subModEd(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Sub(a, b), p25519Ed) }

// edAdd adds two affine twisted-Edwards points with the complete
// (Hisil et al.) addition law -- valid for doubling too, since d is
// not a square mod p, so this one function is all edScalarMult needs.
// One modular inverse per call, for each of the two denominators:
// exactly what extended coordinates exist to avoid paying.
func edAdd(p1, p2 edPointT) edPointT {
	x1y2 := mulModEd(p1.x, p2.y)
	y1x2 := mulModEd(p1.y, p2.x)
	y1y2 := mulModEd(p1.y, p2.y)
	x1x2 := mulModEd(p1.x, p2.x)
	dxxyy := mulModEd(dEd, mulModEd(x1x2, y1y2))

	xNum := addModEd(x1y2, y1x2)
	xDen := addModEd(big.NewInt(1), dxxyy)
	x3 := mulModEd(xNum, new(big.Int).ModInverse(xDen, p25519Ed))

	yNum := addModEd(y1y2, x1x2) // curve parameter a == -1
	yDen := subModEd(big.NewInt(1), dxxyy)
	y3 := mulModEd(yNum, new(big.Int).ModInverse(yDen, p25519Ed))

	return edPointT{x3, y3}
}

// edScalarMult is a plain left-to-right double-and-add.
func edScalarMult(k *big.Int, p edPointT) edPointT {
	result := edPointT{big.NewInt(0), big.NewInt(1)} // the identity
	for i := k.BitLen() - 1; 0 <= i; i-- {
		result = edAdd(result, result)
		if k.Bit(i) == 1 {
			result = edAdd(result, p)
		}
	}
	return result
}

func leBytesToBig(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i, c := range b {
		be[len(b)-1-i] = c
	}
	return new(big.Int).SetBytes(be)
}

// decodeEdPoint decodes a 32-byte little-endian compressed point
// (RFC 8032 section 5.1.3): the low 255 bits are y, the top bit is
// x's parity. x is recovered via math/big's own ModSqrt (general
// Tonelli-Shanks), in place of invSqrt's fixed exponentiation chain.
func decodeEdPoint(b []byte) (edPointT, bool) {
	if len(b) != 32 {
		return edPointT{}, false
	}
	var tmp [32]byte
	copy(tmp[:], b)
	signBit := uint(tmp[31] >> 7)
	tmp[31] &= 0x7F

	y := leBytesToBig(tmp[:])
	if 0 <= y.Cmp(p25519Ed) {
		return edPointT{}, false
	}

	y2 := mulModEd(y, y)
	num := subModEd(y2, big.NewInt(1))
	den := addModEd(mulModEd(dEd, y2), big.NewInt(1))
	denInv := new(big.Int).ModInverse(den, p25519Ed)
	if denInv == nil {
		return edPointT{}, false
	}
	x2 := mulModEd(num, denInv)

	x := new(big.Int).ModSqrt(x2, p25519Ed)
	if x == nil {
		return edPointT{}, false
	}
	if x.Sign() == 0 && signBit == 1 {
		return edPointT{}, false
	}
	if uint(x.Bit(0)) != signBit {
		x = new(big.Int).Sub(p25519Ed, x)
	}

	return edPointT{x, y}, true
}

// verifyNaive checks sig over message for publicKey using s*B == R +
// h*A -- the message hash itself (hashReduce) is reused as-is from
// the production package, since this comparison is about point
// arithmetic, not SHA-512.
func verifyNaive(publicKey, message, sig []byte) bool {
	if len(publicKey) != 32 || len(sig) != 64 {
		return false
	}

	A, ok := decodeEdPoint(publicKey)
	if !ok {
		return false
	}
	R, ok := decodeEdPoint(sig[:32])
	if !ok {
		return false
	}

	s := leBytesToBig(sig[32:64])
	if 0 <= s.Cmp(lOrder) {
		return false
	}

	h := hashReduce(sig[:32], publicKey, message)
	hInt := leBytesToBig(h[:])

	b := edPointT{baseX, baseY}
	sB := edScalarMult(s, b)
	hA := edScalarMult(hInt, A)
	rhs := edAdd(R, hA)

	return sB.x.Cmp(rhs.x) == 0 && sB.y.Cmp(rhs.y) == 0
}

// sigFixture generates a fresh (publicKey, message, sig) triple using
// this package's own Sign/PublicKey.
func sigFixture() (publicKey, message, sig []byte) {
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i * 7)
	}
	pub := PublicKey(seed)
	msg := []byte("naive vs optimized ed25519 benchmark fixture")
	s := Sign(seed, msg)
	return pub[:], msg, s[:]
}

// TestVerifyNaiveMatchesOptimized confirms verifyNaive checks the
// same signatures Verify does -- agreeing on a valid one and on a
// tampered one -- so the benchmark below compares two
// implementations of the same function.
func TestVerifyNaiveMatchesOptimized(t *testing.T) {
	for i := 0; i < 10; i++ {
		var seed [32]byte
		for j := range seed {
			seed[j] = byte(i*31 + j)
		}
		pub := PublicKey(seed)
		msg := []byte("message under test")
		sig := Sign(seed, msg)

		if !verifyNaive(pub[:], msg, sig[:]) {
			t.Fatalf("case %d: verifyNaive rejected a valid signature", i)
		}
		if Verify(pub[:], msg, sig[:]) != verifyNaive(pub[:], msg, sig[:]) {
			t.Fatalf("case %d: Verify and verifyNaive disagree on a valid signature", i)
		}

		badSig := sig
		badSig[63] ^= 1
		if verifyNaive(pub[:], msg, badSig[:]) {
			t.Fatalf("case %d: verifyNaive accepted a tampered signature", i)
		}
		if Verify(pub[:], msg, badSig[:]) != verifyNaive(pub[:], msg, badSig[:]) {
			t.Fatalf("case %d: Verify and verifyNaive disagree on a tampered signature", i)
		}
	}
}

func BenchmarkVerifyOptimized(b *testing.B) {
	pub, msg, sig := sigFixture()
	for i := 0; i < b.N; i++ {
		Verify(pub, msg, sig)
	}
}

func BenchmarkVerifyNaive(b *testing.B) {
	pub, msg, sig := sigFixture()
	for i := 0; i < b.N; i++ {
		verifyNaive(pub, msg, sig)
	}
}
