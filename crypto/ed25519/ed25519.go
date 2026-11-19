// Package ed25519 implements Ed25519 (RFC 8032) signing and
// verification: the TLS CertificateVerify signature algorithm this
// project signs with, and the one it must be able to check when a
// peer's certificate carries an Ed25519 key.
//
// This is the "naive" implementation: affine twisted-Edwards
// coordinates, math/big for every field operation (including a
// Tonelli-Shanks ModSqrt to decode a compressed point, in place of a
// fixed invsqrt exponentiation chain), and no precomputed window
// tables -- kept deliberately small rather than fast. The extended-
// coordinate, windowed-table port of Monocypher's implementation that
// used to live here, and the benchmark that measured the difference,
// are preserved on the fast_crypto branch.
//
// Sign and PublicKey multiply the base point by secret scalars (the
// derived private scalar and the per-signature nonce). math/big's
// operations are not constant-time, and this package's scalar
// multiplication branches on the scalar's bits directly -- a
// deliberate, accepted trade of resistance to private-key timing
// side-channels for code size. See the fast_crypto branch for the
// constant-time version. Verify's inputs are always public, so it
// carries no such trade-off.
package ed25519

import (
	"math/big"

	"tls13/crypto/sha512"
)

var p25519 = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}()

// scalarL is L, the order of the base point's prime-order subgroup
// (RFC 8032 section 5.1): 2^252 + 27742317777372353535851937790883648493.
var scalarL = func() *big.Int {
	c, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	l := new(big.Int).Lsh(big.NewInt(1), 252)
	return l.Add(l, c)
}()

// curveD is the twisted-Edwards curve constant d = -121665/121666 mod
// p, derived rather than transcribed as a 77-digit literal.
var curveD = func() *big.Int {
	num := new(big.Int).Sub(p25519, big.NewInt(121665))
	den := new(big.Int).ModInverse(big.NewInt(121666), p25519)
	return new(big.Int).Mod(new(big.Int).Mul(num, den), p25519)
}()

// The standard Ed25519 base point (RFC 8032 section 5.1).
var baseX, baseY = func() (*big.Int, *big.Int) {
	x, _ := new(big.Int).SetString(
		"15112221349535400772501151409588531511454012693041857206046113283949847762202", 10)
	y, _ := new(big.Int).SetString(
		"46316835694926478169428394003475163141307993866256225615783033603165251855960", 10)
	return x, y
}()

type pointT struct{ x, y *big.Int }

func mulMod(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Mul(a, b), p25519) }
func addMod(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Add(a, b), p25519) }
func subMod(a, b *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Sub(a, b), p25519) }

// pointAdd adds two affine twisted-Edwards points with the complete
// (Hisil et al.) addition law -- valid for doubling too, since
// curveD is not a square mod p, so this one function is all
// scalarMult needs. One modular inverse per call, for each of the
// two denominators: exactly what extended coordinates exist to avoid
// paying.
func pointAdd(p1, p2 pointT) pointT {
	x1y2 := mulMod(p1.x, p2.y)
	y1x2 := mulMod(p1.y, p2.x)
	y1y2 := mulMod(p1.y, p2.y)
	x1x2 := mulMod(p1.x, p2.x)
	dxxyy := mulMod(curveD, mulMod(x1x2, y1y2))

	xNum := addMod(x1y2, y1x2)
	xDen := addMod(big.NewInt(1), dxxyy)
	x3 := mulMod(xNum, new(big.Int).ModInverse(xDen, p25519))

	yNum := addMod(y1y2, x1x2) // curve parameter a == -1
	yDen := subMod(big.NewInt(1), dxxyy)
	y3 := mulMod(yNum, new(big.Int).ModInverse(yDen, p25519))

	return pointT{x3, y3}
}

// scalarMult is a plain left-to-right double-and-add.
func scalarMult(k *big.Int, p pointT) pointT {
	result := pointT{big.NewInt(0), big.NewInt(1)} // the identity
	for i := k.BitLen() - 1; 0 <= i; i-- {
		result = pointAdd(result, result)
		if k.Bit(i) == 1 {
			result = pointAdd(result, p)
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

func bigToLE32(v *big.Int) [32]byte {
	be := v.Bytes()
	var out [32]byte
	for i, c := range be {
		out[len(be)-1-i] = c
	}
	return out
}

// decodePoint decodes a 32-byte little-endian compressed point (RFC
// 8032 section 5.1.3): the low 255 bits are y, the top bit is x's
// parity. x is recovered via math/big's own ModSqrt (general
// Tonelli-Shanks).
func decodePoint(b []byte) (pointT, bool) {
	if len(b) != 32 {
		return pointT{}, false
	}
	var tmp [32]byte
	copy(tmp[:], b)
	signBit := uint(tmp[31] >> 7)
	tmp[31] &= 0x7F

	y := leBytesToBig(tmp[:])
	if 0 <= y.Cmp(p25519) {
		return pointT{}, false
	}

	y2 := mulMod(y, y)
	num := subMod(y2, big.NewInt(1))
	den := addMod(mulMod(curveD, y2), big.NewInt(1))
	denInv := new(big.Int).ModInverse(den, p25519)
	if denInv == nil {
		return pointT{}, false
	}
	x2 := mulMod(num, denInv)

	x := new(big.Int).ModSqrt(x2, p25519)
	if x == nil {
		return pointT{}, false
	}
	if x.Sign() == 0 && signBit == 1 {
		return pointT{}, false
	}
	if uint(x.Bit(0)) != signBit {
		x = new(big.Int).Sub(p25519, x)
	}

	return pointT{x, y}, true
}

func encodePoint(p pointT) [32]byte {
	out := bigToLE32(p.y)
	if p.x.Bit(0) == 1 {
		out[31] |= 0x80
	}
	return out
}

// hashReduce computes SHA-512(a||b||c) reduced modulo L.
func hashReduce(a, b, c []byte) [32]byte {
	d := sha512.New()
	d.Write(a)
	d.Write(b)
	d.Write(c)
	sum := d.Sum(nil)

	be := make([]byte, len(sum))
	for i, x := range sum {
		be[len(sum)-1-i] = x
	}
	n := new(big.Int).SetBytes(be)
	n.Mod(n, scalarL)
	return bigToLE32(n)
}

// clampScalar clamps a 32-byte scalar per RFC 8032 section 5.1.5
// (clear the low 3 bits, clear bit 255, set bit 254).
func clampScalar(in [32]byte) [32]byte {
	out := in
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

// PublicKey derives the 32-byte Ed25519 public key for a 32-byte
// seed.
func PublicKey(seed [32]byte) [32]byte {
	h := sha512.Sum512(seed[:])
	a := clampScalar([32]byte(h[:32]))
	A := scalarMult(leBytesToBig(a[:]), pointT{baseX, baseY})
	return encodePoint(A)
}

// Sign computes a deterministic Ed25519 signature (RFC 8032 section
// 5.1.6, the plain variant -- no context string, no prehashing) of
// message under seed. The output is exactly what this package's own
// Verify checks: message signed directly, not a hash of it.
func Sign(seed [32]byte, message []byte) [64]byte {
	h := sha512.Sum512(seed[:])
	a := clampScalar([32]byte(h[:32]))
	prefix := h[32:64]
	aInt := leBytesToBig(a[:])

	A := scalarMult(aInt, pointT{baseX, baseY})
	ABytes := encodePoint(A)

	rBytes := hashReduce(prefix, message, nil)
	rInt := leBytesToBig(rBytes[:])
	R := scalarMult(rInt, pointT{baseX, baseY})
	RBytes := encodePoint(R)

	kBytes := hashReduce(RBytes[:], ABytes[:], message)
	kInt := leBytesToBig(kBytes[:])

	s := new(big.Int).Mul(kInt, aInt)
	s.Add(s, rInt)
	s.Mod(s, scalarL)
	SBytes := bigToLE32(s)

	var sig [64]byte
	copy(sig[:32], RBytes[:])
	copy(sig[32:], SBytes[:])
	return sig
}

// Verify checks an Ed25519 signature (RFC 8032, plain variant -- no
// dom2 prefix, no prehashing) over message, for publicKey. This is
// the only Ed25519 operation the TLS client needs for checking a
// peer's CertificateVerify.
//
// It checks the plain equation s*B == R + h*A, not the cofactored
// [8](s*B - h*A - R) == identity form some implementations use --
// marginally stricter (it would reject a signature with a low-order
// component that the cofactored form accepts), which affects no
// signature any real peer produces.
func Verify(publicKey, message, sig []byte) bool {
	if len(publicKey) != 32 || len(sig) != 64 {
		return false
	}

	A, ok := decodePoint(publicKey)
	if !ok {
		return false
	}
	R, ok := decodePoint(sig[:32])
	if !ok {
		return false
	}

	s := leBytesToBig(sig[32:64])
	if 0 <= s.Cmp(scalarL) {
		return false
	}

	h := hashReduce(sig[:32], publicKey, message)
	hInt := leBytesToBig(h[:])

	b := pointT{baseX, baseY}
	sB := scalarMult(s, b)
	hA := scalarMult(hInt, A)
	rhs := pointAdd(R, hA)

	return sB.x.Cmp(rhs.x) == 0 && sB.y.Cmp(rhs.y) == 0
}
