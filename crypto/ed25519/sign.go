// This file adds Ed25519 SIGNING to the package above, which was
// originally verify-only (see ed25519.go/point.go's header comments).
// Signing multiplies the base point by two SECRET scalars (the
// derived private scalar a, and the per-signature nonce r), unlike
// every other point operation in this package, which is deliberately
// vartime because its inputs are public. geScalarMultBase is the one
// function here that must not branch on secret data.
package ed25519

import "tls13/crypto/sha512"

// clampScalar duplicates curve25519.trimScalar's exact masks locally
// (RFC 8032 section 5.1.5's clamp is identical to RFC 7748's: clear
// the low 3 bits, clear bit 255, set bit 254) -- per this package's
// existing precedent of locally duplicating curve25519 code rather
// than importing it (see field.go's header comment).
func clampScalar(in [32]byte) [32]byte {
	out := in
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

// geCSelect overwrites a with b's X,Y,Z,T when bit==1, and leaves a
// unchanged when bit==0, without branching on bit -- the existing
// feCcopy(f,g,b) already has exactly this "f=b?g:f" branchless
// semantics for one field element; this applies it to all four of a
// point's coordinates.
func geCSelect(a, b *geT, bit int32) {
	feCcopy(&a.X, &b.X, bit)
	feCcopy(&a.Y, &b.Y, bit)
	feCcopy(&a.Z, &b.Z, bit)
	feCcopy(&a.T, &b.T, bit)
}

// geScalarMultBase computes scalar*B in constant time: 255 fixed
// iterations (bits 254 downto 0 of scalar; a clamped scalar's bit
// 255 is always 0 and bit 254 is always 1, so this covers every set
// bit), each doing an unconditional doubling followed by an
// unconditional add against the fixed base point (bWindow[0], which
// is 1*B in gePrecompT form), with geCSelect choosing the doubled or
// doubled-then-added result based on the current bit. This does NOT
// use checkEquation's sliding-window table/lookup, which point.go
// documents as vartime and safe only for verification.
func geScalarMultBase(scalar [32]byte) geT {
	var acc geT
	geZero(&acc)
	for i := 254; 0 <= i; i-- {
		var doubled geT
		geDouble(&doubled, &acc)
		var added geT
		geMadd(&added, &doubled, &bWindow[0])
		geCSelect(&doubled, &added, scalarBit(scalar[:], i))
		acc = doubled
	}
	return acc
}

// muladdModL computes (a*b + c) mod L: an 8x8-word schoolbook
// multiply into a 16-word accumulator (the same accumulate-with-
// carry pattern modL's own first loop already uses, just 8x8 instead
// of 9x16), c added in across all 16 words, then reduced with the
// EXISTING modL -- which already consumes exactly this 16x32-bit-word
// shape, as hashReduce's call to it shows.
func muladdModL(a, b, c [32]byte) [32]byte {
	aw := bytesToWords8(a[:])
	bw := bytesToWords8(b[:])
	cw := bytesToWords8(c[:])

	var prod [16]uint32
	for i := 0; i < 8; i++ {
		var carry uint64
		for j := 0; j < 8; j++ {
			carry += uint64(prod[i+j]) + uint64(aw[i])*uint64(bw[j])
			prod[i+j] = uint32(carry)
			carry >>= 32
		}
		prod[i+8] = uint32(carry)
	}

	var carry uint64
	for i := 0; i < 16; i++ {
		var cwi uint64
		if i < 8 {
			cwi = uint64(cw[i])
		}
		carry += uint64(prod[i]) + cwi
		prod[i] = uint32(carry)
		carry >>= 32
	}

	return modL(prod)
}

// PublicKey derives the 32-byte Ed25519 public key for a 32-byte
// seed. Mirrors curve25519.X25519PublicKey's shape: there is no
// separate key-generation entry point in this package, the caller
// supplies random seed bytes (see internal/selfsigned).
func PublicKey(seed [32]byte) [32]byte {
	h := sha512.Sum512(seed[:])
	a := clampScalar([32]byte(h[:32]))
	A := geScalarMultBase(a)
	var out [32]byte
	geToBytes(out[:], &A)
	return out
}

// Sign computes a deterministic Ed25519 signature (RFC 8032 section
// 5.1.6, the plain variant -- no context string, no prehashing) of
// message under seed. The output is exactly what this package's own
// Verify checks: message signed directly, not a hash of it.
func Sign(seed [32]byte, message []byte) [64]byte {
	h := sha512.Sum512(seed[:])
	a := clampScalar([32]byte(h[:32]))
	prefix := h[32:64]

	A := geScalarMultBase(a)
	var ABytes [32]byte
	geToBytes(ABytes[:], &A)

	r := hashReduce(prefix, message, nil)
	R := geScalarMultBase(r)
	var RBytes [32]byte
	geToBytes(RBytes[:], &R)

	k := hashReduce(RBytes[:], ABytes[:], message)
	S := muladdModL(k, a, r)

	var sig [64]byte
	copy(sig[:32], RBytes[:])
	copy(sig[32:], S[:])
	return sig
}
