// Package hmac implements RFC 2104 HMAC-SHA256, ported from the
// Zeitlos project's tls_hmac (tls_crypto.c). This project only ever
// uses HMAC with SHA-256 — TLS_CHACHA20_POLY1305_SHA256 is the only
// cipher suite in scope — so this is specialized directly to that one
// hash rather than generic over a pluggable hash construction. The
// HMAC construction itself (hash an over-long key down, zero-pad a
// short key, XOR with 0x36/0x5c, inner-hash-then-outer-hash) is
// unchanged from the C.
package hmac

import "tls13/crypto/sha256"

const blockSize = sha256.BlockSize

// HmacSha256 computes HMAC-SHA256(key, data).
func HmacSha256(key, data []byte) [32]byte {
	k := make([]byte, blockSize)
	if len(key) > blockSize {
		sum := sha256.Sum256(key)
		copy(k, sum[:])
	} else {
		copy(k, key)
	}

	pad := make([]byte, blockSize)
	for i := range pad {
		pad[i] = k[i] ^ 0x36
	}
	inner := sha256.New()
	inner.Write(pad)
	if len(data) > 0 {
		inner.Write(data)
	}
	innerSum := inner.Sum(nil)

	for i := range pad {
		pad[i] = k[i] ^ 0x5c
	}
	outer := sha256.New()
	outer.Write(pad)
	outer.Write(innerSum)

	var out [32]byte
	copy(out[:], outer.Sum(nil))
	return out
}
