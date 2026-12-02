// Package hmac implements HMAC-SHA256 (RFC 2104). Ported from zeitlos.
package hmac

import "github.com/s48/tls/crypto/sha256"

const blockSize = sha256.BlockSize

// HmacSha256 computes HMAC-SHA256(key, data).
func HmacSha256(key, data []byte) [32]byte {
	k := make([]byte, blockSize)
	if blockSize < len(key) {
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
	if 0 < len(data) {
		inner.Write(data)
	}
	innerSum := inner.Sum()

	for i := range pad {
		pad[i] = k[i] ^ 0x5c
	}
	outer := sha256.New()
	outer.Write(pad)
	outer.Write(innerSum)

	return ([32]byte)(outer.Sum())
}
