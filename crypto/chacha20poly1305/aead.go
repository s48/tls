package chacha20poly1305

import "encoding/binary"

func pad16(n int) int { return (16 - n%16) % 16 }

// lockAuth ports monocypher.c's lock_auth: the Poly1305 MAC over
// (ad, zero-padding to 16, ciphertext, zero-padding to 16, 8-byte LE
// ad_size, 8-byte LE text_size), per RFC 8439 section 2.8.
func lockAuth(key [32]byte, ad, cipherText []byte) [16]byte {
	buf := make([]byte, 0, len(ad)+pad16(len(ad))+len(cipherText)+pad16(len(cipherText))+16)
	buf = append(buf, ad...)
	buf = append(buf, make([]byte, pad16(len(ad)))...)
	buf = append(buf, cipherText...)
	buf = append(buf, make([]byte, pad16(len(cipherText)))...)
	var sizes [16]byte
	binary.LittleEndian.PutUint64(sizes[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(sizes[8:16], uint64(len(cipherText)))
	buf = append(buf, sizes[:]...)
	return Poly1305(key, buf)
}

// constantTimeEqual16 ports monocypher.c's crypto_verify16: a branchless,
// constant-time comparison (never short-circuits on the first differing
// byte, unlike reflect.DeepEqual/bytes.Equal).
func constantTimeEqual16(a, b [16]byte) bool {
	var v byte
	for i := 0; i < 16; i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// Seal implements the RFC 8439 ChaCha20-Poly1305 AEAD construction, exactly
// as Monocypher's crypto_aead_write builds it for a single IETF-nonce
// record: the one-time Poly1305 key is the first 32 bytes of the ChaCha20
// keystream at counter 0, the ciphertext is produced starting at counter 1,
// and the tag covers (ad, ciphertext) via lockAuth. Unlike
// crypto_aead_write, there is no internal rekeying step, since each call
// here is independent (TLS 1.3 derives a fresh nonce per record from the
// sequence number, rather than chaining keys across writes).
func Seal(key [32]byte, nonce [12]byte, ad, plaintext []byte) (ciphertext []byte, tag [16]byte) {
	var authKey [64]byte
	ChaCha20IETF(authKey[:], nil, key, nonce, 0)

	ciphertext = make([]byte, len(plaintext))
	ChaCha20IETF(ciphertext, plaintext, key, nonce, 1)

	var polyKey [32]byte
	copy(polyKey[:], authKey[:32])
	tag = lockAuth(polyKey, ad, ciphertext)
	return ciphertext, tag
}

// Open is Seal's inverse, mirroring crypto_aead_read: it recomputes the tag
// before decrypting, compares it in constant time, and returns (nil, false)
// without ever producing unauthenticated plaintext on mismatch.
func Open(key [32]byte, nonce [12]byte, ad, ciphertext []byte, tag [16]byte) ([]byte, bool) {
	var authKey [64]byte
	ChaCha20IETF(authKey[:], nil, key, nonce, 0)

	var polyKey [32]byte
	copy(polyKey[:], authKey[:32])
	realTag := lockAuth(polyKey, ad, ciphertext)
	if !constantTimeEqual16(tag, realTag) {
		return nil, false
	}

	plaintext := make([]byte, len(ciphertext))
	ChaCha20IETF(plaintext, ciphertext, key, nonce, 1)
	return plaintext, true
}
