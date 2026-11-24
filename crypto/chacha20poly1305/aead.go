package chacha20poly1305

import "encoding/binary"

// lockAuth is the Poly1305 MAC over ad and cipherText, each zero-padded
// to 16 bytes, followed by their 8-byte little-endian lengths (RFC 8439
// section 2.8).
func lockAuth(key []byte, ad, cipherText []byte) [16]byte {
	p := NewPoly1305(key)
	p.Hash(ad)
	p.Pad()
	p.Hash(cipherText)
	p.Pad()
	var sizes [16]byte
	binary.LittleEndian.PutUint64(sizes[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(sizes[8:16], uint64(len(cipherText)))
	p.Hash(sizes[:])
	return p.Result()
}

// constantTimeEqual16 compares without branching on the contents.
func constantTimeEqual16(a, b [16]byte) bool {
	var v byte
	for i := 0; i < 16; i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// Seal encrypts plaintext. The Poly1305 key is the start of the
// keystream at counter 0, and the ciphertext starts at counter 1.
func Seal(key [32]byte, nonce [12]byte, ad, plaintext []byte) (ciphertext []byte, tag [16]byte) {
	var authKey [64]byte
	ChaCha20IETF(authKey[:], nil, key, nonce, 0)

	ciphertext = make([]byte, len(plaintext))
	ChaCha20IETF(ciphertext, plaintext, key, nonce, 1)
	tag = lockAuth(authKey[:32], ad, ciphertext)
	return ciphertext, tag
}

// Open is Seal's inverse. It checks the tag before decrypting and
// returns (nil, false) on a mismatch.
func Open(key [32]byte, nonce [12]byte, ad, ciphertext []byte, tag [16]byte) ([]byte, bool) {
	var authKey [64]byte
	ChaCha20IETF(authKey[:], nil, key, nonce, 0)
	realTag := lockAuth(authKey[:32], ad, ciphertext)
	if !constantTimeEqual16(tag, realTag) {
		return nil, false
	}

	plaintext := make([]byte, len(ciphertext))
	ChaCha20IETF(plaintext, ciphertext, key, nonce, 1)
	return plaintext, true
}
