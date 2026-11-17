// This file implements RFC 5869 HKDF-SHA256, ported from the Zeitlos
// project's tls_hkdf_extract/tls_hkdf_expand (tls_crypto.c). It is the
// generic RFC 5869 construction on its own: HashLen is defined in
// schedule.go (the TLS-1.3-specific label expansion and key schedule
// built on top of this), which is why Expand here enforces the RFC's
// general 255*HashLen bound rather than the tighter 64-byte bound
// tls_hkdf_expand actually uses (TLS 1.3 never needs more than a hash
// length or a key/IV out of Expand -- that tighter bound belongs to
// the caller, not to HKDF itself).
package tls13

import (
	"errors"

	"tls13/crypto/hmac"
)

// maxExpand is RFC 5869 §2.3's defined maximum output length: Expand
// derives T(1)..T(255), each HashLen bytes, and refuses to go further.
const maxExpand = 255 * HashLen

// hkdfExtract is HMAC-SHA256(salt, ikm). Per RFC 5869 §2.2, an empty
// salt is replaced with HashLen zero bytes before hashing -- ported
// from tls_hkdf_extract, which does exactly this (and notes that
// using the salt as HMAC's key and the keying material as HMAC's
// data, the reverse of how the name reads, is what keeps the
// schedule from sharing secrets with the peer).
func hkdfExtract(salt, ikm []byte) [32]byte {
	if len(salt) == 0 {
		salt = make([]byte, HashLen)
	}
	return hmac.HmacSha256(salt, ikm)
}

// hkdfExpand is RFC 5869 §2.3's HKDF-Expand: T(0) is the empty
// string, T(i) = HMAC(PRK, T(i-1) || info || i) for i = 1, 2, ...,
// and the output is the first length bytes of T(1) || T(2) || ... .
// It returns an error if length exceeds the RFC's 255*HashLen bound.
func hkdfExpand(prk [32]byte, info []byte, length int) ([]byte, error) {
	if length < 0 || maxExpand < length {
		return nil, errors.New("hkdf: requested length exceeds 255*HashLen")
	}

	out := make([]byte, length)
	var t []byte
	var block []byte
	done := 0
	counter := byte(1)

	for done < length {
		block = block[:0]
		block = append(block, t...)
		block = append(block, info...)
		block = append(block, counter)

		sum := hmac.HmacSha256(prk[:], block)
		t = sum[:]

		take := length - done
		if HashLen < take {
			take = HashLen
		}
		copy(out[done:], t[:take])
		done += take
		counter++
	}

	return out, nil
}
