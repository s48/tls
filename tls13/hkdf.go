// HKDF-SHA256 (RFC 5869). Ported from zeitlos.

package tls13

import (
	"errors"

	"github.com/s48/tls/crypto/hmac"
)

// maxExpand is the longest output RFC 5869 allows.
const maxExpand = 255 * HashLen

// hkdfExtract is HMAC-SHA256(salt, ikm). An empty salt is replaced with
// HashLen zero bytes (RFC 5869 section 2.2).
func hkdfExtract(salt, ikm []byte) [32]byte {
	if len(salt) == 0 {
		salt = make([]byte, HashLen)
	}
	return hmac.HmacSha256(salt, ikm)
}

// hkdfExpand returns the first length bytes of T(1) || T(2) || ...,
// where T(0) is empty and T(i) = HMAC(PRK, T(i-1) || info || i) (RFC
// 5869 section 2.3).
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
