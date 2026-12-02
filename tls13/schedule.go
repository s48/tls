// The TLS 1.3 key schedule and record protection (RFC 8446 sections 7
// and 5.3). Ported from zeitlos.

package tls13

import (
	"errors"

	"github.com/s48/tls/crypto/chacha20poly1305"
	"github.com/s48/tls/crypto/hmac"
	"github.com/s48/tls/crypto/sha256"
)

var (
	errLabelTooLong   = errors.New("tlsschedule: label too long")
	errContextTooLong = errors.New("tlsschedule: context too long")
	errLengthTooLong  = errors.New("tlsschedule: requested length too long")
)

// Sizes for TLS_CHACHA20_POLY1305_SHA256, the only cipher suite.
const (
	HashLen = 32
	KeyLen  = 32
	IVLen   = 12
	TagLen  = 16
)

var zerosHashLen [HashLen]byte

// emptyHash is SHA-256 of the empty string, for the "derived" steps.
var emptyHash = sha256.Sum256(nil)

// ExpandLabel is HKDF-Expand-Label (RFC 8446 section 7.1). The
// HkdfLabel is a 2-byte output length, then "tls13 "+label and context,
// each with a 1-byte length.
func ExpandLabel(secret [HashLen]byte, label string, context []byte, length int) ([]byte, error) {
	if 255 < len(label)+6 {
		return nil, errLabelTooLong
	}
	if 255 < len(context) {
		return nil, errContextTooLong
	}
	if 0xFFFF < length {
		return nil, errLengthTooLong
	}

	info := make([]byte, 0, 2+1+6+len(label)+1+len(context))
	info = append(info, byte(length>>8), byte(length&0xFF))
	info = append(info, byte(6+len(label)))
	info = append(info, "tls13 "...)
	info = append(info, label...)
	info = append(info, byte(len(context)))
	info = append(info, context...)

	return hkdfExpand(secret, info, length)
}

// DeriveSecret is ExpandLabel(secret, label, transcriptHash, HashLen).
func DeriveSecret(secret [HashLen]byte, label string, transcriptHash [HashLen]byte) [HashLen]byte {
	out, err := ExpandLabel(secret, label, transcriptHash[:], HashLen)
	if err != nil {
		// Unreachable: labels are short constants and HashLen is small.
		panic("tlsschedule: DeriveSecret: " + err.Error())
	}
	return ([HashLen]byte)(out)
}

// derived is DeriveSecret(secret, "derived", emptyHash), the step
// between each Extract in the key schedule.
func derived(secret [HashLen]byte) [HashLen]byte {
	return DeriveSecret(secret, "derived", emptyHash)
}

// EarlySecret is HKDF-Extract(empty, zeros): a constant, as there is no
// PSK.
func EarlySecret() [HashLen]byte {
	return hkdfExtract(nil, zerosHashLen[:])
}

// HandshakeSecret is HKDF-Extract(derived(early), ecdhe).
func HandshakeSecret(early [HashLen]byte, ecdhe [32]byte) [HashLen]byte {
	d := derived(early)
	return hkdfExtract(d[:], ecdhe[:])
}

// MasterSecret is HKDF-Extract(derived(handshake), zeros).
func MasterSecret(handshake [HashLen]byte) [HashLen]byte {
	d := derived(handshake)
	return hkdfExtract(d[:], zerosHashLen[:])
}

// trafficKeysT is the key, IV and sequence number that protect records
// in one direction.
type trafficKeysT struct {
	key [KeyLen]byte
	iv  [IVLen]byte
	seq uint64
}

// TrafficKeys sets out to the key and IV derived from a traffic secret,
// with the sequence number at 0.
func TrafficKeys(secret [HashLen]byte, out *trafficKeysT) {
	k, err := ExpandLabel(secret, "key", nil, KeyLen)
	if err != nil {
		panic("tlsschedule: TrafficKeys: " + err.Error())
	}
	v, err := ExpandLabel(secret, "iv", nil, IVLen)
	if err != nil {
		panic("tlsschedule: TrafficKeys: " + err.Error())
	}
	out.key = ([KeyLen]byte)(k)
	out.iv = ([IVLen]byte)(v)
	out.seq = 0
}

// Finished computes a Finished message's verify_data:
// HMAC(ExpandLabel(baseSecret, "finished", "", HashLen),
// transcriptHash).
func Finished(baseSecret, transcriptHash [HashLen]byte) [HashLen]byte {
	fk, err := ExpandLabel(baseSecret, "finished", nil, HashLen)
	if err != nil {
		panic("tlsschedule: Finished: " + err.Error())
	}
	return hmac.HmacSha256(fk, transcriptHash[:])
}

// UpdateTrafficSecret ratchets a traffic secret forward in place, for
// KeyUpdate.
func UpdateTrafficSecret(secret *[HashLen]byte) {
	next, err := ExpandLabel(*secret, "traffic upd", nil, HashLen)
	if err != nil {
		panic("tlsschedule: UpdateTrafficSecret: " + err.Error())
	}
	*secret = ([HashLen]byte)(next)
}

// Nonce builds a per-record nonce (RFC 8446 section 5.3): the IV with
// the big-endian sequence number XORed into its low 8 bytes.
func Nonce(iv [IVLen]byte, seq uint64) [IVLen]byte {
	out := iv
	for i := 0; i < 8; i++ {
		out[IVLen-1-i] ^= byte(seq >> (8 * i))
	}
	return out
}

// AEADSeal encrypts with ChaCha20-Poly1305.
func AEADSeal(key [KeyLen]byte, nonce [IVLen]byte, ad, plaintext []byte) (ciphertext []byte, tag [TagLen]byte) {
	return chacha20poly1305.Seal(key, nonce, ad, plaintext)
}

// AEADOpen is the inverse of AEADSeal. It returns (nil, false) on a tag
// mismatch, never unauthenticated plaintext.
func AEADOpen(key [KeyLen]byte, nonce [IVLen]byte, ad, ciphertext []byte, tag [TagLen]byte) ([]byte, bool) {
	return chacha20poly1305.Open(key, nonce, ad, ciphertext, tag)
}
