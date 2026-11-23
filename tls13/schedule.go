// This file implements the TLS 1.3 key schedule and record protection
// (RFC 8446 §7.1, §7.2, §7.3, §5.3), ported from the Zeitlos project's
// tls_crypto.c (the half of that file below its generic HMAC/HKDF
// functions; HMAC lives in crypto/hmac, and HKDF lives in hkdf.go in
// this package).
package tls13

import (
	"errors"

	"tls13/crypto/chacha20poly1305"
	"tls13/crypto/hmac"
	"tls13/crypto/sha256"
)

var (
	errLabelTooLong   = errors.New("tlsschedule: label too long")
	errContextTooLong = errors.New("tlsschedule: context too long")
	errLengthTooLong  = errors.New("tlsschedule: requested length too long")
)

// Sizes for TLS_CHACHA20_POLY1305_SHA256, the only cipher suite this
// project supports (tls_crypto.h's TLS_HASH_LEN/TLS_KEY_LEN/TLS_IV_LEN/
// TLS_TAG_LEN).
const (
	HashLen = 32
	KeyLen  = 32
	IVLen   = 12
	TagLen  = 16
)

var zerosHashLen [HashLen]byte

// emptyHash is SHA-256 of the empty string, which Derive-Secret needs
// for the "derived" steps between schedule secrets — those cover no
// transcript at all. Ported from tls_crypto.c's empty_hash.
var emptyHash = sha256.Sum256(nil)

// ExpandLabel builds the TLS 1.3 HkdfLabel structure (RFC 8446 §7.1) —
// a 2-byte big-endian output length, a 1-byte length followed by
// "tls13 "+label, and a 1-byte length followed by context — then runs
// HKDF-Expand(secret, HkdfLabel, length) against it. Ported from
// tls_expand_label, including its label/context length bounds (which
// exist only to size tls_expand_label's fixed C buffer; this Go port
// keeps them as explicit checks for parity rather than because a
// slice-based implementation needs them).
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

// DeriveSecret is ExpandLabel(secret, label, transcriptHash, HashLen),
// ported from tls_derive_secret.
func DeriveSecret(secret [HashLen]byte, label string, transcriptHash [HashLen]byte) [HashLen]byte {
	out, err := ExpandLabel(secret, label, transcriptHash[:], HashLen)
	if err != nil {
		// Unreachable: label is always one of this package's own short
		// constant strings and HashLen never exceeds the 0xFFFF bound.
		panic("tlsschedule: DeriveSecret: " + err.Error())
	}
	return ([HashLen]byte)(out)
}

// derived is DeriveSecret(secret, "derived", emptyHash) — the step
// RFC 8446's key-schedule diagram places between each Extract in the
// early/handshake/master secret chain. It is easy to leave out by
// mistake (see tlsschedule_test.go's TestDerivedStepIsPresent), since
// skipping it still produces *a* secret, just the wrong one.
func derived(secret [HashLen]byte) [HashLen]byte {
	return DeriveSecret(secret, "derived", emptyHash)
}

// EarlySecret is HKDF-Extract(salt=empty, ikm=32 zero bytes) — there
// is no PSK/resumption in this project, so this is a fixed, publicly
// known constant, ported from tls_early_secret.
func EarlySecret() [HashLen]byte {
	return hkdfExtract(nil, zerosHashLen[:])
}

// HandshakeSecret is HKDF-Extract(Derived(early), ecdhe), ported from
// tls_handshake_secret.
func HandshakeSecret(early [HashLen]byte, ecdhe [32]byte) [HashLen]byte {
	d := derived(early)
	return hkdfExtract(d[:], ecdhe[:])
}

// MasterSecret is HKDF-Extract(Derived(handshake), ikm=32 zero bytes),
// ported from tls_master_secret.
func MasterSecret(handshake [HashLen]byte) [HashLen]byte {
	d := derived(handshake)
	return hkdfExtract(d[:], zerosHashLen[:])
}

// trafficKeysT bundles the key, IV, and sequence number used to
// protect records in one direction (rx or tx). ConnT holds two,
// core.rx and core.tx; TrafficKeys fills one in, and sealRecord/
// openRecord take a pointer to one instead of three separate
// key/iv/seq parameters.
type trafficKeysT struct {
	key [KeyLen]byte
	iv  [IVLen]byte
	seq uint64
}

// TrafficKeys derives a record-protection key and IV from a traffic
// secret into out: out.key = ExpandLabel(secret, "key", "", KeyLen),
// out.iv = ExpandLabel(secret, "iv", "", IVLen). It also zeroes
// out.seq, since every call site immediately starts that direction's
// sequence number over at 0 when switching keys. Ported from
// tls_traffic_keys.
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

// Finished computes a Finished message's verify_data: HMAC(finishedKey,
// transcriptHash) where finishedKey = ExpandLabel(baseSecret,
// "finished", "", HashLen). Ported from tls_finished.
func Finished(baseSecret, transcriptHash [HashLen]byte) [HashLen]byte {
	fk, err := ExpandLabel(baseSecret, "finished", nil, HashLen)
	if err != nil {
		panic("tlsschedule: Finished: " + err.Error())
	}
	return hmac.HmacSha256(fk, transcriptHash[:])
}

// UpdateTrafficSecret ratchets a traffic secret forward in place for
// KeyUpdate / post-handshake traffic key updates: next = ExpandLabel(
// secret, "traffic upd", "", HashLen). Ported from
// tls_update_traffic_secret.
func UpdateTrafficSecret(secret *[HashLen]byte) {
	next, err := ExpandLabel(*secret, "traffic upd", nil, HashLen)
	if err != nil {
		panic("tlsschedule: UpdateTrafficSecret: " + err.Error())
	}
	*secret = ([HashLen]byte)(next)
}

// Nonce builds a per-record AEAD nonce (RFC 8446 §5.3): the static IV
// XORed with the 64-bit sequence number, big-endian, right-aligned
// into the IV's low 8 bytes. Ported from tls_nonce.
func Nonce(iv [IVLen]byte, seq uint64) [IVLen]byte {
	out := iv
	for i := 0; i < 8; i++ {
		out[IVLen-1-i] ^= byte(seq >> (8 * i))
	}
	return out
}

// AEADSeal and AEADOpen tie a traffic key/nonce to a single
// ChaCha20-Poly1305 call. The record layer (tls13 package) supplies
// the associated data (the outer record header) and sequence-derived
// nonce; this layer has no record-framing knowledge of its own,
// mirroring the tls_aead_seal/tls_aead_open boundary in the C.
func AEADSeal(key [KeyLen]byte, nonce [IVLen]byte, ad, plaintext []byte) (ciphertext []byte, tag [TagLen]byte) {
	return chacha20poly1305.Seal(key, nonce, ad, plaintext)
}

// AEADOpen returns (nil, false) on a tag mismatch, never partial or
// forged plaintext, matching tls_aead_open's contract.
func AEADOpen(key [KeyLen]byte, nonce [IVLen]byte, ad, ciphertext []byte, tag [TagLen]byte) ([]byte, bool) {
	return chacha20poly1305.Open(key, nonce, ad, ciphertext, tag)
}
