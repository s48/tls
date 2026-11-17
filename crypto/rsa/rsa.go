// Package rsa implements RSA signature VERIFICATION only (PKCS#1 v1.5 and
// PSS), ported from the Zeitlos project's rsa.c (sw/apps/web/rsa.c).
//
// There is no signing, no key generation and no private-key operation
// anywhere here, which is what lets crypto/bignum skip constant-time
// discipline entirely -- everything these functions touch is public.
//
// Both PKCS#1 v1.5 and PSS are implemented because both are unavoidable:
// TLS 1.3 itself only allows PSS for handshake signatures
// (rsa_pss_rsae_sha256), but certificates are signed by CAs whenever they
// were issued, and the installed base of PKCS#1 v1.5-signed intermediates
// and roots is enormous.
package rsa

import (
	"tls13/crypto/bignum"
	"tls13/crypto/sha256"
)

// maxBytes is the largest modulus size this package supports, matching
// bignum.MaxBits.
const maxBytes = bignum.MaxBits / 8

// hLen is the SHA-256 digest length used throughout this file (PSS is only
// supported with SHA-256 here, matching TLS 1.3's rsa_pss_rsae_sha256).
const hLen = 32

// sha256DigestInfo is the DigestInfo prefix for SHA-256: the DER encoding
// of an AlgorithmIdentifier for id-sha256 with NULL parameters, followed by
// the OCTET STRING header for a 32-byte digest.
//
// Hard-coded rather than parsed. PKCS#1 v1.5 verification is notorious for
// implementations that PARSE the DigestInfo instead of comparing it, which
// lets an attacker append or restructure fields and forge signatures
// against small exponents (the Bleichenbacher e=3 attack, and its many
// rediscoveries). The only safe way to check this encoding is to build the
// expected bytes and compare all of them.
var sha256DigestInfo = []byte{
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
	0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
	0x00, 0x04, 0x20,
}

// sha384DigestInfo is the DigestInfo prefix for SHA-384. Same construction
// as sha256DigestInfo above, and hard-coded for the same reason.
var sha384DigestInfo = []byte{
	0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
	0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
	0x00, 0x04, 0x30,
}

// eq is a constant-time-ish equality check. Not required -- see the
// package doc -- but it costs nothing and stops a future caller from
// reusing this on something secret and getting a surprise.
func eq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}

// rsavp1 computes sig^e mod n, encoded as exactly k bytes where k is the
// modulus size (with any leading DER zero byte stripped). It returns
// ok=false if the signature is not the same length as the modulus or is
// not strictly less than it: a signature must satisfy 0 <= s < n, and
// bignum.ModExp refuses a base wider than the modulus rather than reducing
// it.
func rsavp1(n, e, sig []byte) (em []byte, ok bool) {
	for 0 < len(n) && n[0] == 0 {
		n = n[1:]
	}
	k := len(n)
	if len(sig) != k {
		return nil, false
	}

	N, err := bignum.FromBytes(n)
	if err != nil {
		return nil, false
	}
	E, err := bignum.FromBytes(e)
	if err != nil {
		return nil, false
	}
	S, err := bignum.FromBytes(sig)
	if err != nil {
		return nil, false
	}

	if 0 <= S.Cmp(N) {
		return nil, false
	}

	M, err := bignum.ModExp(S, E, N)
	if err != nil {
		return nil, false
	}

	em, err = M.Bytes(k)
	if err != nil {
		return nil, false
	}
	return em, true
}

// -- PKCS#1 v1.5 ------------------------------------------------------

// pkcs1Verify is the shared body of both PKCS#1 v1.5 variants. The scheme
// does not change with the digest -- only the DigestInfo prefix and the
// hash length do.
func pkcs1Verify(n, e, sig, hash, prefix []byte) bool {
	nn := n
	for 0 < len(nn) && nn[0] == 0 {
		nn = nn[1:]
	}
	k := len(nn)
	if maxBytes < k {
		return false
	}

	tlen := len(prefix) + len(hash)
	// The padding must leave room for at least 8 bytes of 0xFF, which is
	// what makes the encoding unambiguous.
	if k < tlen+11 {
		return false
	}

	em, ok := rsavp1(n, e, sig)
	if !ok {
		return false
	}

	// The expected encoding is built in full and compared byte for byte.
	// Nothing is parsed -- see the note on sha256DigestInfo.
	expect := make([]byte, k)
	expect[0] = 0x00
	expect[1] = 0x01
	ps := k - tlen - 3
	for i := 0; i < ps; i++ {
		expect[2+i] = 0xFF
	}
	expect[2+ps] = 0x00
	copy(expect[3+ps:], prefix)
	copy(expect[3+ps+len(prefix):], hash)

	return eq(em, expect)
}

// VerifyPKCS1SHA256 verifies a PKCS#1 v1.5 signature over the SHA-256 hash
// of some signed data (for a certificate, the SHA-256 of the
// tbsCertificate bytes exactly as encoded). n and e are the modulus and
// public exponent as big-endian bytes (a leading DER zero byte on n is
// tolerated and stripped).
//
// Returns false on any failure whatsoever: bad padding, wrong digest, a
// signature not the same length as the modulus, an oversized key. There is
// deliberately no distinction between those, because the caller's only
// correct response to any of them is to reject the certificate.
func VerifyPKCS1SHA256(n, e, sig []byte, hash [32]byte) bool {
	return pkcs1Verify(n, e, sig, hash[:], sha256DigestInfo)
}

// VerifyPKCS1SHA384 is the same scheme as VerifyPKCS1SHA256, with a
// 48-byte digest and the SHA-384 DigestInfo prefix. Needed for certificate
// chains, not for TLS: plenty of RSA intermediates are signed
// sha384WithRSAEncryption, and those signatures were made long before this
// connection and are not constrained by what the handshake negotiated.
func VerifyPKCS1SHA384(n, e, sig []byte, hash [48]byte) bool {
	return pkcs1Verify(n, e, sig, hash[:], sha384DigestInfo)
}

// -- PSS ----------------------------------------------------------------

// mgf1 is MGF1 with SHA-256 (RFC 8017 B.2.1).
func mgf1(seed []byte, maskLen int) []byte {
	mask := make([]byte, 0, maskLen)
	var counter uint32
	for len(mask) < maskLen {
		var cb [4]byte
		cb[0] = byte(counter >> 24)
		cb[1] = byte(counter >> 16)
		cb[2] = byte(counter >> 8)
		cb[3] = byte(counter)

		d := sha256.New()
		d.Write(seed)
		d.Write(cb[:])
		digest := d.Sum(nil)

		need := maskLen - len(mask)
		if len(digest) < need {
			need = len(digest)
		}
		mask = append(mask, digest[:need]...)
		counter++
	}
	return mask
}

// VerifyPSSSHA256 verifies an RSASSA-PSS signature over the SHA-256 hash of
// some signed data, with MGF1-SHA256 and salt length fixed at 32 bytes --
// which is what TLS 1.3 mandates for rsa_pss_rsae_sha256 (RFC 8446 section
// 4.2.3). Accepting a variable salt length would accept signatures TLS
// considers invalid, so that is not supported.
func VerifyPSSSHA256(n, e, sig []byte, hash [32]byte) bool {
	nn := n
	for 0 < len(nn) && nn[0] == 0 {
		nn = nn[1:]
	}
	k := len(nn)
	if maxBytes < k {
		return false
	}

	em, ok := rsavp1(n, e, sig)
	if !ok {
		return false
	}

	// emBits is modBits - 1, so when the modulus length is a whole number
	// of bytes -- which it always is in practice -- emLen is k and the
	// top bit of EM must be zero.
	N, err := bignum.FromBytes(n)
	if err != nil {
		return false
	}
	emBits := N.Bits() - 1
	emLen := (emBits + 7) / 8
	if k < emLen {
		return false
	}

	// EM may be shorter than k; rsavp1 left-padded it, so skip the
	// leading zeros that padding added.
	pad := k - emLen
	for i := 0; i < pad; i++ {
		if em[i] != 0 {
			return false
		}
	}
	em = em[pad:]

	if emLen < hLen+hLen+2 {
		return false
	}
	if em[emLen-1] != 0xBC {
		return false
	}

	dbLen := emLen - hLen - 1
	h := em[dbLen : dbLen+hLen]

	// RFC 8017 9.1.2 step 6: the leftmost 8*emLen - emBits bits of
	// maskedDB -- that is, of EM itself -- must be zero. This is a CHECK.
	//
	// Step 9 then says to SET the same bits of DB to zero after
	// unmasking. That is a CLEAR, not a check, because the encoder zeroed
	// them in maskedDB after masking, so the corresponding bits of DB
	// carry whatever the mask had there.
	//
	// The first version of rsa.c checked DB instead of clearing it, which
	// is the same mistake made backwards. It passed at 2048 bits and
	// failed at 3072 purely because the relevant mask bit happened to be
	// zero in one case and one in the other -- a bug that a single key
	// size would have hidden completely.
	clear := 8*emLen - emBits
	if 0 < clear {
		top := byte(0xFF << uint(8-clear))
		if em[0]&top != 0 {
			return false
		}
	}

	mask := mgf1(h, dbLen)
	db := make([]byte, dbLen)
	for i := 0; i < dbLen; i++ {
		db[i] = em[i] ^ mask[i]
	}

	if 0 < clear {
		keep := byte(0xFF >> uint(clear))
		db[0] &= keep
	}

	// DB = PS (zeros) || 0x01 || salt
	ps := dbLen - hLen - 1
	for i := 0; i < ps; i++ {
		if db[i] != 0 {
			return false
		}
	}
	if db[ps] != 0x01 {
		return false
	}
	salt := db[dbLen-hLen:]

	// H' = SHA-256(eight zero bytes || mHash || salt)
	d := sha256.New()
	var pad8 [8]byte
	d.Write(pad8[:])
	d.Write(hash[:])
	d.Write(salt)
	hp := d.Sum(nil)

	return eq(hp, h)
}
