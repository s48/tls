// This file is the inverse of der.go: it builds DER-encoded elements
// rather than reading them. It exists to let Go code construct an
// X.509 certificate (BuildSelfSignedEd25519) without ever going
// through Go's own crypto/x509 encoder, matching every other
// production file in this repo.
package x509

import (
	"tls13/crypto/ed25519"
)

// EncodeTLV wraps body in a DER tag-length header. The length is
// always the minimal (shortest) form der.go's own readHeader accepts
// -- a single byte under 0x80, or the fewest long-form length bytes
// otherwise -- so anything built here round-trips through this
// package's own decoder.
func EncodeTLV(tag byte, body []byte) []byte {
	length := encodeLength(len(body))
	out := make([]byte, 0, 1+len(length)+len(body))
	out = append(out, tag)
	out = append(out, length...)
	out = append(out, body...)
	return out
}

func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var tmp [4]byte
	i := 4
	for 0 < n {
		i--
		tmp[i] = byte(n)
		n >>= 8
	}
	lenBytes := tmp[i:]
	out := make([]byte, 0, 1+len(lenBytes))
	out = append(out, 0x80|byte(len(lenBytes)))
	out = append(out, lenBytes...)
	return out
}

func concatBytes(parts [][]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// EncodeSequence and EncodeSet wrap the concatenation of parts in a
// SEQUENCE or SET.
func EncodeSequence(parts ...[]byte) []byte { return EncodeTLV(TagSequence, concatBytes(parts)) }
func EncodeSet(parts ...[]byte) []byte      { return EncodeTLV(TagSet, concatBytes(parts)) }

// EncodeOID wraps raw -- an OID's already-encoded content bytes, such
// as one of oids.go's literals -- in an OID tag.
func EncodeOID(raw []byte) []byte { return EncodeTLV(TagOID, raw) }

// EncodeInteger DER-encodes a non-negative big-endian magnitude: any
// redundant leading zero bytes already present are stripped first,
// then a single 0x00 is added back only if the remaining top bit is
// set (the sign-padding Uint's reader also expects, in reverse).
func EncodeInteger(v []byte) []byte {
	for 1 < len(v) && v[0] == 0 {
		v = v[1:]
	}
	if len(v) == 0 {
		v = []byte{0}
	}
	if v[0]&0x80 != 0 {
		padded := make([]byte, 1+len(v))
		copy(padded[1:], v)
		v = padded
	}
	return EncodeTLV(TagInteger, v)
}

// EncodeBoolean DER-encodes a BOOLEAN: 0x00 for false, 0xFF for true
// (DER requires all-ones, not just non-zero, for true).
func EncodeBoolean(b bool) []byte {
	v := byte(0x00)
	if b {
		v = 0xFF
	}
	return EncodeTLV(TagBoolean, []byte{v})
}

// EncodeBitString DER-encodes a BIT STRING: the unused-bits count
// octet, then data.
func EncodeBitString(data []byte, unusedBits byte) []byte {
	body := make([]byte, 1+len(data))
	body[0] = unusedBits
	copy(body[1:], data)
	return EncodeTLV(TagBitString, body)
}

// civilFromDays is Howard Hinnant's days-to-civil-date conversion --
// the inverse of dates.go's daysFromCivil, by the same algorithm
// (same era/yoe/doy/doe structure), so the two round-trip exactly.
func civilFromDays(z int64) (y, m, d int) {
	z += 719468
	var era int64
	if 0 <= z {
		era = z / 146097
	} else {
		era = (z - 146096) / 146097
	}
	doe := z - era*146097                                  // [0, 146096]
	yoe := (doe - doe/1460 + doe/36524 - doe/146096) / 365 // [0, 399]
	yy := yoe + era*400
	doy := doe - (365*yoe + yoe/4 - yoe/100) // [0, 365]
	mp := (5*doy + 2) / 153                  // [0, 11]
	dd := doy - (153*mp+2)/5 + 1             // [1, 31]
	var mm int64
	if mp < 10 {
		mm = mp + 3
	} else {
		mm = mp - 9
	}
	if mm <= 2 {
		yy++
	}
	return int(yy), int(mm), int(dd)
}

func pad2(n int) []byte {
	return []byte{byte('0' + (n/10)%10), byte('0' + n%10)}
}

// EncodeUTCTime DER-encodes unixSeconds as a UTCTime (YYMMDDHHMMSSZ),
// the inverse of dates.go's parseTime UTCTime branch. Only valid for
// years whose 2-digit form parseTime maps back correctly (2000-2049
// via 00-49, 1950-1999 via 50-99) -- every date this package's own
// certificate builder uses falls in 2000-2049.
func EncodeUTCTime(unixSeconds int64) []byte {
	days := unixSeconds / 86400
	secOfDay := unixSeconds % 86400
	hh := int(secOfDay / 3600)
	mm := int((secOfDay % 3600) / 60)
	ss := int(secOfDay % 60)

	y, mon, day := civilFromDays(days)

	out := make([]byte, 0, 13)
	out = append(out, pad2(y%100)...)
	out = append(out, pad2(mon)...)
	out = append(out, pad2(day)...)
	out = append(out, pad2(hh)...)
	out = append(out, pad2(mm)...)
	out = append(out, pad2(ss)...)
	out = append(out, 'Z')
	return EncodeTLV(TagUTCTime, out)
}

// EncodeCtx and EncodeCtxPrimitive wrap body in an explicit
// (constructed) or implicit (primitive) context-specific tag [n],
// via der.go's own Ctx/CtxPrimitive so the tag bit pattern is derived
// in exactly one place.
func EncodeCtx(n byte, body []byte) []byte          { return EncodeTLV(Ctx(n), body) }
func EncodeCtxPrimitive(n byte, body []byte) []byte { return EncodeTLV(CtxPrimitive(n), body) }

// BuildSelfSignedEd25519 assembles and self-signs a minimal X.509v3
// certificate for host, using the Ed25519 keypair (pub, seed). serial
// is the certificate's serial number as a big-endian magnitude.
// notBefore/notAfter are Unix seconds. The result round-trips through
// this package's own Parse unchanged.
func BuildSelfSignedEd25519(host string, pub [32]byte, seed [32]byte, serial []byte, notBefore, notAfter int64) ([]byte, error) {
	version := EncodeCtx(0, EncodeInteger([]byte{2})) // v3

	sigAlgID := EncodeSequence(EncodeOID(oidEd25519)) // no parameters, per RFC 8410

	// Issuer and Subject are identical bytes: this is self-signed, and
	// chain building elsewhere in this repo compares these two fields
	// byte for byte.
	name := EncodeSequence(EncodeSet(EncodeSequence(
		EncodeOID(oidCN),
		EncodeTLV(TagUTF8String, []byte(host)),
	)))

	validity := EncodeSequence(EncodeUTCTime(notBefore), EncodeUTCTime(notAfter))

	spki := EncodeSequence(
		EncodeSequence(EncodeOID(oidEd25519)),
		EncodeBitString(pub[:], 0),
	)

	basicConstraintsValue := EncodeSequence(EncodeBoolean(true)) // cA, no pathLenConstraint
	basicConstraintsExt := EncodeSequence(
		EncodeOID(oidBasicConstraints),
		EncodeBoolean(true), // critical
		EncodeTLV(TagOctetString, basicConstraintsValue),
	)

	// digitalSignature (bit 0) and keyCertSign (bit 5): byte 0 =
	// 0x80>>0 | 0x80>>5 = 0x80 | 0x04 = 0x84, with 2 significant bits
	// unused after bit 5 (parseExtensions' decoder doesn't actually
	// check the unused-bits count, but a correct count is still worth
	// having for any other DER reader).
	keyUsageValue := EncodeBitString([]byte{0x84}, 2)
	keyUsageExt := EncodeSequence(
		EncodeOID(oidKeyUsage),
		EncodeBoolean(true), // critical
		EncodeTLV(TagOctetString, keyUsageValue),
	)

	sanValue := EncodeSequence(EncodeCtxPrimitive(2, []byte(host))) // [2] dNSName
	sanExt := EncodeSequence(
		EncodeOID(oidSubjectAltName),
		// not critical: no BOOLEAN field
		EncodeTLV(TagOctetString, sanValue),
	)

	extensions := EncodeCtx(3, EncodeSequence(basicConstraintsExt, keyUsageExt, sanExt))

	tbs := EncodeSequence(
		version,
		EncodeInteger(serial),
		sigAlgID,
		name, // issuer
		validity,
		name, // subject
		spki,
		extensions,
	)

	sig := ed25519.Sign(seed, tbs)

	cert := EncodeSequence(
		tbs,
		sigAlgID, // outer signatureAlgorithm, identical to the inner one
		EncodeBitString(sig[:], 0),
	)

	return cert, nil
}

// BuildSignedEd25519 assembles and signs a minimal X.509v3 END-ENTITY
// certificate for cn's Ed25519 public key (pub), issued by issuerSubject
// (the issuing CA's own encoded Subject, as that CA's own parsed
// *CertificateT has it -- not reconstructed, so Issuer/Subject compare
// byte for byte, as IssuedBy requires) and signed with issuerSeed, that
// CA's private key.
//
// Unlike BuildSelfSignedEd25519, issuer and subject differ, and the
// result is not itself a CA: basicConstraints cA is false, and
// keyUsage is digitalSignature only (no keyCertSign) -- a leaf meant
// to be verified against a separately trusted root, not used as its
// own trust anchor.
func BuildSignedEd25519(cn string, pub [32]byte, issuerSubject []byte, issuerSeed [32]byte, serial []byte, notBefore, notAfter int64) ([]byte, error) {
	version := EncodeCtx(0, EncodeInteger([]byte{2})) // v3

	sigAlgID := EncodeSequence(EncodeOID(oidEd25519)) // no parameters, per RFC 8410

	subject := EncodeSequence(EncodeSet(EncodeSequence(
		EncodeOID(oidCN),
		EncodeTLV(TagUTF8String, []byte(cn)),
	)))

	validity := EncodeSequence(EncodeUTCTime(notBefore), EncodeUTCTime(notAfter))

	spki := EncodeSequence(
		EncodeSequence(EncodeOID(oidEd25519)),
		EncodeBitString(pub[:], 0),
	)

	basicConstraintsValue := EncodeSequence(EncodeBoolean(false)) // not a CA
	basicConstraintsExt := EncodeSequence(
		EncodeOID(oidBasicConstraints),
		EncodeBoolean(true), // critical
		EncodeTLV(TagOctetString, basicConstraintsValue),
	)

	// digitalSignature only (bit 0, mask 0x80 of byte 0 -- see
	// parse.go's own comment on keyUsage's bit order): this
	// certificate authenticates a TLS handshake, not other
	// certificates.
	keyUsageValue := EncodeBitString([]byte{0x80}, 7)
	keyUsageExt := EncodeSequence(
		EncodeOID(oidKeyUsage),
		EncodeBoolean(true), // critical
		EncodeTLV(TagOctetString, keyUsageValue),
	)

	sanValue := EncodeSequence(EncodeCtxPrimitive(2, []byte(cn))) // [2] dNSName
	sanExt := EncodeSequence(
		EncodeOID(oidSubjectAltName),
		// not critical: no BOOLEAN field
		EncodeTLV(TagOctetString, sanValue),
	)

	extensions := EncodeCtx(3, EncodeSequence(basicConstraintsExt, keyUsageExt, sanExt))

	tbs := EncodeSequence(
		version,
		EncodeInteger(serial),
		sigAlgID,
		issuerSubject, // issuer: the CA's own encoded Subject, verbatim
		validity,
		subject,
		spki,
		extensions,
	)

	sig := ed25519.Sign(issuerSeed, tbs)

	cert := EncodeSequence(
		tbs,
		sigAlgID, // outer signatureAlgorithm, identical to the inner one
		EncodeBitString(sig[:], 0),
	)

	return cert, nil
}
