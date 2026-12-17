// The inverse of der.go: building DER elements, and certificates from
// them.

package x509

import (
	"github.com/s48/tls/crypto/ed25519"
)

// EncodeTLV adds a tag and a minimal length to body.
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
func EncodeSequence(parts [][]byte) []byte { return EncodeTLV(TagSequence, concatBytes(parts)) }
func EncodeSet(parts [][]byte) []byte      { return EncodeTLV(TagSet, concatBytes(parts)) }

// EncodeOID adds an OID tag and length to raw.
func EncodeOID(raw []byte) []byte { return EncodeTLV(TagOID, raw) }

// EncodeInteger encodes a non-negative big-endian magnitude.
func EncodeInteger(v []byte) []byte {
	i := 0
	for i+1 < len(v) && v[i] == 0 {
		i++
	}
	v = v[i:]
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

// EncodeBoolean encodes a BOOLEAN; DER requires 0xFF for true.
func EncodeBoolean(b bool) []byte {
	v := byte(0x00)
	if b {
		v = 0xFF
	}
	return EncodeTLV(TagBoolean, []byte{v})
}

// EncodeBitString encodes a BIT STRING.
func EncodeBitString(data []byte, unusedBits byte) []byte {
	body := make([]byte, 1+len(data))
	body[0] = unusedBits
	copy(body[1:], data)
	return EncodeTLV(TagBitString, body)
}

// civilFromDays is the inverse of daysFromCivil.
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

// EncodeUTCTime encodes a time between 1950 and 2049 as a UTCTime.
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

// EncodeCtx and EncodeCtxPrimitive wrap body in a context-specific tag,
// constructed or primitive.
func EncodeCtx(n byte, body []byte) []byte          { return EncodeTLV(Ctx(n), body) }
func EncodeCtxPrimitive(n byte, body []byte) []byte { return EncodeTLV(CtxPrimitive(n), body) }

// BuildSelfSignedEd25519 builds a self-signed X.509v3 CA certificate
// for host. serial is a big-endian magnitude, and the dates are Unix
// seconds.
func BuildSelfSignedEd25519(host string, pub [32]byte, seed [32]byte, serial []byte, notBefore, notAfter int64) ([]byte, error) {
	version := EncodeCtx(0, EncodeInteger([]byte{2})) // v3

	sigAlgID := EncodeSequence([][]byte{EncodeOID(oidEd25519)}) // no parameters, per RFC 8410

	// Issuer and Subject are the same bytes, as it is self-signed.
	name := EncodeSequence([][]byte{EncodeSet([][]byte{EncodeSequence([][]byte{
		EncodeOID(oidCN),
		EncodeTLV(TagUTF8String, []byte(host)),
	})})})

	validity := EncodeSequence([][]byte{EncodeUTCTime(notBefore), EncodeUTCTime(notAfter)})

	spki := EncodeSequence([][]byte{
		EncodeSequence([][]byte{EncodeOID(oidEd25519)}),
		EncodeBitString(pub[:], 0),
	})

	basicConstraintsValue := EncodeSequence([][]byte{EncodeBoolean(true)}) // cA, no pathLenConstraint
	basicConstraintsExt := EncodeSequence([][]byte{
		EncodeOID(oidBasicConstraints),
		EncodeBoolean(true), // critical
		EncodeTLV(TagOctetString, basicConstraintsValue),
	})

	// digitalSignature (bit 0) and keyCertSign (bit 5), with 2 unused bits.
	keyUsageValue := EncodeBitString([]byte{0x84}, 2)
	keyUsageExt := EncodeSequence([][]byte{
		EncodeOID(oidKeyUsage),
		EncodeBoolean(true), // critical
		EncodeTLV(TagOctetString, keyUsageValue),
	})

	sanValue := EncodeSequence([][]byte{EncodeCtxPrimitive(2, []byte(host))}) // [2] dNSName
	sanExt := EncodeSequence([][]byte{
		EncodeOID(oidSubjectAltName),
		// not critical: no BOOLEAN field
		EncodeTLV(TagOctetString, sanValue),
	})

	extensions := EncodeCtx(3, EncodeSequence([][]byte{basicConstraintsExt, keyUsageExt, sanExt}))

	tbs := EncodeSequence([][]byte{
		version,
		EncodeInteger(serial),
		sigAlgID,
		name, // issuer
		validity,
		name, // subject
		spki,
		extensions,
	})

	sig := ed25519.Sign(seed, tbs)

	cert := EncodeSequence([][]byte{
		tbs,
		sigAlgID, // outer signatureAlgorithm, identical to the inner one
		EncodeBitString(sig[:], 0),
	})

	return cert, nil
}

// BuildSignedEd25519 builds an X.509v3 end-entity certificate for cn.
// issuerSubject is the issuing CA's encoded Subject, and issuerSeed its
// private key.
func BuildSignedEd25519(cn string, pub [32]byte, issuerSubject []byte, issuerSeed [32]byte, serial []byte, notBefore, notAfter int64) ([]byte, error) {
	version := EncodeCtx(0, EncodeInteger([]byte{2})) // v3

	sigAlgID := EncodeSequence([][]byte{EncodeOID(oidEd25519)}) // no parameters, per RFC 8410

	subject := EncodeSequence([][]byte{EncodeSet([][]byte{EncodeSequence([][]byte{
		EncodeOID(oidCN),
		EncodeTLV(TagUTF8String, []byte(cn)),
	})})})

	validity := EncodeSequence([][]byte{EncodeUTCTime(notBefore), EncodeUTCTime(notAfter)})

	spki := EncodeSequence([][]byte{
		EncodeSequence([][]byte{EncodeOID(oidEd25519)}),
		EncodeBitString(pub[:], 0),
	})

	basicConstraintsValue := EncodeSequence([][]byte{EncodeBoolean(false)}) // not a CA
	basicConstraintsExt := EncodeSequence([][]byte{
		EncodeOID(oidBasicConstraints),
		EncodeBoolean(true), // critical
		EncodeTLV(TagOctetString, basicConstraintsValue),
	})

	// digitalSignature (bit 0) only.
	keyUsageValue := EncodeBitString([]byte{0x80}, 7)
	keyUsageExt := EncodeSequence([][]byte{
		EncodeOID(oidKeyUsage),
		EncodeBoolean(true), // critical
		EncodeTLV(TagOctetString, keyUsageValue),
	})

	sanValue := EncodeSequence([][]byte{EncodeCtxPrimitive(2, []byte(cn))}) // [2] dNSName
	sanExt := EncodeSequence([][]byte{
		EncodeOID(oidSubjectAltName),
		// not critical: no BOOLEAN field
		EncodeTLV(TagOctetString, sanValue),
	})

	extensions := EncodeCtx(3, EncodeSequence([][]byte{basicConstraintsExt, keyUsageExt, sanExt}))

	tbs := EncodeSequence([][]byte{
		version,
		EncodeInteger(serial),
		sigAlgID,
		issuerSubject, // issuer: the CA's own encoded Subject, verbatim
		validity,
		subject,
		spki,
		extensions,
	})

	sig := ed25519.Sign(issuerSeed, tbs)

	cert := EncodeSequence([][]byte{
		tbs,
		sigAlgID, // outer signatureAlgorithm, identical to the inner one
		EncodeBitString(sig[:], 0),
	})

	return cert, nil
}
