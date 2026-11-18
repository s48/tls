// Package x509 parses X.509 certificates: enough of RFC 5280 to
// decide whether a TLS server is who it says it is, and no more.
//
// This is a direct port of zeitlos's x509.c/x509.h.
//
// -- parsing only, in this file --
//
// Nothing here verifies a signature. Parse tells you what a
// certificate CLAIMS; it says nothing about whether the claim is
// true. Chain building and signature checking sit above this, in
// the tls13 package.
//
// -- everything is a view --
//
// Every []byte field below is a slice into the caller's certificate
// buffer. Nothing is copied and nothing is owned, so a *CertificateT is
// only valid for as long as the bytes it was parsed from.
//
// -- what is deliberately not supported --
//
//   - No CN fallback for hostname matching. If a certificate has no
//     subjectAltName it matches nothing, whatever its Common Name
//     says.
//   - No wildcards except a whole leftmost label. "*.a.com" is
//     accepted; "www*.a.com" is not, and neither is "*.com".
//   - No IP address SANs.
//   - No name constraints, no policy constraints, no CRLs, no OCSP.
package x509

import (
	"errors"
)

// X.509 key usage bit, matching zeitlos's X509_KU_KEY_CERT_SIGN.
const KeyUsageKeyCertSign = 0x0020

// KeyAlgT identifies a SubjectPublicKeyInfo's key algorithm.
type KeyAlgT int

const (
	KeyUnknown KeyAlgT = iota
	KeyRSA
	KeyECP256
	KeyECP384
	KeyEd25519 // ECPoint holds the 32-byte public key
)

// SigAlgT identifies a certificate's signature algorithm.
type SigAlgT int

const (
	SigUnknown SigAlgT = iota
	SigRSAPKCS1SHA256
	SigRSAPSSSHA256
	SigECDSASHA256
	// SHA-384 and SHA-512 variants appear on real chains and are
	// recognised so an unsupported-but-known algorithm can be reported
	// as such rather than as a parse failure.
	SigRSAPKCS1SHA384
	SigRSAPKCS1SHA512
	SigECDSASHA384
	SigEd25519
)

func (a SigAlgT) String() string {
	switch a {
	case SigRSAPKCS1SHA256:
		return "RSA-PKCS1-SHA256"
	case SigRSAPSSSHA256:
		return "RSA-PSS-SHA256"
	case SigECDSASHA256:
		return "ECDSA-SHA256"
	case SigRSAPKCS1SHA384:
		return "RSA-PKCS1-SHA384"
	case SigRSAPKCS1SHA512:
		return "RSA-PKCS1-SHA512"
	case SigECDSASHA384:
		return "ECDSA-SHA384"
	case SigEd25519:
		return "Ed25519"
	default:
		return "unknown"
	}
}

// CertificateT is a parsed (but not verified) X.509 certificate.
type CertificateT struct {
	Raw []byte // the whole certificate, as encoded
	TBS []byte // tbsCertificate, exactly as encoded (what the signature covers)

	Version int // 1, 2 or 3
	Serial  []byte

	// Issuer and Subject as ENCODED DNs. Chain building compares these
	// byte for byte (RFC 5280 allows comparison after normalisation;
	// byte equality is stricter, and every real chain satisfies it
	// because the child copies the parent's encoding).
	Issuer  []byte
	Subject []byte

	NotBefore int64 // seconds since the Unix epoch
	NotAfter  int64

	KeyAlg  KeyAlgT
	SPKI    []byte // whole SubjectPublicKeyInfo, encoded
	KeyBits []byte // the BIT STRING payload

	// For RSA: modulus and exponent, unwrapped from the RSAPublicKey
	// SEQUENCE, with any DER sign-padding zero removed.
	RSAModulus  []byte
	RSAExponent []byte

	// The uncompressed public point, beginning 0x04 (65 bytes for
	// P-256, 97 for P-384), or the raw 32-byte Ed25519 key.
	ECPoint []byte

	SigAlg    SigAlgT
	Signature []byte // BIT STRING payload

	HasBasicConstraints bool
	IsCA                bool
	HasPathLen          bool
	PathLen             uint32
	HasKeyUsage         bool
	KeyUsage            uint16 // bit 5 = KeyUsageKeyCertSign
	HasSAN              bool
	SAN                 []byte // the GeneralNames SEQUENCE contents
}

// Parse parses one DER certificate. A certificate that parses is not
// a certificate that is trusted, or current, or for the right host —
// it is only one whose bytes made sense.
func Parse(data []byte) (*CertificateT, error) {
	c := &CertificateT{}

	certTLVs, err := ParseTLVs(data, TagSequence)
	if err != nil {
		return nil, errors.New("not a DER certificate")
	}
	c.Raw = certTLVs[0].Whole

	// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
	// signatureValue } -- always exactly these three fields, so one
	// ParseTLVs call (with the expected tags given to it directly)
	// replaces reading each field in turn and separately checking
	// for trailing data afterward: anything else in the SEQUENCE
	// shows up as a shape mismatch right here.
	certParts, err := ParseTLVs(certTLVs[0].Body, TagSequence, TagSequence, TagBitString)
	if err != nil {
		return nil, errors.New("malformed certificate")
	}
	c.TBS = certParts[0].Whole

	// Body has an optional version at the front which defaults to v1,
	// which hasn't been used in a long time.  So we don't bother to
	// parse v1 certificates.
	// version serialNumber signature issuer validity subject subjectPublicKeyInfo
	tbsFields, err := ParseTLVs(certParts[0].Body, Ctx(0), TagInteger, TagSequence, TagSequence, TagSequence, TagSequence, TagSequence, Ctx(3), TagRepeat)
	if err != nil {
		return nil, errors.New("malformed tbsCertificate")
	}

	c.Version = 0
	verTLVs, err := ParseTLVs(tbsFields[0].Body, TagInteger)
	if err == nil {
		n, ok := Uint(verTLVs[0].Body)
		if ok {
			c.Version = int(n) + 1
		}
	}
	if c.Version == 0 {
		return nil, errors.New("malformed certificate version")
	}
	c.Serial = tbsFields[1].Body

	// The inner signature algorithm. RFC 5280 requires it to equal
	// the outer one; a mismatch is checked once both are known.
	sigAlgTLVs, err := ParseTLVs(tbsFields[2].Body, TagOID, TagStop)
	if err != nil {
		return nil, errors.New("no inner signature algorithm")
	}
	c.SigAlg = sigAlgFromOID(sigAlgTLVs[0].Body)

	c.Issuer = tbsFields[3].Whole

	validityTLVs, err := ParseTLVs(tbsFields[4].Body)
	if err != nil || len(validityTLVs) != 2 {
		return nil, errors.New("no validity period")
	}
	var ok1, ok2 bool
	c.NotBefore, ok1 = parseTime(validityTLVs[0].Tag, validityTLVs[0].Body)
	if !ok1 {
		return nil, errors.New("unparseable validity dates")
	}
	c.NotAfter, ok2 = parseTime(validityTLVs[1].Tag, validityTLVs[1].Body)
	if !ok2 {
		return nil, errors.New("unparseable validity dates")
	}
	if c.NotAfter < c.NotBefore {
		return nil, errors.New("certificate expires before it starts")
	}

	c.Subject = tbsFields[5].Whole

	c.SPKI = tbsFields[6].Whole
	err = parseSPKI(c, tbsFields[6].Body)
	if err != nil {
		return nil, err
	}

	// We only parse v3, so what is left is just extensions.
	for _, f := range tbsFields[7:] {
		extTLVs, err := ParseTLVs(f.Body, TagSequence)
		if err != nil {
			return nil, errors.New("malformed extensions")
		}
		err = parseExtensions(c, extTLVs[0].Body)
		if err != nil {
			return nil, err
		}
		break
	}

	// The outer AlgorithmIdentifier and the signature itself.
	sigParts, err := ParseTLVs(certParts[1].Body, TagOID, TagStop)
	if err != nil {
		return nil, errors.New("no signature algorithm")
	}

	// RFC 5280 section 4.1.1.2: the two algorithm identifiers must
	// match. The inner one is covered by the signature, the outer
	// one is not, so an attacker can rewrite the outer freely.
	// Believing it over the inner is how a verifier is talked into
	// using a weaker algorithm than the issuer chose.
	if sigAlgFromOID(sigParts[0].Body) != c.SigAlg {
		return nil, errors.New("signature algorithm mismatch between tbs and certificate")
	}

	sig, ok := BitString(certParts[2].Body)
	if !ok {
		return nil, errors.New("malformed signature")
	}
	c.Signature = sig

	return c, nil
}

// parseExtensions parses the v3 extensions that are acted on:
// basicConstraints, keyUsage, subjectAltName. An unrecognised
// CRITICAL extension causes the certificate to be refused.
func parseExtensions(c *CertificateT, exts []byte) error {
	extTLVs, err := ParseTLVs(exts, TagSequence, TagRepeat)
	if err != nil {
		return errors.New("malformed extension")
	}

	for _, extTLV := range extTLVs {
		fields, err := ParseTLVs(extTLV.Body, TagOID, TagStop)
		if err != nil {
			return errors.New("extension without an OID")
		}
		oid := fields[0].Body

		// The critical flag is OPTIONAL and DEFAULT FALSE: if it's
		// present it's the second field and the value is the third,
		// otherwise the value is the second -- checked directly on
		// the pre-parsed fields rather than a trial Expect that must
		// be undone if there turns out to be no BOOLEAN.
		critical := false
		valIdx := 1
		if fields[1].Tag == TagBoolean {
			critical = len(fields[1].Body) == 1 && fields[1].Body[0] != 0
			valIdx = 2
		}
		if len(fields) <= valIdx || fields[valIdx].Tag != TagOctetString {
			return errors.New("extension without a value")
		}
		val := fields[valIdx].Body

		switch {
		case OIDIs(oid, oidBasicConstraints):
			bcSeq, err := ParseTLVs(val, TagSequence)
			if err != nil {
				return errors.New("malformed basicConstraints")
			}
			bc, err := ParseTLVs(bcSeq[0].Body)
			if err != nil {
				return errors.New("malformed basicConstraints")
			}
			c.HasBasicConstraints = true
			i := 0
			if i < len(bc) && bc[i].Tag == TagBoolean {
				c.IsCA = len(bc[i].Body) == 1 && bc[i].Body[0] != 0
				i++
			}
			if i < len(bc) && bc[i].Tag == TagInteger {
				v, ok := Uint(bc[i].Body)
				if ok {
					c.HasPathLen = true
					c.PathLen = v
				}
			}

		case OIDIs(oid, oidKeyUsage):
			kuSeq, err := ParseTLVs(val, TagBitString)
			if err != nil {
				return errors.New("malformed keyUsage")
			}
			ku := kuSeq[0].Body
			// keyUsage is the one BIT STRING here with a non-zero
			// unused-bit count in practice, so it is unpacked by hand
			// rather than through BitString.
			//
			// And the bit order is the trap. X.509 numbers keyUsage
			// bits from 0, and DER puts bit 0 in the MOST significant
			// position of the first octet -- so keyCertSign, bit 5,
			// is mask 0x04 of byte 0, not 0x20. Reading the octet as a
			// little-endian bitmask gives an answer that is wrong for
			// every usage except the ones that happen to be
			// symmetric, and the visible symptom is a CA that appears
			// not to be allowed to sign certificates.
			//
			// Normalised here so that KeyUsage* constants are plain
			// (1 << n) and nothing above this has to think about it.
			if 2 <= len(ku) {
				c.HasKeyUsage = true
				bits := ku[1:]
				c.KeyUsage = 0
				for n := 0; n < 16 && n/8 < len(bits); n++ {
					if bits[n/8]&(0x80>>(n%8)) != 0 {
						c.KeyUsage |= 1 << uint(n)
					}
				}
			}

		case OIDIs(oid, oidSubjectAltName):
			sanSeq, err := ParseTLVs(val, TagSequence)
			if err != nil {
				return errors.New("malformed subjectAltName")
			}
			c.HasSAN = true
			c.SAN = sanSeq[0].Body

		case critical:
			// An unrecognised CRITICAL extension means the issuer
			// said this certificate must not be used by software that
			// does not understand it. Ignoring it is exactly what
			// "critical" forbids. Name constraints are the case that
			// matters: a CA restricted to one domain, whose
			// restriction this code cannot enforce, must not be
			// treated as unrestricted.
			return errors.New("certificate has a critical extension we cannot honour")
		}
	}

	return nil
}

// parseSPKI parses a SubjectPublicKeyInfo for RSA, EC (P-256/P-384),
// or Ed25519 keys.
func parseSPKI(c *CertificateT, spki []byte) error {
	spkiFields, err := ParseTLVs(spki, TagSequence, TagBitString)
	if err != nil {
		return errors.New("malformed public key")
	}

	algFields, err := ParseTLVs(spkiFields[0].Body)
	if err != nil || len(algFields) == 0 || algFields[0].Tag != TagOID {
		return errors.New("public key without an algorithm")
	}
	oid := algFields[0].Body

	payload, ok := BitString(spkiFields[1].Body)
	if !ok {
		return errors.New("public key is not a whole number of bytes")
	}

	c.KeyBits = payload

	switch {
	case OIDIs(oid, oidRSAEncryption):
		c.KeyAlg = KeyRSA

		rsaSeq, err := ParseTLVs(payload, TagSequence)
		if err != nil {
			return errors.New("malformed RSA public key")
		}
		rsaFields, err := ParseTLVs(rsaSeq[0].Body, TagInteger, TagInteger)
		if err != nil {
			return errors.New("malformed RSA public key")
		}
		n, e := rsaFields[0].Body, rsaFields[1].Body

		// DER pads a positive integer whose top bit is set with a
		// leading zero. Left in, every modulus is one byte longer
		// than the key size and modular arithmetic on it is wrong.
		if 1 < len(n) && n[0] == 0 {
			n = n[1:]
		}
		if 1 < len(e) && e[0] == 0 {
			e = e[1:]
		}

		if len(n) < 128 {
			// 1024-bit RSA has been off the public web for a decade
			// and is within reach of a determined attacker.
			return errors.New("RSA key is too small")
		}

		c.RSAModulus = n
		c.RSAExponent = e

	case OIDIs(oid, oidECPublicKey):
		if len(algFields) < 2 || algFields[1].Tag != TagOID {
			return errors.New("EC key without a named curve")
		}
		curve := algFields[1].Body

		var want int
		switch {
		case OIDIs(curve, oidPrime256v1):
			c.KeyAlg = KeyECP256
			want = 65
		case OIDIs(curve, oidSecp384r1):
			c.KeyAlg = KeyECP384
			want = 97
		default:
			return errors.New("EC key is on a curve this build does not support (only P-256 and P-384)")
		}

		// Uncompressed point only. The compressed forms need a square
		// root in the field to decode, and nothing on the public web
		// uses them.
		if len(payload) != want || payload[0] != 0x04 {
			return errors.New("EC point is not in uncompressed form")
		}

		c.ECPoint = payload

	case OIDIs(oid, oidEd25519):
		// Ed25519 (RFC 8410): no parameters, and the key is the 32
		// bytes of the BIT STRING.
		if len(payload) != 32 {
			return errors.New("Ed25519 key is not 32 bytes")
		}
		c.KeyAlg = KeyEd25519
		c.ECPoint = payload

	default:
		return errors.New("unsupported public key algorithm")
	}

	return nil
}

var sigAlgOids = []struct {
	alg SigAlgT
	oid []byte
}{
	{SigRSAPKCS1SHA256, oidRSAPKCS1SHA256},
	{SigECDSASHA256, oidECDSASHA256},
	{SigRSAPSSSHA256, oidRSAPSSSHA256},
	{SigRSAPKCS1SHA384, oidRSAPKCS1SHA384},
	{SigRSAPKCS1SHA512, oidRSAPKCS1SHA512},
	{SigECDSASHA384, oidECDSASHA384},
	{SigEd25519, oidEd25519},
}

func sigAlgFromOID(oid []byte) SigAlgT {
	for _, sigAlgOid := range sigAlgOids {
		if OIDIs(oid, sigAlgOid.oid) {
			return sigAlgOid.alg
		}
	}
	return SigUnknown
}

// ValidAt reports whether NotBefore <= now <= NotAfter.
func (c *CertificateT) ValidAt(now int64) bool {
	return c.NotBefore <= now && now <= c.NotAfter
}

// IssuedBy reports whether parent's Subject equals child's Issuer. A
// necessary condition for a chain link, nowhere near a sufficient
// one — the signature check is what makes it mean something.
func IssuedBy(child, parent *CertificateT) bool {
	return len(child.Issuer) == len(parent.Subject) &&
		string(child.Issuer) == string(parent.Subject)
}
