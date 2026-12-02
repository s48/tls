// Package x509 parses X.509 certificates: enough of RFC 5280 to decide
// whether a TLS peer is who it says it is.
//
// Parse says what a certificate claims, not whether it is true; chains
// and signatures are checked in the tls13 package. Every []byte in a
// CertificateT is a slice into the bytes it was parsed from.
//
// Deliberately not supported:
//
//   - Matching the Common Name when there is no subjectAltName.
//   - Wildcards other than a whole leftmost label.
//   - IP address SANs.
//   - Name constraints, policy constraints, CRLs and OCSP.
package x509

import (
	"errors"
)

// X.509 key usage bit 5.
const KeyUsageKeyCertSign = 0x0020

// KeyAlgT identifies a SubjectPublicKeyInfo's key algorithm.
type KeyAlgT int

const (
	KeyUnknown KeyAlgT = iota
	KeyECP256
	KeyECP384
	KeyEd25519 // ECPoint holds the 32-byte public key
)

// SigAlgT identifies a certificate's signature algorithm.
type SigAlgT int

const (
	SigUnknown SigAlgT = iota
	SigECDSASHA256
	SigECDSASHA384
	SigEd25519
)

func (a SigAlgT) String() string {
	switch a {
	case SigECDSASHA256:
		return "ECDSA-SHA256"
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

	// Encoded DNs, compared byte for byte. This is stricter than RFC 5280,
	// but real chains satisfy it.
	Issuer  []byte
	Subject []byte

	NotBefore int64 // seconds since the Unix epoch
	NotAfter  int64

	KeyAlg  KeyAlgT
	SPKI    []byte // whole SubjectPublicKeyInfo, encoded
	KeyBits []byte // the BIT STRING payload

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

// The tags of the fields of a v3 TBSCertificate (RFC 5280 section
// 4.1), in order. The unique identifiers, [1] and [2], which RFC 5280
// says conforming CAs must not generate, are not accepted.
var tbsCertificateTags = []byte{
	Ctx(0),      // version
	TagInteger,  // serialNumber
	TagSequence, // signature, the AlgorithmIdentifier
	TagSequence, // issuer, a Name
	TagSequence, // validity
	TagSequence, // subject, a Name
	TagSequence, // subjectPublicKeyInfo
	Ctx(3),      // extensions
	TagRepeat,   // any number of [3], including none
}

// Parse parses one DER certificate. That it parses does not make it
// trusted, current, or for the right host.
func Parse(data []byte) (*CertificateT, error) {
	c := &CertificateT{}

	certTLVs, err := ParseTLVs(data, []byte{TagSequence})
	if err != nil {
		return nil, errors.New("not a DER certificate")
	}
	c.Raw = certTLVs[0].Whole

	// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
	// signatureValue }
	certParts, err := ParseTLVs(certTLVs[0].Body, []byte{TagSequence, TagSequence, TagBitString})
	if err != nil {
		return nil, errors.New("malformed certificate")
	}
	c.TBS = certParts[0].Whole

	// The version is optional and defaults to v1, which is long obsolete.
	// Only v3 is parsed, and it needs a version.
	tbsFields, err := ParseTLVs(certParts[0].Body, tbsCertificateTags)
	if err != nil {
		return nil, errors.New("malformed tbsCertificate")
	}

	c.Version = 0
	verTLVs, err := ParseTLVs(tbsFields[0].Body, []byte{TagInteger})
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

	// The inner signature algorithm, compared with the outer one below.
	sigAlgTLVs, err := ParseTLVs(tbsFields[2].Body, []byte{TagOID, TagStop})
	if err != nil {
		return nil, errors.New("no inner signature algorithm")
	}
	c.SigAlg = sigAlgFromOID(sigAlgTLVs[0].Body)

	c.Issuer = tbsFields[3].Whole

	validityTLVs, err := ParseTLVs(tbsFields[4].Body, nil)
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

	// What is left is extensions.
	for _, f := range tbsFields[7:] {
		extTLVs, err := ParseTLVs(f.Body, []byte{TagSequence})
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
	sigParts, err := ParseTLVs(certParts[1].Body, []byte{TagOID, TagStop})
	if err != nil {
		return nil, errors.New("no signature algorithm")
	}

	// The two must match (RFC 5280 section 4.1.1.2). Only the inner one is
	// covered by the signature, so the outer one could be rewritten.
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

// parseExtensions parses basicConstraints, keyUsage and subjectAltName.
// An unrecognised critical extension is an error.
func parseExtensions(c *CertificateT, exts []byte) error {
	extTLVs, err := ParseTLVs(exts, []byte{TagSequence, TagRepeat})
	if err != nil {
		return errors.New("malformed extension")
	}

	for _, extTLV := range extTLVs {
		fields, err := ParseTLVs(extTLV.Body, []byte{TagOID, TagStop})
		if err != nil {
			return errors.New("extension without an OID")
		}
		oid := fields[0].Body

		// The critical flag is optional and defaults to false.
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
			bcSeq, err := ParseTLVs(val, []byte{TagSequence})
			if err != nil {
				return errors.New("malformed basicConstraints")
			}
			bc, err := ParseTLVs(bcSeq[0].Body, nil)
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
			kuSeq, err := ParseTLVs(val, []byte{TagBitString})
			if err != nil {
				return errors.New("malformed keyUsage")
			}
			ku := kuSeq[0].Body
			// Unpacked by hand, as BitString requires whole bytes. DER puts
			// bit 0 in the most significant position, so keyCertSign, bit
			// 5, is mask 0x04 of the first byte. Normalised so that bit n
			// is 1 << n.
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
			sanSeq, err := ParseTLVs(val, []byte{TagSequence})
			if err != nil {
				return errors.New("malformed subjectAltName")
			}
			c.HasSAN = true
			c.SAN = sanSeq[0].Body

		case critical:
			// Name constraints, for example, which cannot be enforced here
			// and so must not be ignored.
			return errors.New("certificate has a critical extension we cannot honour")
		}
	}

	return nil
}

// parseSPKI parses a SubjectPublicKeyInfo for EC (P-256/P-384) or
// Ed25519 keys.
func parseSPKI(c *CertificateT, spki []byte) error {
	spkiFields, err := ParseTLVs(spki, []byte{TagSequence, TagBitString})
	if err != nil {
		return errors.New("malformed public key")
	}

	algFields, err := ParseTLVs(spkiFields[0].Body, nil)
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

		// Uncompressed points only.
		if len(payload) != want || payload[0] != 0x04 {
			return errors.New("EC point is not in uncompressed form")
		}

		c.ECPoint = payload

	case OIDIs(oid, oidEd25519):
		// RFC 8410: no parameters, and a 32-byte key.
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
	{SigECDSASHA256, oidECDSASHA256},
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

// IssuedBy reports whether parent's Subject equals child's Issuer: a
// necessary condition for a chain link, but not a sufficient one.
func IssuedBy(child, parent *CertificateT) bool {
	return len(child.Issuer) == len(parent.Subject) &&
		string(child.Issuer) == string(parent.Subject)
}
