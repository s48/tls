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
// buffer. Nothing is copied and nothing is owned, so a *Certificate is
// only valid for as long as the bytes it was parsed from. The one
// exception is DisplayName, which is a copied string because it is
// shown to a person after the buffer may be gone.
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

// KeyAlg identifies a SubjectPublicKeyInfo's key algorithm.
type KeyAlg int

const (
	KeyUnknown KeyAlg = iota
	KeyRSA
	KeyECP256
	KeyECP384
	KeyEd25519 // ECPoint holds the 32-byte public key
)

// SigAlg identifies a certificate's signature algorithm.
type SigAlg int

const (
	SigUnknown SigAlg = iota
	SigRSAPKCS1SHA256
	SigRSAPSSSHA256
	SigECDSASHA256
	// SHA-384 and SHA-512 variants appear on real chains and are
	// recognised so an unsupported-but-known algorithm can be reported
	// as such rather than as a parse failure.
	SigRSAPKCS1SHA384
	SigRSAPKCS1SHA512
	SigECDSASHA384
)

func (a SigAlg) String() string {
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
	default:
		return "unknown"
	}
}

// Certificate is a parsed (but not verified) X.509 certificate.
type Certificate struct {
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

	KeyAlg  KeyAlg
	SPKI    []byte // whole SubjectPublicKeyInfo, encoded
	KeyBits []byte // the BIT STRING payload

	// For RSA: modulus and exponent, unwrapped from the RSAPublicKey
	// SEQUENCE, with any DER sign-padding zero removed.
	RSAModulus  []byte
	RSAExponent []byte

	// The uncompressed public point, beginning 0x04 (65 bytes for
	// P-256, 97 for P-384), or the raw 32-byte Ed25519 key.
	ECPoint []byte

	SigAlg    SigAlg
	Signature []byte // BIT STRING payload

	HasBasicConstraints bool
	IsCA                bool
	HasPathLen          bool
	PathLen             uint32
	HasKeyUsage         bool
	KeyUsage            uint16 // bit 5 = KeyUsageKeyCertSign
	HasSAN              bool
	SAN                 []byte // the GeneralNames SEQUENCE contents

	// Subject CN, for display only. NEVER used for hostname matching.
	DisplayName string
}

// maxNameLen bounds DisplayName, matching zeitlos's X509_NAME_MAX.
const maxNameLen = 96

// Parse parses one DER certificate. A certificate that parses is not
// a certificate that is trusted, or current, or for the right host —
// it is only one whose bytes made sense.
func Parse(data []byte) (*Certificate, error) {
	c := &Certificate{}

	all := data
	var certBody []byte
	if !ExpectRaw(&all, TagSequence, &certBody, &c.Raw) {
		return nil, errors.New("not a DER certificate")
	}
	// Trailing bytes after the certificate are not a certificate with
	// something appended; they are a message this parser and whatever
	// produced it disagree about.
	if !Done(all) {
		return nil, errors.New("trailing data after the certificate")
	}

	cert := certBody

	var tbsBody []byte
	if !ExpectRaw(&cert, TagSequence, &tbsBody, &c.TBS) {
		return nil, errors.New("no tbsCertificate")
	}
	tbs := tbsBody

	// version [0] EXPLICIT, DEFAULT v1
	c.Version = 1
	{
		peek := tbs
		var ver, iv []byte
		if Expect(&peek, Ctx(0), &ver) {
			if Expect(&ver, TagInteger, &iv) {
				if n, ok := Uint(iv); ok {
					c.Version = int(n) + 1
					tbs = peek
				}
			}
		}
	}

	if !Expect(&tbs, TagInteger, &c.Serial) {
		return nil, errors.New("no serial number")
	}

	// The inner signature algorithm. RFC 5280 requires it to equal the
	// outer one; a mismatch is checked at the end, once both are known.
	{
		var inner, ioid []byte
		if !Expect(&tbs, TagSequence, &inner) ||
			!Expect(&inner, TagOID, &ioid) {
			return nil, errors.New("no inner signature algorithm")
		}
		c.SigAlg = sigAlgFromOID(ioid)
	}

	{
		var v []byte
		if !ExpectRaw(&tbs, TagSequence, &v, &c.Issuer) {
			return nil, errors.New("no issuer")
		}
	}

	{
		var validity, nb, na []byte
		var t1, t2 byte
		if !Expect(&tbs, TagSequence, &validity) ||
			!Next(&validity, &t1, &nb) ||
			!Next(&validity, &t2, &na) {
			return nil, errors.New("no validity period")
		}
		var ok1, ok2 bool
		if c.NotBefore, ok1 = parseTime(t1, nb); !ok1 {
			return nil, errors.New("unparseable validity dates")
		}
		if c.NotAfter, ok2 = parseTime(t2, na); !ok2 {
			return nil, errors.New("unparseable validity dates")
		}
		if c.NotAfter < c.NotBefore {
			return nil, errors.New("certificate expires before it starts")
		}
	}

	{
		var subj []byte
		if !ExpectRaw(&tbs, TagSequence, &subj, &c.Subject) {
			return nil, errors.New("no subject")
		}
		c.DisplayName = extractCN(subj)
	}

	{
		var spki []byte
		if !ExpectRaw(&tbs, TagSequence, &spki, &c.SPKI) {
			return nil, errors.New("no public key")
		}
		if err := parseSPKI(c, spki); err != nil {
			return nil, err
		}
	}

	// issuerUniqueID [1], subjectUniqueID [2] -- v2, essentially
	// extinct, skipped if present.
	for !Done(tbs) {
		peek := tbs
		var tag byte
		var body []byte
		if !Next(&peek, &tag, &body) {
			break
		}

		if tag == Ctx(3) {
			tbs = peek
			var exts []byte
			if !Expect(&body, TagSequence, &exts) {
				return nil, errors.New("malformed extensions")
			}
			if err := parseExtensions(c, exts); err != nil {
				return nil, err
			}
			break
		}

		tbs = peek
	}

	// The outer AlgorithmIdentifier and the signature itself.
	{
		var alg, oid, bits []byte
		if !Expect(&cert, TagSequence, &alg) ||
			!Expect(&alg, TagOID, &oid) {
			return nil, errors.New("no signature algorithm")
		}

		outer := sigAlgFromOID(oid)

		// RFC 5280 section 4.1.1.2: the two algorithm identifiers must
		// match. The inner one is covered by the signature, the outer
		// one is not, so an attacker can rewrite the outer freely.
		// Believing it over the inner is how a verifier is talked into
		// using a weaker algorithm than the issuer chose.
		if outer != c.SigAlg {
			return nil, errors.New("signature algorithm mismatch between tbs and certificate")
		}

		if !Expect(&cert, TagBitString, &bits) {
			return nil, errors.New("malformed signature")
		}
		sig, ok := BitString(bits)
		if !ok {
			return nil, errors.New("malformed signature")
		}
		c.Signature = sig
	}

	if !Done(cert) {
		return nil, errors.New("trailing data inside the certificate")
	}

	return c, nil
}

// extractCN pulls the last CN out of a Name, for display only.
//
// The LAST rather than the first: in a DN like "C=US, O=Example,
// CN=Example CA, CN=example.com" the more specific name is the later
// one. This is cosmetic because nothing decides anything from it.
func extractCN(name []byte) string {
	rdns := name
	out := make([]byte, 0, maxNameLen)

	for !Done(rdns) {
		var set []byte
		if !Expect(&rdns, TagSet, &set) {
			return string(out)
		}

		for !Done(set) {
			var atv, oid, val []byte
			var tag byte

			if !Expect(&set, TagSequence, &atv) {
				break
			}
			if !Expect(&atv, TagOID, &oid) {
				break
			}
			if !Next(&atv, &tag, &val) {
				break
			}

			if OIDIs(oid, oidCN) {
				n := len(val)
				if maxNameLen-1 < n {
					n = maxNameLen - 1
				}
				out = out[:0]
				for i := 0; i < n; i++ {
					// Everything here is eventually drawn with a font
					// that has no glyphs outside 0x20..0x7e, and a
					// control character in a name is a display attack
					// besides.
					ch := val[i]
					if 0x20 <= ch && ch < 0x7f {
						out = append(out, ch)
					} else {
						out = append(out, '?')
					}
				}
			}
		}
	}

	return string(out)
}

// parseExtensions parses the v3 extensions that are acted on:
// basicConstraints, keyUsage, subjectAltName. An unrecognised
// CRITICAL extension causes the certificate to be refused.
func parseExtensions(c *Certificate, exts []byte) error {
	for !Done(exts) {
		var ext, oid, val []byte
		critical := false

		if !Expect(&exts, TagSequence, &ext) {
			return errors.New("malformed extension")
		}
		if !Expect(&ext, TagOID, &oid) {
			return errors.New("extension without an OID")
		}

		// The critical flag is OPTIONAL and DEFAULT FALSE, so a
		// non-critical extension simply omits it.
		if !Done(ext) {
			peek := ext
			var b []byte
			if Expect(&peek, TagBoolean, &b) {
				critical = len(b) == 1 && b[0] != 0
				ext = peek
			}
		}

		if !Expect(&ext, TagOctetString, &val) {
			return errors.New("extension without a value")
		}

		switch {
		case OIDIs(oid, oidBasicConstraints):
			var bc []byte
			if !Expect(&val, TagSequence, &bc) {
				return errors.New("malformed basicConstraints")
			}
			c.HasBasicConstraints = true
			if !Done(bc) {
				peek := bc
				var b []byte
				if Expect(&peek, TagBoolean, &b) {
					c.IsCA = len(b) == 1 && b[0] != 0
					bc = peek
				}
			}
			if !Done(bc) {
				var pl []byte
				if Expect(&bc, TagInteger, &pl) {
					if v, ok := Uint(pl); ok {
						c.HasPathLen = true
						c.PathLen = v
					}
				}
			}

		case OIDIs(oid, oidKeyUsage):
			var ku []byte
			if !Expect(&val, TagBitString, &ku) {
				return errors.New("malformed keyUsage")
			}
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
			var san []byte
			if !Expect(&val, TagSequence, &san) {
				return errors.New("malformed subjectAltName")
			}
			c.HasSAN = true
			c.SAN = san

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
func parseSPKI(c *Certificate, spki []byte) error {
	var alg, oid, bits, payload []byte

	if !Expect(&spki, TagSequence, &alg) {
		return errors.New("malformed public key algorithm")
	}
	if !Expect(&alg, TagOID, &oid) {
		return errors.New("public key without an algorithm")
	}

	if !Expect(&spki, TagBitString, &bits) {
		return errors.New("malformed public key")
	}
	payload, ok := BitString(bits)
	if !ok {
		return errors.New("public key is not a whole number of bytes")
	}

	c.KeyBits = payload

	switch {
	case OIDIs(oid, oidRSAEncryption):
		var rsa, n, e []byte

		c.KeyAlg = KeyRSA

		if !Expect(&payload, TagSequence, &rsa) ||
			!Expect(&rsa, TagInteger, &n) ||
			!Expect(&rsa, TagInteger, &e) {
			return errors.New("malformed RSA public key")
		}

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
		var curve []byte
		if !Expect(&alg, TagOID, &curve) {
			return errors.New("EC key without a named curve")
		}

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
	alg SigAlg
	oid []byte
}{
	{SigRSAPKCS1SHA256, oidRSAPKCS1SHA256},
	{SigECDSASHA256, oidECDSASHA256},
	{SigRSAPSSSHA256, oidRSAPSSSHA256},
	{SigRSAPKCS1SHA384, oidRSAPKCS1SHA384},
	{SigRSAPKCS1SHA512, oidRSAPKCS1SHA512},
	{SigECDSASHA384, oidECDSASHA384},
}

func sigAlgFromOID(oid []byte) SigAlg {
	for _, sigAlgOid := range sigAlgOids {
		if OIDIs(oid, sigAlgOid.oid) {
			return sigAlgOid.alg
		}
	}
	return SigUnknown
}

// ValidAt reports whether NotBefore <= now <= NotAfter.
func (c *Certificate) ValidAt(now int64) bool {
	return c.NotBefore <= now && now <= c.NotAfter
}

// IssuedBy reports whether parent's Subject equals child's Issuer. A
// necessary condition for a chain link, nowhere near a sufficient
// one — the signature check is what makes it mean something.
func IssuedBy(child, parent *Certificate) bool {
	return len(child.Issuer) == len(parent.Subject) &&
		string(child.Issuer) == string(parent.Subject)
}
