// This file validates an X.509 certificate chain against a hostname,
// a notion of "now", and a trusted root store. Ported from zeitlos's
// verify.c/verify.h.
//
// What is checked, in order:
//  1. The leaf matches the hostname, before any signature work.
//  2. Every certificate is within its validity dates.
//  3. Each certificate is issued by the next, each issuer is a usable
//     CA, and each signature verifies, anchoring at the first
//     certificate whose issuer the root store recognizes.
//
// What is deliberately not checked (same as the C): no revocation, no
// name/policy constraints, no chain reordering or path building, no
// SHA-384/512 RSA signatures (recognized, reported as unsupported).
//
// Unlike the C, there is no per-host verification-result cache: that
// existed only to amortize signature checks that cost tens of seconds
// on embedded hardware, and a chain verify here costs microseconds.
package tls13

import (
	"errors"

	"tls13/crypto/ecdsa"
	"tls13/crypto/ed25519"
	"tls13/crypto/rsa"
	"tls13/crypto/sha256"
	"tls13/crypto/sha384"
	"tls13/internal/x509"
)

// MaxChain bounds how many certificates a single verification will
// walk. Real chains are two or three; five leaves room for a
// cross-signed intermediate without letting a peer make this walk
// unbounded. Matches zeitlos's VERIFY_MAX_CHAIN.
const MaxChain = 5

// RootFinderT looks up a trusted root whose Subject equals issuerDN
// (compared byte for byte, as encoded) and returns it if found.
type RootFinderT func(issuerDN []byte) (*x509.CertificateT, bool)

// VerifyChain checks chain (leaf-first raw DER certificates, as a TLS
// server sends them) against host and now (Unix seconds; 0 means the
// clock is not set, which is treated as a failure, not as license to
// skip date checks), using findRoot to locate a trust anchor.
//
// It returns nil only if the chain is valid for host at now and
// terminates at a certificate findRoot recognizes.
func VerifyChain(chain [][]byte, host string, now int64, findRoot RootFinderT) error {
	parsed, err := parseChain(chain)
	if err != nil {
		return err
	}

	// The leaf must be for the host we asked for. Checked FIRST,
	// before any signature work: a certificate that is perfectly
	// valid for another domain is the likeliest thing an attacker
	// has, and there is no reason to spend signature verifications
	// discovering it.
	if !parsed[0].MatchesHost(host) {
		return errors.New("the certificate is not valid for this host")
	}

	return verifyChainTrust(parsed, now, findRoot)
}

// VerifyClientChain is VerifyChain without the hostname check, for a
// server authenticating a client certificate during mTLS -- a client
// identity has no hostname to match against.
func VerifyClientChain(chain [][]byte, now int64, findRoot RootFinderT) error {
	parsed, err := parseChain(chain)
	if err != nil {
		return err
	}
	return verifyChainTrust(parsed, now, findRoot)
}

// parseChain bounds-checks and parses chain (leaf-first raw DER
// certificates), shared by VerifyChain and VerifyClientChain.
func parseChain(chain [][]byte) ([]*x509.CertificateT, error) {
	n := len(chain)
	if n == 0 {
		return nil, errors.New("the server sent no certificates")
	}
	if MaxChain < n {
		return nil, errors.New("certificate chain too long")
	}

	parsed := make([]*x509.CertificateT, n)
	for i, der := range chain {
		c, err := x509.Parse(der)
		if err != nil {
			return nil, err
		}
		parsed[i] = c
	}
	return parsed, nil
}

// verifyChainTrust checks dates and walks the signature chain to a
// trust anchor findRoot recognizes. Shared by VerifyChain and
// VerifyClientChain, which differ only in whether a hostname is
// checked first.
func verifyChainTrust(parsed []*x509.CertificateT, now int64, findRoot RootFinderT) error {
	// now == 0 means the caller has no trustworthy clock. That is
	// NOT a reason to skip the check: an expired certificate is the
	// normal state of a certificate whose key has since been
	// compromised.
	if now == 0 {
		return errors.New("the system clock is not set, so certificate dates cannot be checked")
	}

	for i, c := range parsed {
		if !c.ValidAt(now) {
			if i == 0 {
				return errors.New("the certificate has expired or is not yet valid")
			}
			return errors.New("a certificate in the chain has expired")
		}
	}

	// Walk the chain, anchoring as early as possible: at each step,
	// ask the root store whether it already trusts this
	// certificate's issuer. If it does, that is the end of the
	// chain — verify this one against the root and ignore whatever
	// else the server sent. The trust anchor is the one in the local
	// store, not whatever the server chose to append after it.
	for i, c := range parsed {
		if 0 < i {
			// parsed[i] is being used as a CA for parsed[i-1].
			err := caUsable(c, i-1)
			if err != nil {
				return err
			}
			err = signatureOK(parsed[i-1], c)
			if err != nil {
				return err
			}
		}

		root, found := lookupRoot(findRoot, c.Issuer)
		if !found {
			// Not anchorable here. Continue only if there is another
			// certificate that claims to have issued this one.
			if len(parsed) <= i+1 {
				return errors.New("the certificate chain does not lead to a known root")
			}
			if !x509.IssuedBy(c, parsed[i+1]) {
				// Servers do send chains out of order, or with
				// unrelated certificates included. Reordering them
				// is something a full implementation does; saying
				// so plainly is what this one does.
				return errors.New("the certificate chain is not in order")
			}
			continue
		}

		// Anchored. The root must still be a usable, unexpired CA,
		// and must actually have signed this certificate — a
		// matching issuer name proves nothing on its own.
		if !root.ValidAt(now) {
			return errors.New("the trusted root for this chain has expired")
		}
		err := caUsable(root, i)
		if err != nil {
			return err
		}
		err = signatureOK(c, root)
		if err != nil {
			return err
		}
		return nil
	}

	return errors.New("the certificate chain does not lead to a known root")
}

func lookupRoot(findRoot RootFinderT, issuerDN []byte) (*x509.CertificateT, bool) {
	if findRoot == nil {
		return nil, false
	}
	return findRoot(issuerDN)
}

// caUsable reports whether c looks like a usable CA for signing the
// certificate depthBelow links below it.
func caUsable(c *x509.CertificateT, depthBelow int) error {
	// RFC 5280 4.2.1.9: a v3 CA certificate must carry
	// basicConstraints with cA true. A certificate without it is an
	// end-entity certificate, and treating one as a CA is the single
	// most damaging X.509 bug there is — it lets anyone with a valid
	// certificate for any domain mint certificates for every other
	// domain.
	if !c.HasBasicConstraints || !c.IsCA {
		return errors.New("a certificate in the chain is used as a CA but is not one")
	}

	// keyUsage, when present, must allow certificate signing.
	if c.HasKeyUsage && c.KeyUsage&x509.KeyUsageKeyCertSign == 0 {
		return errors.New("a CA in the chain is not permitted to sign certificates")
	}

	// pathLenConstraint counts the non-self-issued CAs that may
	// follow. depthBelow is how many links sit between this CA and
	// the leaf.
	if c.HasPathLen && c.PathLen+1 < uint32(depthBelow) {
		return errors.New("chain is longer than a CA's pathLenConstraint allows")
	}

	return nil
}

// signatureOK reports whether child is correctly signed by parent's
// key.
func signatureOK(child, parent *x509.CertificateT) error {
	var hash []byte
	switch child.SigAlg {
	case x509.SigRSAPKCS1SHA384, x509.SigECDSASHA384:
		h := sha384.Sum384(child.TBS)
		hash = h[:]
	case x509.SigEd25519:
		// Signs TBS directly, not a digest of it (RFC 8032).
	default:
		h := sha256.Sum256(child.TBS)
		hash = h[:]
	}

	switch child.SigAlg {

	case x509.SigRSAPKCS1SHA256:
		if parent.KeyAlg != x509.KeyRSA {
			return errors.New("certificate signed with RSA but issuer key is not RSA")
		}
		if !rsa.VerifyPKCS1SHA256(parent.RSAModulus, parent.RSAExponent, child.Signature, [32]byte(hash)) {
			return errors.New("a signature in the chain is invalid")
		}
		return nil

	case x509.SigRSAPSSSHA256:
		if parent.KeyAlg != x509.KeyRSA {
			return errors.New("certificate signed with RSA but issuer key is not RSA")
		}
		if !rsa.VerifyPSSSHA256(parent.RSAModulus, parent.RSAExponent, child.Signature, [32]byte(hash)) {
			return errors.New("a signature in the chain is invalid")
		}
		return nil

	case x509.SigECDSASHA256, x509.SigECDSASHA384:
		var curve ecdsa.CurveT
		switch parent.KeyAlg {
		case x509.KeyECP256:
			curve = ecdsa.P256
		case x509.KeyECP384:
			curve = ecdsa.P384
		default:
			return errors.New("certificate signed with ECDSA but the issuer key is not an EC key")
		}

		r, s, err := ecdsaSplit(child.Signature)
		if err != nil {
			return errors.New("malformed ECDSA signature")
		}

		if !ecdsa.Verify(curve, parent.ECPoint, r, s, hash) {
			return errors.New("a signature in the chain is invalid")
		}
		return nil

	case x509.SigRSAPKCS1SHA384:
		if parent.KeyAlg != x509.KeyRSA {
			return errors.New("certificate signed with RSA but issuer key is not RSA")
		}
		if !rsa.VerifyPKCS1SHA384(parent.RSAModulus, parent.RSAExponent, child.Signature, [48]byte(hash)) {
			return errors.New("a signature in the chain is invalid")
		}
		return nil

	case x509.SigEd25519:
		if parent.KeyAlg != x509.KeyEd25519 || len(parent.ECPoint) != 32 {
			return errors.New("certificate signed with Ed25519 but issuer key is not Ed25519")
		}
		if len(child.Signature) != 64 || !ed25519.Verify(parent.ECPoint, child.TBS, child.Signature) {
			return errors.New("a signature in the chain is invalid")
		}
		return nil

	// Recognized and not supported. Reported as such rather than as
	// a generic failure, because naming the algorithm is actionable
	// where "signature invalid" is not.
	case x509.SigRSAPKCS1SHA512:
		return errors.New("chain uses an RSA/SHA-512 signature, which this build cannot check")

	default:
		return errors.New("unknown signature algorithm")
	}
}

// ecdsaSplit splits an ECDSA-Sig-Value: SEQUENCE { INTEGER r, INTEGER s }.
func ecdsaSplit(sig []byte) (r, s []byte, err error) {
	in := sig
	var body []byte
	if !x509.Expect(&in, x509.TagSequence, &body) {
		return nil, nil, errors.New("not a SEQUENCE")
	}
	if !x509.Expect(&body, x509.TagInteger, &r) {
		return nil, nil, errors.New("no r")
	}
	if !x509.Expect(&body, x509.TagInteger, &s) {
		return nil, nil, errors.New("no s")
	}
	// Anything after the two integers is not a signature this
	// understands. Ignoring trailing bytes is how
	// signature-malleability bugs get in.
	if !x509.Done(body) {
		return nil, nil, errors.New("trailing bytes after ECDSA signature")
	}
	return r, s, nil
}
