// Certificate chain validation. In order:
//
//  1. The leaf matches the hostname (server chains only).
//  2. Every certificate is within its validity dates.
//  3. Each certificate is issued by the next, each issuer is a usable
//     CA, and each signature verifies, up to the first certificate
//     whose issuer is a trusted root.
//
// Not supported: revocation, name and policy constraints, reordering or
// path building, and RSA signatures.

package tls13

import (
	"errors"

	"github.com/s48/tls/crypto/ecdsa"
	"github.com/s48/tls/crypto/ed25519"
	"github.com/s48/tls/crypto/sha256"
	"github.com/s48/tls/crypto/sha384"
	"github.com/s48/tls/internal/x509"
)

// MaxChain bounds how many certificates a chain may have. Real chains
// have two or three.
const MaxChain = 5

// RootFinderT returns the trusted root whose encoded Subject equals
// issuerDN, if there is one.
type RootFinderT func(issuerDN []byte) (*x509.CertificateT, bool)

// VerifyChain checks chain (raw DER, leaf first) for host at now, in
// Unix seconds, with trust anchored in findRoot. A now of 0 means the
// clock is not set, and fails.
func VerifyChain(chain [][]byte, host string, now int64, findRoot RootFinderT) error {
	parsed, err := parseChain(chain)
	if err != nil {
		return err
	}

	// Checked before any signature work, as a valid certificate for another
	// domain is the likeliest thing an attacker has.
	if !parsed[0].MatchesHost(host) {
		return errors.New("the certificate is not valid for this host")
	}

	return verifyChainTrust(parsed, now, findRoot)
}

// VerifyClientChain is VerifyChain without the hostname check.
func VerifyClientChain(chain [][]byte, now int64, findRoot RootFinderT) error {
	parsed, err := parseChain(chain)
	if err != nil {
		return err
	}
	return verifyChainTrust(parsed, now, findRoot)
}

// parseChain parses the certificates in chain.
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

// verifyChainTrust checks dates and walks the chain to a trust anchor.
func verifyChainTrust(parsed []*x509.CertificateT, now int64, findRoot RootFinderT) error {
	// Without a clock, an expired certificate would be accepted.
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

	// Anchor as early as possible: if the root store knows this
	// certificate's issuer, check against that root and ignore whatever
	// else was sent.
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
			// Not anchorable here, so the next certificate has to be the
			// issuer.
			if len(parsed) <= i+1 {
				return errors.New("the certificate chain does not lead to a known root")
			}
			if !x509.IssuedBy(c, parsed[i+1]) {
				return errors.New("the certificate chain is not in order")
			}
			continue
		}

		// The root must be usable and must actually have signed this
		// certificate; a matching name proves nothing.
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

// caUsable checks that c may sign the certificate depthBelow links
// below it.
func caUsable(c *x509.CertificateT, depthBelow int) error {
	// RFC 5280 section 4.2.1.9. Without this check, anyone with a valid
	// certificate for any domain could issue them for every other domain.
	if !c.HasBasicConstraints || !c.IsCA {
		return errors.New("a certificate in the chain is used as a CA but is not one")
	}

	// keyUsage, when present, must allow certificate signing.
	if c.HasKeyUsage && c.KeyUsage&x509.KeyUsageKeyCertSign == 0 {
		return errors.New("a CA in the chain is not permitted to sign certificates")
	}

	// pathLenConstraint counts the non-self-issued CAs that may follow.
	if c.HasPathLen && c.PathLen+1 < uint32(depthBelow) {
		return errors.New("chain is longer than a CA's pathLenConstraint allows")
	}

	return nil
}

// signatureOK checks child's signature against parent's key.
func signatureOK(child, parent *x509.CertificateT) error {
	var hash []byte
	switch child.SigAlg {
	case x509.SigECDSASHA384:
		h := sha384.Sum384(child.TBS)
		hash = h[:]
	case x509.SigEd25519:
		// Signs TBS itself, not a hash of it.
	default:
		h := sha256.Sum256(child.TBS)
		hash = h[:]
	}

	switch child.SigAlg {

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

	case x509.SigEd25519:
		if parent.KeyAlg != x509.KeyEd25519 || len(parent.ECPoint) != 32 {
			return errors.New("certificate signed with Ed25519 but issuer key is not Ed25519")
		}
		if len(child.Signature) != 64 || !ed25519.Verify(parent.ECPoint, child.TBS, child.Signature) {
			return errors.New("a signature in the chain is invalid")
		}
		return nil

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
	// Ignoring trailing bytes invites signature malleability.
	if !x509.Done(body) {
		return nil, nil, errors.New("trailing bytes after ECDSA signature")
	}
	return r, s, nil
}
