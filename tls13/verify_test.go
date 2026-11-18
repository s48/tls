package tls13

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"tls13/internal/selfsigned"
	"tls13/internal/x509"
)

// load reads one DER certificate from testdata/chain/<name>.der — the
// real OpenSSL-issued corpus from zeitlos's tests/chain/, copied
// byte-for-byte, not regenerated.
func load(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "chain", name+".der"))
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	return data
}

// pickNow mirrors test_verify.c's pick_now: 30 days after the leaf's
// notBefore, so the suite doesn't go stale on a fixed calendar date.
func pickNow(t *testing.T, leaf []byte) int64 {
	t.Helper()
	c, err := x509.Parse(leaf)
	if err != nil {
		t.Fatalf("parse leaf for NOW: %v", err)
	}
	return c.NotBefore + 30*86400
}

// rootStore builds a RootFinder over a fixed set of root DER blobs,
// matching on encoded Subject DN byte-for-byte, exactly as
// verify_root_fn does in the C.
func rootStore(roots ...[]byte) RootFinder {
	parsed := make([]*x509.Certificate, 0, len(roots))
	for _, r := range roots {
		c, err := x509.Parse(r)
		if err != nil {
			continue
		}
		parsed = append(parsed, c)
	}
	return func(issuerDN []byte) (*x509.Certificate, bool) {
		for _, c := range parsed {
			if string(c.Subject) == string(issuerDN) {
				return c, true
			}
		}
		return nil, false
	}
}

func noRoots(issuerDN []byte) (*x509.Certificate, bool) { return nil, false }

func TestValidChains(t *testing.T) {
	leafr, interr, rootr := load(t, "leafr"), load(t, "interr"), load(t, "rootr")
	leafe, roote := load(t, "leafe"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	if err := VerifyChain([][]byte{leafr, interr}, "example.test", now, roots); err != nil {
		t.Errorf("RSA chain should verify: %v", err)
	}
	if err := VerifyChain([][]byte{leafr, interr}, "www.example.test", now, roots); err != nil {
		t.Errorf("wildcard SAN should match one label: %v", err)
	}
	if err := VerifyChain([][]byte{leafe}, "ec.example.test", now, roots); err != nil {
		t.Errorf("ECDSA chain should verify: %v", err)
	}
}

func TestRejectsWrongHost(t *testing.T) {
	leafr, interr := load(t, "leafr"), load(t, "interr")
	rootr, roote := load(t, "rootr"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	if err := VerifyChain([][]byte{leafr, interr}, "attacker.test", now, roots); err == nil {
		t.Error("accepted a certificate for a different host")
	}
	if err := VerifyChain([][]byte{leafr, interr}, "a.b.example.test", now, roots); err == nil {
		t.Error("wildcard matched two labels")
	}
}

func TestRejectsUnknownRoot(t *testing.T) {
	leafr, interr := load(t, "leafr"), load(t, "interr")
	now := pickNow(t, leafr)

	if err := VerifyChain([][]byte{leafr, interr}, "example.test", now, noRoots); err == nil {
		t.Error("accepted a chain with no known root")
	}
}

func TestRejectsSelfSignedRootFromServer(t *testing.T) {
	leafr, interr, rootr := load(t, "leafr"), load(t, "interr"), load(t, "rootr")
	now := pickNow(t, leafr)

	// The simplest forged chain there is: the server supplies its
	// own self-signed root, and nothing locally trusts it.
	if err := VerifyChain([][]byte{leafr, interr, rootr}, "example.test", now, noRoots); err == nil {
		t.Error("accepted a self-signed root supplied by the server")
	}
}

func TestRejectsNonCAIssuer(t *testing.T) {
	under, notca, rootr, roote := load(t, "under"), load(t, "notca"), load(t, "rootr"), load(t, "roote")
	now := pickNow(t, under)
	roots := rootStore(rootr, roote)

	// If this is accepted, anyone holding any valid certificate can
	// issue certificates for every domain on the internet.
	if err := VerifyChain([][]byte{under, notca}, "under.test", now, roots); err == nil {
		t.Error("accepted a non-CA certificate used as an issuer")
	}
}

func TestRejectsTamperedCertificate(t *testing.T) {
	leafr, interr := load(t, "leafr"), load(t, "interr")
	rootr, roote := load(t, "rootr"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	tampered := append([]byte(nil), leafr...)
	tampered[60] ^= 0x01 // flip a byte inside tbsCertificate; signature untouched
	if err := VerifyChain([][]byte{tampered, interr}, "example.test", now, roots); err == nil {
		t.Error("accepted a tampered certificate")
	}
}

func TestRejectsExpired(t *testing.T) {
	leafr, interr, exp := load(t, "leafr"), load(t, "interr"), load(t, "exp")
	rootr, roote := load(t, "rootr"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	if err := VerifyChain([][]byte{exp, interr}, "old.test", now, roots); err == nil {
		t.Error("accepted an expired certificate")
	}
}

func TestRejectsNoClock(t *testing.T) {
	leafr, rootr, roote := load(t, "leafr"), load(t, "rootr"), load(t, "roote")
	roots := rootStore(rootr, roote)

	if err := VerifyChain([][]byte{leafr}, "example.test", 0, roots); err == nil {
		t.Error("accepted a chain with no clock set")
	}
}

func TestRejectsStructural(t *testing.T) {
	leafr, interr := load(t, "leafr"), load(t, "interr")
	rootr, roote := load(t, "rootr"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	if err := VerifyChain(nil, "example.test", now, roots); err == nil {
		t.Error("accepted an empty chain")
	}

	// Chain in the wrong order.
	if err := VerifyChain([][]byte{interr, leafr}, "example.test", now, roots); err == nil {
		t.Error("accepted a chain in the wrong order")
	}

	// Garbage.
	junk := make([]byte, 64)
	for i := range junk {
		junk[i] = 0xA5
	}
	if err := VerifyChain([][]byte{junk}, "example.test", now, roots); err == nil {
		t.Error("accepted garbage as a certificate")
	}
}

func TestP384Chain(t *testing.T) {
	// The DigiCert "Hybrid ECC SHA384" shape: a P-384 intermediate
	// signing a P-256 leaf with SHA-384, under a P-384 root.
	leaf384, int384, root384 := load(t, "leaf384"), load(t, "int384"), load(t, "root384")
	now := pickNow(t, leaf384)
	roots := rootStore(root384)

	if err := VerifyChain([][]byte{leaf384, int384}, "ecc.example.test", now, roots); err != nil {
		t.Errorf("P-384 intermediate over P-256 leaf should verify: %v", err)
	}
	if err := VerifyChain([][]byte{leaf384, int384}, "attacker.test", now, roots); err == nil {
		t.Error("P-384 chain accepted the wrong host")
	}

	tampered := append([]byte(nil), leaf384...)
	tampered[60] ^= 0x01
	if err := VerifyChain([][]byte{tampered, int384}, "ecc.example.test", now, roots); err == nil {
		t.Error("P-384 chain accepted a tampered certificate")
	}
}

func TestRSASHA384Chain(t *testing.T) {
	leaf, root := load(t, "leaf384r"), load(t, "root384r")
	now := pickNow(t, leaf)
	roots := rootStore(root)

	if err := VerifyChain([][]byte{leaf}, "rsa384.example.test", now, roots); err != nil {
		t.Errorf("RSA/SHA-384 chain should verify: %v", err)
	}
}

func TestAnchorsEarlyWithoutSkippingAChecks(t *testing.T) {
	leaf, inter, root := load(t, "leafr"), load(t, "interr"), load(t, "rootr")
	now := pickNow(t, leaf)
	roots := rootStore(root)

	// Extra certificate after the anchor: the intermediate is issued
	// by a root we hold, so everything beyond it is irrelevant — but
	// the leaf's own signature must still be verified.
	if err := VerifyChain([][]byte{leaf, inter, root}, "example.test", now, roots); err != nil {
		t.Errorf("should anchor early and ignore the trailing certificate: %v", err)
	}

	// Break the leaf, below the anchor point. Anchoring must not let
	// it through.
	tampered := append([]byte(nil), leaf...)
	tampered[60] ^= 0x01
	if err := VerifyChain([][]byte{tampered, inter, root}, "example.test", now, roots); err == nil {
		t.Error("a tampered leaf below the anchor was not caught")
	}
}

// der encodes a single TLV with a short-form length, for building
// synthetic signatures below.
func derTLV(tag byte, body []byte) []byte {
	return append([]byte{tag, byte(len(body))}, body...)
}

// TestSelfSignedEd25519ChainVerifies checks the gap signatureOK had
// until mTLS needed it closed: an Ed25519-signed certificate (the
// only kind this project's own identities ever are) previously hit
// "unknown signature algorithm" here.
func TestSelfSignedEd25519ChainVerifies(t *testing.T) {
	id, err := selfsigned.Generate("ed25519.example.test", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	now := pickNow(t, id.CertDER)
	roots := rootStore(id.CertDER)

	if err := VerifyChain([][]byte{id.CertDER}, "ed25519.example.test", now, roots); err != nil {
		t.Errorf("self-signed Ed25519 chain should verify: %v", err)
	}
}

// TestVerifyClientChainIgnoresHostname confirms VerifyClientChain
// does not check a hostname at all -- unlike VerifyChain, which
// rejects the exact same chain/roots/now for a host the certificate's
// SAN doesn't cover. A client certificate authenticates an identity,
// not a hostname.
func TestVerifyClientChainIgnoresHostname(t *testing.T) {
	id, err := selfsigned.Generate("ed25519.example.test", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	now := pickNow(t, id.CertDER)
	roots := rootStore(id.CertDER)

	if err := VerifyClientChain([][]byte{id.CertDER}, now, roots); err != nil {
		t.Errorf("self-signed Ed25519 client chain should verify: %v", err)
	}

	if err := VerifyChain([][]byte{id.CertDER}, "some-other-host.test", now, roots); err == nil {
		t.Error("VerifyChain should reject a hostname the certificate doesn't cover")
	}
}

// TestVerifyClientChainRejectsUnknownRoot confirms VerifyClientChain
// still does real trust-chain verification -- dropping the hostname
// check isn't dropping the rest of it too.
func TestVerifyClientChainRejectsUnknownRoot(t *testing.T) {
	id, err := selfsigned.Generate("ed25519.example.test", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	now := pickNow(t, id.CertDER)

	if err := VerifyClientChain([][]byte{id.CertDER}, now, noRoots); err == nil {
		t.Error("VerifyClientChain accepted a chain with no known root")
	}
}

func TestEcdsaSplitAcceptsWellFormed(t *testing.T) {
	leaf := load(t, "leafe")
	c, err := x509.Parse(leaf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, _, err := ecdsaSplit(c.Signature); err != nil {
		t.Errorf("ecdsaSplit rejected a real signature: %v", err)
	}
}

func TestEcdsaSplitRejectsTrailingBytes(t *testing.T) {
	// SEQUENCE { INTEGER 1, INTEGER 2, INTEGER 3 } — a third element
	// after r and s, inside the SEQUENCE body. This is exactly the
	// malleability-relevant case: the C's ecdsa_split checks that
	// nothing follows the two INTEGERs within the SEQUENCE.
	one := derTLV(0x02, []byte{1})
	two := derTLV(0x02, []byte{2})
	three := derTLV(0x02, []byte{3})
	body := append(append(append([]byte{}, one...), two...), three...)
	sig := derTLV(0x30, body)

	if _, _, err := ecdsaSplit(sig); err == nil {
		t.Error("ecdsaSplit accepted a third element after r and s")
	}
}
