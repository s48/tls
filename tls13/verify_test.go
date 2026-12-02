package tls13

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/s48/tls/internal/selfsigned"
	"github.com/s48/tls/internal/x509"
)

// load reads one certificate, made with OpenSSL, from testdata/chain.
func load(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "chain", name+".der"))
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	return data
}

// pickNow returns a time 30 days after the leaf's notBefore.
func pickNow(t *testing.T, leaf []byte) int64 {
	t.Helper()
	c, err := x509.Parse(leaf)
	if err != nil {
		t.Fatalf("parse leaf for NOW: %v", err)
	}
	return c.NotBefore + 30*86400
}

// rootStore makes a RootFinderT from DER certificates.
func rootStore(roots ...[]byte) RootFinderT {
	parsed := make([]*x509.CertificateT, 0, len(roots))
	for _, r := range roots {
		c, err := x509.Parse(r)
		if err != nil {
			continue
		}
		parsed = append(parsed, c)
	}
	return func(issuerDN []byte) (*x509.CertificateT, bool) {
		for _, c := range parsed {
			if string(c.Subject) == string(issuerDN) {
				return c, true
			}
		}
		return nil, false
	}
}

func noRoots(issuerDN []byte) (*x509.CertificateT, bool) { return nil, false }

func TestValidChains(t *testing.T) {
	leafr, interr, rootr := load(t, "leafr"), load(t, "interr"), load(t, "rootr")
	leafe, roote := load(t, "leafe"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	err := VerifyChain([][]byte{leafr, interr}, "example.test", now, roots)
	if err != nil {
		t.Errorf("ECDSA chain with an intermediate should verify: %v", err)
	}
	err = VerifyChain([][]byte{leafr, interr}, "www.example.test", now, roots)
	if err != nil {
		t.Errorf("wildcard SAN should match one label: %v", err)
	}
	err = VerifyChain([][]byte{leafe}, "ec.example.test", now, roots)
	if err != nil {
		t.Errorf("ECDSA chain should verify: %v", err)
	}
}

func TestRejectsWrongHost(t *testing.T) {
	leafr, interr := load(t, "leafr"), load(t, "interr")
	rootr, roote := load(t, "rootr"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	err := VerifyChain([][]byte{leafr, interr}, "attacker.test", now, roots)
	if err == nil {
		t.Error("accepted a certificate for a different host")
	}
	err = VerifyChain([][]byte{leafr, interr}, "a.b.example.test", now, roots)
	if err == nil {
		t.Error("wildcard matched two labels")
	}
}

func TestRejectsUnknownRoot(t *testing.T) {
	leafr, interr := load(t, "leafr"), load(t, "interr")
	now := pickNow(t, leafr)

	err := VerifyChain([][]byte{leafr, interr}, "example.test", now, noRoots)
	if err == nil {
		t.Error("accepted a chain with no known root")
	}
}

func TestRejectsSelfSignedRootFromServer(t *testing.T) {
	leafr, interr, rootr := load(t, "leafr"), load(t, "interr"), load(t, "rootr")
	now := pickNow(t, leafr)

	// The server supplies its own root, which nothing here trusts.
	err := VerifyChain([][]byte{leafr, interr, rootr}, "example.test", now, noRoots)
	if err == nil {
		t.Error("accepted a self-signed root supplied by the server")
	}
}

func TestRejectsNonCAIssuer(t *testing.T) {
	under, notca, rootr, roote := load(t, "under"), load(t, "notca"), load(t, "rootr"), load(t, "roote")
	now := pickNow(t, under)
	roots := rootStore(rootr, roote)

	// An end-entity certificate must not act as a CA.
	err := VerifyChain([][]byte{under, notca}, "under.test", now, roots)
	if err == nil {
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
	err := VerifyChain([][]byte{tampered, interr}, "example.test", now, roots)
	if err == nil {
		t.Error("accepted a tampered certificate")
	}
}

func TestRejectsExpired(t *testing.T) {
	leafr, interr, exp := load(t, "leafr"), load(t, "interr"), load(t, "exp")
	rootr, roote := load(t, "rootr"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	err := VerifyChain([][]byte{exp, interr}, "old.test", now, roots)
	if err == nil {
		t.Error("accepted an expired certificate")
	}
}

func TestRejectsNoClock(t *testing.T) {
	leafr, rootr, roote := load(t, "leafr"), load(t, "rootr"), load(t, "roote")
	roots := rootStore(rootr, roote)

	err := VerifyChain([][]byte{leafr}, "example.test", 0, roots)
	if err == nil {
		t.Error("accepted a chain with no clock set")
	}
}

func TestRejectsStructural(t *testing.T) {
	leafr, interr := load(t, "leafr"), load(t, "interr")
	rootr, roote := load(t, "rootr"), load(t, "roote")
	now := pickNow(t, leafr)
	roots := rootStore(rootr, roote)

	err := VerifyChain(nil, "example.test", now, roots)
	if err == nil {
		t.Error("accepted an empty chain")
	}

	// Chain in the wrong order.
	err = VerifyChain([][]byte{interr, leafr}, "example.test", now, roots)
	if err == nil {
		t.Error("accepted a chain in the wrong order")
	}

	// Garbage.
	junk := make([]byte, 64)
	for i := range junk {
		junk[i] = 0xA5
	}
	err = VerifyChain([][]byte{junk}, "example.test", now, roots)
	if err == nil {
		t.Error("accepted garbage as a certificate")
	}
}

func TestP384Chain(t *testing.T) {
	// A P-384 intermediate signing a P-256 leaf with SHA-384, as DigiCert
	// does.
	leaf384, int384, root384 := load(t, "leaf384"), load(t, "int384"), load(t, "root384")
	now := pickNow(t, leaf384)
	roots := rootStore(root384)

	err := VerifyChain([][]byte{leaf384, int384}, "ecc.example.test", now, roots)
	if err != nil {
		t.Errorf("P-384 intermediate over P-256 leaf should verify: %v", err)
	}
	err = VerifyChain([][]byte{leaf384, int384}, "attacker.test", now, roots)
	if err == nil {
		t.Error("P-384 chain accepted the wrong host")
	}

	tampered := append([]byte(nil), leaf384...)
	tampered[60] ^= 0x01
	err = VerifyChain([][]byte{tampered, int384}, "ecc.example.test", now, roots)
	if err == nil {
		t.Error("P-384 chain accepted a tampered certificate")
	}
}

func TestAnchorsEarlyWithoutSkippingAChecks(t *testing.T) {
	leaf, inter, root := load(t, "leafr"), load(t, "interr"), load(t, "rootr")
	now := pickNow(t, leaf)
	roots := rootStore(root)

	// The intermediate's issuer is a trusted root, so what follows it is
	// ignored, but the leaf must still be verified.
	err := VerifyChain([][]byte{leaf, inter, root}, "example.test", now, roots)
	if err != nil {
		t.Errorf("should anchor early and ignore the trailing certificate: %v", err)
	}

	// Break the leaf, which is below the anchor.
	tampered := append([]byte(nil), leaf...)
	tampered[60] ^= 0x01
	err = VerifyChain([][]byte{tampered, inter, root}, "example.test", now, roots)
	if err == nil {
		t.Error("a tampered leaf below the anchor was not caught")
	}
}

// derTLV encodes a TLV with a short-form length.
func derTLV(tag byte, body []byte) []byte {
	return append([]byte{tag, byte(len(body))}, body...)
}

// TestSelfSignedEd25519ChainVerifies checks an Ed25519-signed chain.
func TestSelfSignedEd25519ChainVerifies(t *testing.T) {
	id, err := selfsigned.Generate("ed25519.example.test", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	now := pickNow(t, id.CertDER)
	roots := rootStore(id.CertDER)

	err = VerifyChain([][]byte{id.CertDER}, "ed25519.example.test", now, roots)
	if err != nil {
		t.Errorf("self-signed Ed25519 chain should verify: %v", err)
	}
}

// VerifyClientChain accepts a chain that VerifyChain rejects for its
// hostname.
func TestVerifyClientChainIgnoresHostname(t *testing.T) {
	id, err := selfsigned.Generate("ed25519.example.test", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	now := pickNow(t, id.CertDER)
	roots := rootStore(id.CertDER)

	err = VerifyClientChain([][]byte{id.CertDER}, now, roots)
	if err != nil {
		t.Errorf("self-signed Ed25519 client chain should verify: %v", err)
	}

	err = VerifyChain([][]byte{id.CertDER}, "some-other-host.test", now, roots)
	if err == nil {
		t.Error("VerifyChain should reject a hostname the certificate doesn't cover")
	}
}

// VerifyClientChain still checks trust.
func TestVerifyClientChainRejectsUnknownRoot(t *testing.T) {
	id, err := selfsigned.Generate("ed25519.example.test", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	now := pickNow(t, id.CertDER)

	err = VerifyClientChain([][]byte{id.CertDER}, now, noRoots)
	if err == nil {
		t.Error("VerifyClientChain accepted a chain with no known root")
	}
}

func TestEcdsaSplitAcceptsWellFormed(t *testing.T) {
	leaf := load(t, "leafe")
	c, err := x509.Parse(leaf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	_, _, err = ecdsaSplit(c.Signature)
	if err != nil {
		t.Errorf("ecdsaSplit rejected a real signature: %v", err)
	}
}

func TestEcdsaSplitRejectsTrailingBytes(t *testing.T) {
	// SEQUENCE { INTEGER 1, INTEGER 2, INTEGER 3 }
	one := derTLV(0x02, []byte{1})
	two := derTLV(0x02, []byte{2})
	three := derTLV(0x02, []byte{3})
	body := append(append(append([]byte{}, one...), two...), three...)
	sig := derTLV(0x30, body)

	_, _, err := ecdsaSplit(sig)
	if err == nil {
		t.Error("ecdsaSplit accepted a third element after r and s")
	}
}
