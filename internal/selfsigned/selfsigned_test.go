package selfsigned

import (
	"bytes"
	"testing"
	"time"

	"github.com/s48/tls/crypto/ed25519"
	"github.com/s48/tls/internal/x509"
)

func TestGenerate(t *testing.T) {
	now := time.Now().Unix()
	id, err := Generate("localhost", now)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	wantPub := ed25519.PublicKey(id.Seed)
	if id.Pub != wantPub {
		t.Errorf("IdentityT.Pub = %x, want ed25519.PublicKey(Seed) = %x", id.Pub, wantPub)
	}

	c, err := x509.Parse(id.CertDER)
	if err != nil {
		t.Fatalf("Parse(CertDER): %v", err)
	}
	if c.KeyAlg != x509.KeyEd25519 {
		t.Errorf("KeyAlg = %v, want KeyEd25519", c.KeyAlg)
	}
	if !bytes.Equal(c.ECPoint, id.Pub[:]) {
		t.Errorf("ECPoint = %x, want %x", c.ECPoint, id.Pub)
	}
	if c.SigAlg != x509.SigEd25519 {
		t.Errorf("SigAlg = %v, want SigEd25519", c.SigAlg)
	}
	if !c.HasBasicConstraints || !c.IsCA {
		t.Error("generated identity's certificate is not marked as a CA")
	}
	if !c.MatchesHost("localhost") {
		t.Error("generated identity's certificate does not match its own host")
	}
	if !c.ValidAt(now) {
		t.Error("generated identity's certificate is not valid at generation time")
	}
}
