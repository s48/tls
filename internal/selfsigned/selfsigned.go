// Package selfsigned generates self-signed Ed25519 identities, for
// tests.
package selfsigned

import (
	"crypto/rand"

	"github.com/s48/tls/crypto/ed25519"
	"github.com/s48/tls/internal/x509"
)

// IdentityT is a self-signed certificate and the private key behind
// it.
type IdentityT struct {
	CertDER []byte
	Seed    [32]byte
	Pub     [32]byte
}

// Certificates are valid from now-clockSkew to now+validFor-clockSkew.
const (
	clockSkew = 86400
	validFor  = 5 * 365 * 86400
)

// Generate creates an identity for host. now is Unix seconds.
// Randomness, from crypto/rand, is the one permitted use of crypto/* in
// production code.
func Generate(host string, now int64) (*IdentityT, error) {
	var seed [32]byte
	_, err := rand.Read(seed[:])
	if err != nil {
		return nil, err
	}
	pub := ed25519.PublicKey(seed)

	serial := make([]byte, 8)
	_, err = rand.Read(serial)
	if err != nil {
		return nil, err
	}

	certDER, err := x509.BuildSelfSignedEd25519(host, pub, seed, serial, now-clockSkew, now+validFor-clockSkew)
	if err != nil {
		return nil, err
	}

	return &IdentityT{CertDER: certDER, Seed: seed, Pub: pub}, nil
}
