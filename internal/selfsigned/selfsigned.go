// Package selfsigned generates a fresh self-signed Ed25519 TLS
// server identity at startup, so the tls13 server never needs to
// load a certificate or private key from disk.
package selfsigned

import (
	"crypto/rand"

	"tls13/crypto/ed25519"
	"tls13/internal/x509"
)

// IdentityT is a self-signed certificate and the private key behind
// it.
type IdentityT struct {
	CertDER []byte
	Seed    [32]byte
	Pub     [32]byte
}

// validFor is how long a generated certificate is valid: now-skew to
// now+validFor-skew, where skew tolerates a small amount of clock
// disagreement between this process and whatever verifies it.
const (
	clockSkew = 86400
	validFor  = 5 * 365 * 86400
)

// Generate creates a fresh self-signed Ed25519 server identity for
// host. now is Unix seconds. The only randomness this package needs
// -- the Ed25519 seed and the certificate's serial number -- comes
// from crypto/rand, the one sanctioned use of crypto/* in production
// code in this repo (randomness, not an algorithm).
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
