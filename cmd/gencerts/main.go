// Command gencerts creates the small PKI this repo's demo apps
// (cmd/tlsclient, cmd/tlsserver) use to verify each other via a CA
// chain instead of TOFU pinning: two independent self-signed CAs,
// and one leaf certificate signed by each --
//
//	ca-server.{pem,key}  self-signed CA; signs server.pem
//	ca-client.{pem,key}  self-signed CA; signs client.pem
//	server.{pem,key}     cmd/tlsserver's own identity ("localhost")
//	client.{pem,key}     cmd/tlsclient's own identity ("tlsclient"),
//	                     presented only if given -cert/-key
//
// Each side holds its own certificate and key, and the CA that
// verifies the OTHER side's certificate -- never its own CA's
// private key, which exists only here, at generation time:
//
//	tlsserver -cert certs/server.pem -key certs/server.key \
//	          -ca certs/ca-client.pem   (verifies the client's cert; enables mTLS)
//	tlsclient -ca certs/ca-server.pem \  (verifies the server's cert)
//	          -cert certs/client.pem -key certs/client.key
//
// A certificate is a PEM CERTIFICATE block; a key is its Ed25519
// seed, 32 raw bytes, no wrapping -- see internal/pemfile. Every
// certificate is built the same way internal/selfsigned builds its
// own in-memory identity (BuildSelfSignedEd25519 for the two CAs,
// which are self-signed by definition; BuildSignedEd25519 for the two
// leaves, signed by the matching CA instead of by themselves), with
// serials and keys from crypto/rand and a 5-year validity period from
// the system clock at the time this command is run.
//
// Run `go run ./cmd/gencerts` from the repo root to (re)create the
// certs/ directory. Re-running overwrites every file with a fresh,
// unrelated PKI -- there is no reason to keep an old one once a new
// one exists, and all four files must come from the same run: each
// leaf is signed by its matching CA's private key, generated fresh
// that run, so mixing e.g. one run's server.pem with another run's
// ca-server.pem will not verify.
package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"time"

	"tls13/crypto/ed25519"
	"tls13/internal/pemfile"
	"tls13/internal/x509"
)

const outDir = "certs"

// Matches internal/selfsigned's own constants: now-skew to
// now+validFor-skew, where skew tolerates a small amount of clock
// disagreement between whatever generated these and whatever
// verifies them.
const (
	clockSkew = 86400
	validFor  = 5 * 365 * 86400
)

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "gencerts:", err)
		os.Exit(1)
	}
	fmt.Println("wrote", outDir+"/")
}

func run() error {
	err := os.MkdirAll(outDir, 0755)
	if err != nil {
		return err
	}

	now := time.Now().Unix()

	caServerDER, caServerSeed, err := generateCA("ca-server", now)
	if err != nil {
		return err
	}
	caClientDER, caClientSeed, err := generateCA("ca-client", now)
	if err != nil {
		return err
	}

	caServer, err := x509.Parse(caServerDER)
	if err != nil {
		return err
	}
	caClient, err := x509.Parse(caClientDER)
	if err != nil {
		return err
	}

	serverDER, serverSeed, err := generateLeaf("localhost", caServer.Subject, caServerSeed, now)
	if err != nil {
		return err
	}
	clientDER, clientSeed, err := generateLeaf("tlsclient", caClient.Subject, caClientSeed, now)
	if err != nil {
		return err
	}

	files := []struct {
		name string
		der  []byte
		seed [32]byte
	}{
		{"ca-server", caServerDER, caServerSeed},
		{"ca-client", caClientDER, caClientSeed},
		{"server", serverDER, serverSeed},
		{"client", clientDER, clientSeed},
	}
	for _, f := range files {
		err = pemfile.SaveCert(outDir+"/"+f.name+".pem", f.der)
		if err != nil {
			return err
		}
		err = pemfile.SaveKey(outDir+"/"+f.name+".key", f.seed)
		if err != nil {
			return err
		}
	}
	return nil
}

// generateCA creates a fresh self-signed Ed25519 CA certificate
// (basicConstraints cA: true) named cn.
func generateCA(cn string, now int64) (der []byte, seed [32]byte, err error) {
	_, err = rand.Read(seed[:])
	if err != nil {
		return nil, seed, err
	}
	pub := ed25519.PublicKey(seed)

	serial := make([]byte, 8)
	_, err = rand.Read(serial)
	if err != nil {
		return nil, seed, err
	}

	der, err = x509.BuildSelfSignedEd25519(cn, pub, seed, serial, now-clockSkew, now+validFor-clockSkew)
	return der, seed, err
}

// generateLeaf creates a fresh Ed25519 end-entity certificate named
// cn, signed by issuerSeed with issuerSubject (that CA's own encoded
// Subject) as its Issuer -- not itself a CA.
func generateLeaf(cn string, issuerSubject []byte, issuerSeed [32]byte, now int64) (der []byte, seed [32]byte, err error) {
	_, err = rand.Read(seed[:])
	if err != nil {
		return nil, seed, err
	}
	pub := ed25519.PublicKey(seed)

	serial := make([]byte, 8)
	_, err = rand.Read(serial)
	if err != nil {
		return nil, seed, err
	}

	der, err = x509.BuildSignedEd25519(cn, pub, issuerSubject, issuerSeed, serial, now-clockSkew, now+validFor-clockSkew)
	return der, seed, err
}
