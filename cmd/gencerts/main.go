// Command gencerts creates the PKI in certs/ that cmd/tlsclient and
// cmd/tlsserver use: two self-signed CAs, and a leaf signed by each.
//
//	ca-server.{pem,key}  signs server.pem
//	ca-client.{pem,key}  signs client.pem
//	server.{pem,key}     tlsserver's identity ("localhost")
//	client.{pem,key}     tlsclient's identity ("tlsclient")
//
// Each side has its own certificate and key, and the CA certificate
// that verifies the other side:
//
//	tlsserver -cert certs/server.pem -key certs/server.key -ca certs/ca-client.pem
//	tlsclient -cert certs/client.pem -key certs/client.key -ca certs/ca-server.pem <host>
//
// Certificates are valid for 5 years. See internal/pemfile for the
// formats. Run it from the repo root; it overwrites every file, and
// files from different runs do not work together.
package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"time"

	"github.com/s48/tls/crypto/ed25519"
	"github.com/s48/tls/internal/pemfile"
	"github.com/s48/tls/internal/x509"
)

const outDir = "certs"

// As in internal/selfsigned.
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

// generateCA creates a self-signed CA certificate named cn.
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

// generateLeaf creates an end-entity certificate named cn, signed with
// issuerSeed. issuerSubject is the CA's encoded Subject.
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
