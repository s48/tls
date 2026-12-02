package tls13_test

// Tests of the server against a crypto/tls client.

import (
	"bytes"
	stded25519 "crypto/ed25519"
	"crypto/tls"
	stdx509 "crypto/x509"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/s48/tls/internal/selfsigned"
	ix509 "github.com/s48/tls/internal/x509"
)

// TestServerAgainstStdlibClient checks the negotiated parameters and
// exchanges data in both directions.
func TestServerAgainstStdlibClient(t *testing.T) {
	id, err := selfsigned.Generate("localhost", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	cert, err := stdx509.ParseCertificate(id.CertDER)
	if err != nil {
		t.Fatalf("stdlib ParseCertificate: %v", err)
	}
	pool := stdx509.NewCertPool()
	pool.AddCert(cert)

	clientID, err := selfsigned.Generate("stdlib-client", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate (client): %v", err)
	}
	clientLeaf, err := ix509.Parse(clientID.CertDER)
	if err != nil {
		t.Fatalf("x509.Parse of generated client cert: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		serveEchoOnce(t, raw, [][]byte{id.CertDER}, id.Seed, 0, func(issuerDN []byte) (*ix509.CertificateT, bool) {
			if bytes.Equal(issuerDN, clientLeaf.Issuer) {
				return clientLeaf, true
			}
			return nil, false
		})
	}()

	// The server only accepts one suite and one group, so there is no need
	// to restrict the client.
	cfg := &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{clientID.CertDER},
			PrivateKey:  stded25519.NewKeyFromSeed(clientID.Seed[:]),
		}},
	}

	conn, err := tls.Dial("tcp", ln.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("stdlib tls.Dial: %v", err)
	}
	defer conn.Close()

	cs := conn.ConnectionState()
	if cs.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated version = %#x, want TLS 1.3 (%#x)", cs.Version, tls.VersionTLS13)
	}
	if cs.CipherSuite != tls.TLS_CHACHA20_POLY1305_SHA256 {
		t.Fatalf("negotiated cipher suite = %#x, want TLS_CHACHA20_POLY1305_SHA256 (%#x)",
			cs.CipherSuite, tls.TLS_CHACHA20_POLY1305_SHA256)
	}

	_, err = conn.Write([]byte("ping"))
	if err != nil {
		t.Fatalf("client write: %v", err)
	}

	// Shorter deadlines have failed under go test -race.
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	got := string(buf[:n])
	if got != "echo:ping" {
		t.Fatalf("got %q, want %q", got, "echo:ping")
	}

	wg.Wait()
}
