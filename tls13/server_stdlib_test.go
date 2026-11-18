package tls13_test

// Tests this repo's new server against Go's stdlib crypto/tls
// client -- the direct mirror of conn_test.go's existing pattern
// (which tests this repo's client against a reference crypto/tls
// server), now reversed. stdlib crypto/tls is used here only, as the
// approved plan allows: a fully independent implementation sharing no
// code or assumptions with this package.

import (
	"bytes"
	stded25519 "crypto/ed25519"
	"crypto/tls"
	stdx509 "crypto/x509"
	"net"
	"sync"
	"testing"
	"time"

	"tls13/internal/selfsigned"
	ix509 "tls13/internal/x509"
	ourtls "tls13/tls13"
)

// TestServerAgainstStdlibClient dials this repo's new server with
// Go's stdlib crypto/tls client, confirms the negotiated version and
// cipher suite are exactly what this server supports, and exchanges
// data in both directions.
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
		serveEchoOnce(t, raw, [][]byte{id.CertDER}, id.Seed, 0, nil)
	}()

	// CipherSuites/CurvePreferences are deliberately left unset: this
	// server's ServerHello only ever offers TLS_CHACHA20_POLY1305_SHA256
	// and x25519, so stdlib's client has nothing else to negotiate to
	// regardless of its own preferences.
	cfg := &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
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

	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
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

// TestServerAgainstStdlibClientMTLS repeats TestServerAgainstStdlibClient
// with mTLS enabled (SetClientVerify), and stdlib's client presenting a
// certificate -- confirming this server's CertificateRequest/client-
// certificate verification interoperates with a fully independent
// implementation PRESENTING the cert, not just this repo's own client
// (which is the only thing exercising the signing side in
// serverconn_test.go's TestMTLSWithClientVerify/TestMTLSWithClientPin).
func TestServerAgainstStdlibClientMTLS(t *testing.T) {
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
		serveEchoOnce(t, raw, [][]byte{id.CertDER}, id.Seed, 0, func(s *ourtls.ServerConnT) {
			s.SetClientVerify(time.Now().Unix(), func(issuerDN []byte) (*ix509.CertificateT, bool) {
				if bytes.Equal(issuerDN, clientLeaf.Issuer) {
					return clientLeaf, true
				}
				return nil, false
			})
		})
	}()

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

	_, err = conn.Write([]byte("ping"))
	if err != nil {
		t.Fatalf("client write: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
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
