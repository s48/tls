package tls13_test

// End-to-end tests of the client against a crypto/tls server.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	ix509 "github.com/s48/tls/internal/x509"
	ourtls "github.com/s48/tls/tls13"
)

// newSelfSignedServer builds a self-signed ECDSA P-256 CA certificate
// for "localhost", and a config that offers only what this client
// supports.
func newSelfSignedServer(t *testing.T) (cfg *tls.Config, leaf *ix509.CertificateT) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	cfg = &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CipherSuites:     []uint16{tls.TLS_CHACHA20_POLY1305_SHA256},
		CurvePreferences: []tls.CurveID{tls.X25519},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		// mTLS is mandatory. This accepts any client certificate.
		ClientAuth: tls.RequireAnyClientCert,
	}

	parsed, err := ix509.Parse(der)
	if err != nil {
		t.Fatalf("our own x509.Parse of the generated cert: %v", err)
	}

	return cfg, parsed
}

// trustingRootFinder recognizes only leaf, which is self-signed.
func trustingRootFinder(leaf *ix509.CertificateT) func(issuerDN []byte) (*ix509.CertificateT, bool) {
	return func(issuerDN []byte) (*ix509.CertificateT, bool) {
		if bytes.Equal(issuerDN, leaf.Subject) {
			return leaf, true
		}
		return nil, false
	}
}

// noRootFinder recognizes nothing.
func noRootFinder(issuerDN []byte) (*ix509.CertificateT, bool) { return nil, false }

// serverEcho runs one connection: it reads one message and echoes it.
func serverEcho(t *testing.T, raw net.Conn, cfg *tls.Config) {
	t.Helper()
	sc := tls.Server(raw, cfg)
	defer sc.Close()

	// Set before Handshake, so that a client that fails without answering
	// cannot block it.
	sc.SetReadDeadline(time.Now().Add(10 * time.Second))
	err := sc.Handshake()
	if err != nil {
		t.Logf("server handshake: %v", err)
		return
	}
	buf := make([]byte, 4096)
	sc.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := sc.Read(buf)
	if err != nil && err != io.EOF {
		t.Logf("server read: %v", err)
		return
	}
	if 0 < n {
		sc.Write(append([]byte("echo:"), buf[:n]...))
	}
}

// listenAndServe starts a one-shot TLS server on localhost.
func listenAndServe(t *testing.T, cfg *tls.Config) (addr string, wg *sync.WaitGroup) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	wg = &sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		serverEcho(t, conn, cfg)
	}()

	return ln.Addr().String(), wg
}

// pumpClient reads from raw, size chunkSize at a time (0 means a
// default), and passes it to c until the handshake ends or a read
// fails. Application data goes to received, if not nil.
func pumpClient(c *ourtls.ConnT, raw net.Conn, received *bytes.Buffer, chunkSize int) {
	pumpUntil(c, raw, received, chunkSize, func() bool {
		return c.Status() != ourtls.StatusHandshaking
	})
}

// pumpUntil is pumpClient, but until done returns true.
func pumpUntil(c *ourtls.ConnT, raw net.Conn, received *bytes.Buffer, chunkSize int, done func() bool) {
	size := chunkSize
	if size <= 0 {
		size = 4096
	}
	var pending []byte
	buf := make([]byte, size)
	for !done() {
		// Shorter deadlines have failed under go test -race.
		raw.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := raw.Read(buf)
		if 0 < n {
			pending = append(pending, buf[:n]...)
			out, appData, unconsumed, _ := c.ProcessIncoming(pending)
			pending = pending[len(pending)-unconsumed:]
			if 0 < len(out) {
				raw.Write(out)
			}
			if received != nil && 0 < len(appData) {
				received.Write(appData)
			}
		}
		if err != nil {
			return
		}
	}
}

// dialClient dials addr and makes a client for the connection. received
// is for passing to pumpClient or pumpUntil.
func dialClient(t *testing.T, addr, host string, clientCertDER [][]byte, clientSeed [32]byte) (c *ourtls.ConnT, raw net.Conn, received *bytes.Buffer) {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { raw.Close() })

	received = &bytes.Buffer{}
	c = ourtls.New(host)
	c.SetClientCert(clientCertDER, clientSeed)
	return c, raw, received
}

// TestHandshakeAndEcho runs a handshake and one echo.
func TestHandshakeAndEcho(t *testing.T) {
	cfg, leaf := newSelfSignedServer(t)
	addr, wg := listenAndServe(t, cfg)

	clientCertDER, clientSeed, _ := newSelfSignedIdentity(t)
	c, raw, received := dialClient(t, addr, "localhost", clientCertDER, clientSeed)
	c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))

	out, err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	raw.Write(out)

	pumpClient(c, raw, received, 0)
	if c.Failed() {
		t.Fatalf("handshake failed: %v", c.Err())
	}
	if !c.Established() {
		t.Fatalf("handshake did not establish")
	}

	out, err = c.Send([]byte("ping"))
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	raw.Write(out)

	pumpUntil(c, raw, received, 0, func() bool { return 0 < received.Len() || c.Failed() })
	if c.Failed() {
		t.Fatalf("failed waiting for echo: %v", c.Err())
	}

	got := received.String()
	if got != "echo:ping" {
		t.Fatalf("got %q, want %q", got, "echo:ping")
	}

	wg.Wait()
}

// TestHandshakeSmallChunks feeds the client 1 byte, then 7 bytes, at a
// time.
func TestHandshakeSmallChunks(t *testing.T) {
	for _, chunk := range []int{1, 7} {
		chunk := chunk
		t.Run(stringChunk(chunk), func(t *testing.T) {
			cfg, leaf := newSelfSignedServer(t)
			addr, wg := listenAndServe(t, cfg)

			clientCertDER, clientSeed, _ := newSelfSignedIdentity(t)
			c, raw, _ := dialClient(t, addr, "localhost", clientCertDER, clientSeed)
			c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))

			out, err := c.Start()
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			raw.Write(out)

			pumpClient(c, raw, nil, chunk)
			if c.Failed() {
				t.Fatalf("handshake failed with chunk size %d: %v", chunk, c.Err())
			}
			if !c.Established() {
				t.Fatalf("handshake did not establish with chunk size %d", chunk)
			}

			closeOut, _ := c.Close()
			raw.Write(closeOut)
			wg.Wait()
		})
	}
}

func stringChunk(n int) string {
	switch n {
	case 1:
		return "1byte"
	case 7:
		return "7bytes"
	default:
		return "chunk"
	}
}

// TestUntrustedRootBlocksApplicationData checks that the connection is
// unusable if the server's chain is not trusted.
func TestUntrustedRootBlocksApplicationData(t *testing.T) {
	cfg, _ := newSelfSignedServer(t)
	addr, wg := listenAndServe(t, cfg)

	clientCertDER, clientSeed, _ := newSelfSignedIdentity(t)
	c, raw, _ := dialClient(t, addr, "localhost", clientCertDER, clientSeed)
	c.SetVerify(time.Now().Unix(), noRootFinder)

	out, err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	raw.Write(out)

	pumpClient(c, raw, nil, 0)

	if !c.Failed() {
		t.Fatalf("expected the connection to fail on an untrusted root, got established=%v closed=%v",
			c.Established(), c.Closed())
	}
	_, err = c.Send([]byte("should not be allowed"))
	if err == nil {
		t.Fatalf("Send succeeded on a connection with an unverified chain")
	}

	wg.Wait()
}

// Start must refuse unless SetVerify and SetClientCert were called.
func TestStartRefusesWithoutAuthConfigured(t *testing.T) {
	c := ourtls.New("localhost")

	out, err := c.Start()
	if err == nil {
		t.Fatalf("expected Start to refuse without SetVerify configured")
	}
	if 0 < len(out) {
		t.Fatalf("Start returned %d bytes despite refusing", len(out))
	}

	c2 := ourtls.New("localhost")
	c2.SetVerify(time.Now().Unix(), noRootFinder)
	out2, err2 := c2.Start()
	if err2 == nil {
		t.Fatalf("expected Start to refuse without SetClientCert configured")
	}
	if 0 < len(out2) {
		t.Fatalf("Start returned %d bytes despite refusing", len(out2))
	}
}
