package tls13_test

// End-to-end tests against a real crypto/tls TLS 1.3 server -- the
// one place stdlib crypto/tls is used in this repository, exactly as
// the approved plan allows, to exercise this package's handshake and
// record layer against an independent implementation rather than only
// against itself.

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

	ix509 "tls13/internal/x509"
	ourtls "tls13/tls13"
)

// newSelfSignedServer builds a self-signed, CA:true ECDSA P-256
// certificate for "localhost" and a *tls.Config offering only what
// this client supports (TLS_CHACHA20_POLY1305_SHA256 / x25519), plus
// this package's own parse of the certificate (a findRoot callback
// needs to hand a *ix509.CertificateT back to chainverify).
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
	}

	parsed, err := ix509.Parse(der)
	if err != nil {
		t.Fatalf("our own x509.Parse of the generated cert: %v", err)
	}

	return cfg, parsed
}

// trustingRootFinder recognizes exactly leaf as a root (it is
// self-signed, so its Issuer equals its own Subject).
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

// serverEcho runs one TLS 1.3 server connection: handshake, read one
// message, write "echo:"+message, then close.
func serverEcho(t *testing.T, raw net.Conn, cfg *tls.Config) {
	t.Helper()
	sc := tls.Server(raw, cfg)
	defer sc.Close()
	err := sc.Handshake()
	if err != nil {
		t.Logf("server handshake: %v", err)
		return
	}
	buf := make([]byte, 4096)
	sc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := sc.Read(buf)
	if err != nil && err != io.EOF {
		t.Logf("server read: %v", err)
		return
	}
	if 0 < n {
		sc.Write(append([]byte("echo:"), buf[:n]...))
	}
}

// listenAndServe starts a one-shot TLS server on an ephemeral
// localhost port and returns a function to connect a plain TCP
// client to it, plus a WaitGroup the caller should Wait on once done.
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

// pumpClient reads from raw in chunkSize-sized pieces (0 means a
// generous default) and feeds each piece to c, until c establishes,
// fails, or closes, or a read fails (e.g. on timeout or EOF).
func pumpClient(c *ourtls.ClientConnT, raw net.Conn, chunkSize int) {
	pumpUntil(c, raw, chunkSize, func() bool {
		return c.Established() || c.Failed() || c.Closed()
	})
}

// pumpUntil is pumpClient's general form: it keeps reading/feeding
// until done reports true or a read fails.
func pumpUntil(c *ourtls.ClientConnT, raw net.Conn, chunkSize int, done func() bool) {
	size := chunkSize
	if size <= 0 {
		size = 4096
	}
	buf := make([]byte, size)
	for !done() {
		raw.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := raw.Read(buf)
		if 0 < n {
			c.Feed(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// dialClient dials addr and wraps the connection in a tls13.ClientConnT
// whose send callback writes to that socket and whose data callback
// appends to received.
func dialClient(t *testing.T, addr, host string) (c *ourtls.ClientConnT, raw net.Conn, received *bytes.Buffer) {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { raw.Close() })

	received = &bytes.Buffer{}
	c = ourtls.New(host, func(d []byte) {
		raw.Write(d)
	}, func(d []byte) {
		received.Write(d)
	})
	return c, raw, received
}

// TestHandshakeAndEcho runs a full handshake, a Write, and checks the
// server's echo arrives through the data callback.
func TestHandshakeAndEcho(t *testing.T) {
	cfg, leaf := newSelfSignedServer(t)
	addr, wg := listenAndServe(t, cfg)

	c, raw, received := dialClient(t, addr, "localhost")
	c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))

	err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	pumpClient(c, raw, 0)
	if c.Failed() {
		t.Fatalf("handshake failed: %v", c.Err())
	}
	if !c.Established() {
		t.Fatalf("handshake did not establish")
	}

	err = c.Write([]byte("ping"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	pumpUntil(c, raw, 0, func() bool { return 0 < received.Len() || c.Failed() })
	if c.Failed() {
		t.Fatalf("failed waiting for echo: %v", c.Err())
	}

	got := received.String()
	if got != "echo:ping" {
		t.Fatalf("got %q, want %q", got, "echo:ping")
	}

	wg.Wait()
}

// TestHandshakeSmallChunks repeats the handshake feeding the client
// 1 byte, then 7 bytes, at a time -- exercising record and
// handshake-message reassembly across many small Feed calls.
func TestHandshakeSmallChunks(t *testing.T) {
	for _, chunk := range []int{1, 7} {
		chunk := chunk
		t.Run(stringChunk(chunk), func(t *testing.T) {
			cfg, leaf := newSelfSignedServer(t)
			addr, wg := listenAndServe(t, cfg)

			c, raw, _ := dialClient(t, addr, "localhost")
			c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))

			err := c.Start()
			if err != nil {
				t.Fatalf("Start: %v", err)
			}

			pumpClient(c, raw, chunk)
			if c.Failed() {
				t.Fatalf("handshake failed with chunk size %d: %v", chunk, c.Err())
			}
			if !c.Established() {
				t.Fatalf("handshake did not establish with chunk size %d", chunk)
			}

			c.Close()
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

// TestUntrustedRootBlocksApplicationData uses a root store that
// recognizes nothing, so the chain verification run after the
// client's Finished must fail -- confirming the connection never
// reaches a state where Write or inbound application data would be
// accepted.
func TestUntrustedRootBlocksApplicationData(t *testing.T) {
	cfg, _ := newSelfSignedServer(t)
	addr, wg := listenAndServe(t, cfg)

	c, raw, _ := dialClient(t, addr, "localhost")
	c.SetVerify(time.Now().Unix(), noRootFinder)

	err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	pumpClient(c, raw, 0)

	if !c.Failed() {
		t.Fatalf("expected the connection to fail on an untrusted root, got established=%v closed=%v",
			c.Established(), c.Closed())
	}
	err = c.Write([]byte("should not be allowed"))
	if err == nil {
		t.Fatalf("Write succeeded on a connection with an unverified chain")
	}

	wg.Wait()
}

// TestPinMode checks both outcomes of SetPin: a PinFuncT that accepts
// is allowed to establish; one that rejects fails the connection.
func TestPinMode(t *testing.T) {
	cfg, _ := newSelfSignedServer(t)

	run := func(t *testing.T, pin ourtls.PinFuncT, wantEstablished bool) {
		addr, wg := listenAndServe(t, cfg)
		c, raw, _ := dialClient(t, addr, "localhost")
		c.SetPin(pin)

		err := c.Start()
		if err != nil {
			t.Fatalf("Start: %v", err)
		}

		pumpClient(c, raw, 0)

		if wantEstablished {
			if c.Failed() {
				t.Fatalf("expected success, got failure: %v", c.Err())
			}
			if !c.Established() {
				t.Fatalf("expected established, got neither established nor failed")
			}
			c.Close()
		} else {
			if !c.Failed() {
				t.Fatalf("expected failure, got established=%v", c.Established())
			}
		}
		wg.Wait()
	}

	t.Run("accepting pin", func(t *testing.T) {
		accept := func(host string, spki [32]byte) (bool, string) {
			if host != "localhost" {
				return false, "wrong host"
			}
			return true, ""
		}
		run(t, accept, true)
	})

	t.Run("rejecting pin", func(t *testing.T) {
		reject := func(host string, spki [32]byte) (bool, string) {
			return false, "pin does not match"
		}
		run(t, reject, false)
	})
}

// TestStartRefusesWithoutAuthConfigured checks Start's guard: neither
// SetVerify nor SetPin configured, or both, must refuse before
// sending anything.
func TestStartRefusesWithoutAuthConfigured(t *testing.T) {
	c := ourtls.New("localhost", func(d []byte) {
		t.Fatalf("must not send anything: %v", d)
	}, func(d []byte) {})

	err := c.Start()
	if err == nil {
		t.Fatalf("expected Start to refuse with neither SetVerify nor SetPin configured")
	}

	c2 := ourtls.New("localhost", func(d []byte) {
		t.Fatalf("must not send anything: %v", d)
	}, func(d []byte) {})
	c2.SetVerify(time.Now().Unix(), noRootFinder)
	c2.SetPin(func(host string, spki [32]byte) (bool, string) { return true, "" })

	err = c2.Start()
	if err == nil {
		t.Fatalf("expected Start to refuse with both SetVerify and SetPin configured")
	}
}
