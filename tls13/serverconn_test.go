package tls13_test

// Tests of the server against our own client.

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/s48/tls/internal/selfsigned"
	ix509 "github.com/s48/tls/internal/x509"
	ourtls "github.com/s48/tls/tls13"
)

// newSelfSignedIdentity generates an identity for "localhost".
func newSelfSignedIdentity(t *testing.T) (certDER [][]byte, seed [32]byte, leaf *ix509.CertificateT) {
	t.Helper()
	id, err := selfsigned.Generate("localhost", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	leaf, err = ix509.Parse(id.CertDER)
	if err != nil {
		t.Fatalf("x509.Parse of generated cert: %v", err)
	}
	return [][]byte{id.CertDER}, id.Seed, leaf
}

// serveEchoOnce runs a server over raw, reading chunkSize bytes at a
// time (0 means a default): the handshake, then one echo. It returns
// the server's error, if it failed.
func serveEchoOnce(t *testing.T, raw net.Conn, certDER [][]byte, seed [32]byte, chunkSize int, clientFindRoot ourtls.RootFinderT) error {
	t.Helper()

	s := ourtls.NewServer(certDER, seed)
	s.SetClientVerify(time.Now().Unix(), clientFindRoot)

	received := &bytes.Buffer{}
	size := chunkSize
	if size <= 0 {
		size = 4096
	}
	buf := make([]byte, size)
	var pending []byte
	readUntil := func(done func() bool) {
		for !done() {
			raw.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, err := raw.Read(buf)
			if 0 < n {
				pending = append(pending, buf[:n]...)
				out, appData, unconsumed, _ := s.ProcessIncoming(pending)
				pending = pending[len(pending)-unconsumed:]
				if 0 < len(out) {
					raw.Write(out)
				}
				if 0 < len(appData) {
					received.Write(appData)
				}
			}
			if err != nil {
				return
			}
		}
	}

	readUntil(func() bool { return s.Status() != ourtls.StatusHandshaking })
	if s.Failed() {
		t.Logf("server handshake failed: %v", s.Err())
		return s.Err()
	}

	readUntil(func() bool { return 0 < received.Len() || s.Failed() || s.Closed() })
	if s.Failed() {
		return s.Err()
	}
	if 0 < received.Len() {
		out, err := s.Send(append([]byte("echo:"), received.Bytes()...))
		if err != nil {
			return err
		}
		raw.Write(out)
	}
	return nil
}

// listenAndServeOurServer starts serveEchoOnce on localhost. It returns
// the address, a WaitGroup to wait on, and a channel for the server's
// error.
func listenAndServeOurServer(t *testing.T, certDER [][]byte, seed [32]byte, chunkSize int, clientFindRoot ourtls.RootFinderT) (addr string, wg *sync.WaitGroup, serverErr <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	errCh := make(chan error, 1)
	wg = &sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		raw, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer raw.Close()
		errCh <- serveEchoOnce(t, raw, certDER, seed, chunkSize, clientFindRoot)
	}()

	return ln.Addr().String(), wg, errCh
}

// TestServerHandshakeAndEcho runs a handshake and one echo.
func TestServerHandshakeAndEcho(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	clientCertDER, clientSeed, clientLeaf := newSelfSignedIdentity(t)
	addr, wg, _ := listenAndServeOurServer(t, certDER, seed, 0, trustingRootFinder(clientLeaf))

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

// TestServerHandshakeSmallChunks feeds the server 1 byte, then 7 bytes,
// at a time.
func TestServerHandshakeSmallChunks(t *testing.T) {
	for _, chunk := range []int{1, 7} {
		chunk := chunk
		t.Run(stringChunk(chunk), func(t *testing.T) {
			certDER, seed, leaf := newSelfSignedIdentity(t)
			clientCertDER, clientSeed, clientLeaf := newSelfSignedIdentity(t)
			addr, wg, _ := listenAndServeOurServer(t, certDER, seed, chunk, trustingRootFinder(clientLeaf))

			c, raw, _ := dialClient(t, addr, "localhost", clientCertDER, clientSeed)
			c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))

			out, err := c.Start()
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			raw.Write(out)

			pumpClient(c, raw, nil, 0)
			if c.Failed() {
				t.Fatalf("handshake failed with server chunk size %d: %v", chunk, c.Err())
			}
			if !c.Established() {
				t.Fatalf("handshake did not establish with server chunk size %d", chunk)
			}

			closeOut, _ := c.Close()
			raw.Write(closeOut)
			wg.Wait()
		})
	}
}

// buildRawClientHello builds a minimal ClientHello record, possibly
// with something wrong. This package cannot use tls13's own builders.
func buildRawClientHello(suite uint16, includeSupportedVersions, includeX25519KeyShare bool) []byte {
	body := []byte{0x03, 0x03}               // legacy_version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // legacy_session_id length = 0

	body = append(body, 0, 2, byte(suite>>8), byte(suite)) // cipher_suites
	body = append(body, 1, 0)                              // compression_methods: [null]

	var exts []byte
	if includeSupportedVersions {
		// ext 43 (supported_versions), list-length 1, value 0x0304
		exts = append(exts, 0, 43, 0, 3, 2, 0x03, 0x04)
	}
	if includeX25519KeyShare {
		entry := append([]byte{0x00, 0x1d, 0, 32}, make([]byte, 32)...)
		ks := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
		exts = append(exts, 0, 51) // ext 51 (key_share)
		exts = append(exts, byte(len(ks)>>8), byte(len(ks)))
		exts = append(exts, ks...)
	}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{22, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	return rec
}

// ClientHellos the server cannot accept must make it fail cleanly.
func TestServerRejectsMalformedClientHello(t *testing.T) {
	cases := []struct {
		name                     string
		suite                    uint16
		includeSupportedVersions bool
		includeX25519KeyShare    bool
	}{
		{"no x25519 key share", 0x1303, true, false},
		{"wrong cipher suite", 0x1301, true, true},
		{"no supported_versions", 0x1303, false, true},
	}

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			certDER, seed, _ := newSelfSignedIdentity(t)
			s := ourtls.NewServer(certDER, seed)
			s.SetClientVerify(time.Now().Unix(), noRootFinder)

			raw := buildRawClientHello(c.suite, c.includeSupportedVersions, c.includeX25519KeyShare)
			s.ProcessIncoming(raw) // must not panic

			if !s.Failed() {
				t.Fatalf("expected the server to fail on a malformed ClientHello, got Failed()=false")
			}
		})
	}
}

// TestServerAnswersCloseNotifyBeforeClosing checks for the server's
// close_notify on the wire. Watching the server instead would be racy,
// as the client's Finished and close_notify may arrive together.
func TestServerAnswersCloseNotifyBeforeClosing(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	clientCertDER, clientSeed, clientLeaf := newSelfSignedIdentity(t)
	addr, wg, _ := listenAndServeOurServer(t, certDER, seed, 0, trustingRootFinder(clientLeaf))

	c, raw, _ := dialClient(t, addr, "localhost", clientCertDER, clientSeed)
	c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))
	out, err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	raw.Write(out)
	pumpClient(c, raw, nil, 0)
	if c.Failed() {
		t.Fatalf("client handshake failed: %v", c.Err())
	}
	if !c.Established() {
		t.Fatalf("client did not establish")
	}

	closeOut, _ := c.Close() // sends close_notify
	raw.Write(closeOut)

	raw.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	n, err := raw.Read(buf)
	if n == 0 {
		t.Fatalf("expected the server to send something back (its own close_notify) after receiving ours; read %d bytes, err=%v", n, err)
	}

	wg.Wait()
}

// TestMTLSClientCertNotTrusted checks that the server rejects an
// untrusted client. The client may have established by then, so the
// error is checked on the server.
func TestMTLSClientCertNotTrusted(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	clientCertDER, clientSeed, _ := newSelfSignedIdentity(t)

	addr, wg, serverErr := listenAndServeOurServer(t, certDER, seed, 0, noRootFinder)

	c, raw, _ := dialClient(t, addr, "localhost", clientCertDER, clientSeed)
	c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))

	out, err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	raw.Write(out)
	pumpClient(c, raw, nil, 0)

	wg.Wait()
	err = <-serverErr
	if err == nil {
		t.Fatalf("expected the server to fail when the client's certificate does not chain to a trusted root")
	}
}

// The server must refuse a ClientHello if SetClientVerify was not
// called.
func TestServerFailsWithoutClientVerifyConfigured(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	clientCertDER, clientSeed, _ := newSelfSignedIdentity(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	var serverFailed bool
	go func() {
		defer wg.Done()
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()

		s := ourtls.NewServer(certDER, seed) // SetClientVerify never called
		buf := make([]byte, 4096)
		raw.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _ := raw.Read(buf)
		if 0 < n {
			s.ProcessIncoming(buf[:n])
		}
		serverFailed = s.Failed()
	}()

	c, raw, _ := dialClient(t, ln.Addr().String(), "localhost", clientCertDER, clientSeed)
	c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))
	out, err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	raw.Write(out)

	wg.Wait()
	if !serverFailed {
		t.Fatalf("expected the server to fail without SetClientVerify configured")
	}
}
