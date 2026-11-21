package tls13_test

// Tests this repo's own server (ServerConnT) against this repo's own
// client (ClientConnT) -- the inverse of conn_test.go, which tests this
// repo's client against a reference crypto/tls server. dialClient,
// pumpClient, and pumpUntil are defined in conn_test.go and reused
// here unchanged, since both files are the same package.

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"tls13/internal/selfsigned"
	ix509 "tls13/internal/x509"
	ourtls "tls13/tls13"
)

// newSelfSignedIdentity generates a fresh self-signed Ed25519 server
// identity for "localhost" and parses it with this package's own
// x509.Parse, for tests that need the leaf (to build a trustingRootFinder
// for it) or want to hand the raw DER+seed to NewServer.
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

// serveEchoOnce runs one ServerConnT to completion over raw, reading
// in chunkSize-sized pieces (0 means a generous default): handshake,
// then read one application-data message and echo it back prefixed
// with "echo:". configure, if not nil, is called on the ServerConnT
// right after construction -- e.g. to set up mTLS via SetClientVerify
// before the handshake begins. Returns the server's Err() if it
// failed (including an mTLS failure), nil otherwise.
func serveEchoOnce(t *testing.T, raw net.Conn, certDER [][]byte, seed [32]byte, chunkSize int, configure func(*ourtls.ServerConnT)) error {
	t.Helper()

	s := ourtls.NewServer(certDER, seed)
	if configure != nil {
		configure(s)
	}

	received := &bytes.Buffer{}
	size := chunkSize
	if size <= 0 {
		size = 4096
	}
	buf := make([]byte, size)
	readUntil := func(done func() bool) {
		for !done() {
			raw.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, err := raw.Read(buf)
			if 0 < n {
				out, appData, _ := s.ProcessIncoming(buf[:n])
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

// listenAndServeOurServer starts a one-shot ServerConnT on an
// ephemeral localhost port, echoing one message (see serveEchoOnce).
// Returns the address, a WaitGroup the caller should Wait on, and a
// channel that receives the server's final error (nil on success)
// once it's done.
func listenAndServeOurServer(t *testing.T, certDER [][]byte, seed [32]byte, chunkSize int, configure func(*ourtls.ServerConnT)) (addr string, wg *sync.WaitGroup, serverErr <-chan error) {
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
		errCh <- serveEchoOnce(t, raw, certDER, seed, chunkSize, configure)
	}()

	return ln.Addr().String(), wg, errCh
}

// TestServerHandshakeAndEcho runs a full handshake between this
// repo's own client and its new server, then a Write/echo round trip.
func TestServerHandshakeAndEcho(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	addr, wg, _ := listenAndServeOurServer(t, certDER, seed, 0, nil)

	c, raw, received := dialClient(t, addr, "localhost")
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

// TestServerHandshakeSmallChunks repeats the handshake feeding the
// SERVER 1 byte, then 7 bytes, at a time -- exercising the server's
// own record and handshake-message reassembly loops across many
// small Feed calls, the same way conn_test.go's
// TestHandshakeSmallChunks already does for the client.
func TestServerHandshakeSmallChunks(t *testing.T) {
	for _, chunk := range []int{1, 7} {
		chunk := chunk
		t.Run(stringChunk(chunk), func(t *testing.T) {
			certDER, seed, leaf := newSelfSignedIdentity(t)
			addr, wg, _ := listenAndServeOurServer(t, certDER, seed, chunk, nil)

			c, raw, _ := dialClient(t, addr, "localhost")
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

// buildRawClientHello hand-builds a minimal, otherwise-valid
// ClientHello record (TLS record header + handshake header + body)
// with one aspect deliberately wrong, to exercise
// ServerConnT.handleClientHello's rejection paths directly. This
// package (tls13_test) has no access to tls13's own unexported
// builders/constants, so the bytes are constructed from the public
// wire format directly rather than by calling into the package.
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

// TestServerRejectsMalformedClientHello checks that a ClientHello
// missing the one group this server accepts, offering the wrong
// cipher suite, or omitting supported_versions each make the server
// fail cleanly (no HelloRetryRequest, no panic) rather than establish.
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

			raw := buildRawClientHello(c.suite, c.includeSupportedVersions, c.includeX25519KeyShare)
			s.ProcessIncoming(raw) // must not panic

			if !s.Failed() {
				t.Fatalf("expected the server to fail on a malformed ClientHello, got Failed()=false")
			}
		})
	}
}

// TestServerAnswersCloseNotifyBeforeClosing confirms the server
// replies with its own close_notify upon receiving the client's,
// before transitioning to closed -- the same discipline ClientConnT already
// follows, now checked from the server's side. Checked by watching
// the raw wire from the client's vantage point (did anything at all
// come back after we sent close_notify) rather than by instrumenting
// the server's own send count: the client's Finished and its
// close_notify can arrive close enough together that a single Feed
// call on the server advances it from established to closed in one
// step, so counting sends between two separate readUntil phases on
// the server side is racy in a way that watching the wire is not.
func TestServerAnswersCloseNotifyBeforeClosing(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	addr, wg, _ := listenAndServeOurServer(t, certDER, seed, 0, nil)

	c, raw, _ := dialClient(t, addr, "localhost")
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

// TestMTLSWithClientVerify runs a full mTLS handshake: the server
// requires a client certificate via SetClientVerify (a CA-chain
// check -- trustingRootFinder, from conn_test.go, treats the client's
// own self-signed identity as its trusted root, the same technique
// TestHandshakeAndEcho already uses for the server's identity), the
// client presents one via SetClientCert, and a Write/echo round trip
// confirms the connection is actually usable afterward.
func TestMTLSWithClientVerify(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	clientCertDER, clientSeed, clientLeaf := newSelfSignedIdentity(t)

	addr, wg, _ := listenAndServeOurServer(t, certDER, seed, 0, func(s *ourtls.ServerConnT) {
		s.SetClientVerify(time.Now().Unix(), trustingRootFinder(clientLeaf))
	})

	c, raw, received := dialClient(t, addr, "localhost")
	c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))
	c.SetClientCert(clientCertDER, clientSeed)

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

// TestMTLSRequiredButClientDeclines configures the server to require
// a client certificate but never calls SetClientCert on the client,
// which answers CertificateRequest the way it always has: an empty
// Certificate. The SERVER must fail (checked on s's side, via the
// error channel listenAndServeOurServer returns) -- the client's own
// Established()/Failed() say nothing about this, by the existing,
// pre-mTLS design of this handshake: a side's own post-Finished
// checks (the CA chain, on the client's side verifying the SERVER;
// equally here, the server verifying the CLIENT) run after that
// side's Finished is already on the wire, so a failure there is
// local, exactly as it already was for the client's own SetVerify
// failing after the server considers itself done (see
// handleServerFinished's header comment).
func TestMTLSRequiredButClientDeclines(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)

	addr, wg, serverErr := listenAndServeOurServer(t, certDER, seed, 0, func(s *ourtls.ServerConnT) {
		s.SetClientVerify(time.Now().Unix(), noRootFinder)
	})

	c, raw, _ := dialClient(t, addr, "localhost")
	c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))
	// No SetClientCert: the client answers CertificateRequest with an
	// empty Certificate, the compliant way to decline.

	out, err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	raw.Write(out)
	pumpClient(c, raw, nil, 0)

	wg.Wait()
	err = <-serverErr
	if err == nil {
		t.Fatalf("expected the server to fail when mTLS is required but the client presented no certificate")
	}
}

// TestMTLSClientCertNotTrusted configures the server to recognize no
// root at all, so the client's self-signed identity -- though
// presented and signed correctly -- never anchors to anything the
// server trusts. The server must fail (see
// TestMTLSRequiredButClientDeclines's comment for why this is
// checked on the server's side).
func TestMTLSClientCertNotTrusted(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	clientCertDER, clientSeed, _ := newSelfSignedIdentity(t)

	addr, wg, serverErr := listenAndServeOurServer(t, certDER, seed, 0, func(s *ourtls.ServerConnT) {
		s.SetClientVerify(time.Now().Unix(), noRootFinder)
	})

	c, raw, _ := dialClient(t, addr, "localhost")
	c.SetVerify(time.Now().Unix(), trustingRootFinder(leaf))
	c.SetClientCert(clientCertDER, clientSeed)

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
