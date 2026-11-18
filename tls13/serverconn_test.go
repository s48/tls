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

	"tls13/crypto/sha256"
	"tls13/internal/selfsigned"
	ix509 "tls13/internal/x509"
	ourtls "tls13/tls13"
)

// newSelfSignedIdentity generates a fresh self-signed Ed25519 server
// identity for "localhost" and parses it with this package's own
// x509.Parse, for tests that need the leaf's SPKI (pin mode) or want
// to hand the raw DER+seed to NewServer.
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

// pinToLeaf returns a PinFuncT that accepts exactly leaf's SPKI --
// this is what a client pins to when the server it is talking to is
// this repo's own, self-signed, ServerConnT (see the plan's section 3
// for why SetPin rather than SetVerify is used here).
func pinToLeaf(leaf *ix509.CertificateT) ourtls.PinFuncT {
	want := sha256.Sum256(leaf.SPKI)
	return func(host string, got [32]byte) (bool, string) {
		if got != want {
			return false, "pin mismatch"
		}
		return true, ""
	}
}

// serveEchoOnce runs one ServerConnT to completion over raw, reading
// in chunkSize-sized pieces (0 means a generous default): handshake,
// then read one application-data message and echo it back prefixed
// with "echo:". configure, if not nil, is called on the ServerConnT
// right after construction -- e.g. to set up mTLS via SetClientVerify/
// SetClientPin before the handshake begins. Returns the server's
// Err() if it failed (including an mTLS failure), nil otherwise.
func serveEchoOnce(t *testing.T, raw net.Conn, certDER [][]byte, seed [32]byte, chunkSize int, configure func(*ourtls.ServerConnT)) error {
	t.Helper()

	var sendErr error
	send := func(d []byte) {
		if sendErr == nil {
			_, sendErr = raw.Write(d)
		}
	}
	received := &bytes.Buffer{}
	data := func(d []byte) { received.Write(d) }

	s := ourtls.NewServer(certDER, seed, send, data)
	if configure != nil {
		configure(s)
	}

	size := chunkSize
	if size <= 0 {
		size = 4096
	}
	buf := make([]byte, size)
	readUntil := func(done func() bool) {
		for !done() {
			raw.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, err := raw.Read(buf)
			if 0 < n {
				s.Feed(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}

	readUntil(func() bool { return s.Established() || s.Failed() || s.Closed() })
	if s.Failed() {
		t.Logf("server handshake failed: %v", s.Err())
		return s.Err()
	}

	readUntil(func() bool { return 0 < received.Len() || s.Failed() || s.Closed() })
	if s.Failed() {
		return s.Err()
	}
	if 0 < received.Len() {
		s.Write(append([]byte("echo:"), received.Bytes()...))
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
	c.SetPin(pinToLeaf(leaf))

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
			c.SetPin(pinToLeaf(leaf))

			err := c.Start()
			if err != nil {
				t.Fatalf("Start: %v", err)
			}

			pumpClient(c, raw, 0)
			if c.Failed() {
				t.Fatalf("handshake failed with server chunk size %d: %v", chunk, c.Err())
			}
			if !c.Established() {
				t.Fatalf("handshake did not establish with server chunk size %d", chunk)
			}

			c.Close()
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
			s := ourtls.NewServer(certDER, seed, func(d []byte) {}, func(d []byte) {})

			raw := buildRawClientHello(c.suite, c.includeSupportedVersions, c.includeX25519KeyShare)
			s.Feed(raw) // must not panic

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
	c.SetPin(pinToLeaf(leaf))
	err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pumpClient(c, raw, 0)
	if c.Failed() {
		t.Fatalf("client handshake failed: %v", c.Err())
	}
	if !c.Established() {
		t.Fatalf("client did not establish")
	}

	c.Close() // sends close_notify

	raw.SetReadDeadline(time.Now().Add(3 * time.Second))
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
	c.SetPin(pinToLeaf(leaf))
	c.SetClientCert(clientCertDER, clientSeed)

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

// TestMTLSWithClientPin is TestMTLSWithClientVerify with the server
// using SetClientPin (TOFU) instead of a CA-chain check.
func TestMTLSWithClientPin(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	clientCertDER, clientSeed, clientLeaf := newSelfSignedIdentity(t)
	clientFP := sha256.Sum256(clientLeaf.SPKI)

	addr, wg, _ := listenAndServeOurServer(t, certDER, seed, 0, func(s *ourtls.ServerConnT) {
		s.SetClientPin(func(got [32]byte) (bool, string) {
			if got != clientFP {
				return false, "pin mismatch"
			}
			return true, ""
		})
	})

	c, raw, received := dialClient(t, addr, "localhost")
	c.SetPin(pinToLeaf(leaf))
	c.SetClientCert(clientCertDER, clientSeed)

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

// TestMTLSRequiredButClientDeclines configures the server to require
// a client certificate but never calls SetClientCert on the client,
// which answers CertificateRequest the way it always has: an empty
// Certificate. The SERVER must fail (checked on s's side, via the
// error channel listenAndServeOurServer returns) -- the client's own
// Established()/Failed() say nothing about this, by the existing,
// pre-mTLS design of this handshake: a side's own post-Finished
// checks (chain/pin on the client's side verifying the SERVER;
// equally here, the server verifying the CLIENT) run after that
// side's Finished is already on the wire, so a failure there is
// local, exactly as it already was for the client's own SetVerify/
// SetPin failing after the server considers itself done (see
// handleServerFinished's header comment).
func TestMTLSRequiredButClientDeclines(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)

	addr, wg, serverErr := listenAndServeOurServer(t, certDER, seed, 0, func(s *ourtls.ServerConnT) {
		s.SetClientPin(func(got [32]byte) (bool, string) { return true, "" })
	})

	c, raw, _ := dialClient(t, addr, "localhost")
	c.SetPin(pinToLeaf(leaf))
	// No SetClientCert: the client answers CertificateRequest with an
	// empty Certificate, the compliant way to decline.

	err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pumpClient(c, raw, 0)

	wg.Wait()
	err = <-serverErr
	if err == nil {
		t.Fatalf("expected the server to fail when mTLS is required but the client presented no certificate")
	}
}

// TestMTLSWrongClientPin configures the server to pin to a
// fingerprint that does not match the client's actual certificate --
// the server must fail (see TestMTLSRequiredButClientDeclines's
// comment for why this is checked on the server's side).
func TestMTLSWrongClientPin(t *testing.T) {
	certDER, seed, leaf := newSelfSignedIdentity(t)
	clientCertDER, clientSeed, _ := newSelfSignedIdentity(t)
	_, _, otherLeaf := newSelfSignedIdentity(t) // an unrelated identity

	wrongFP := sha256.Sum256(otherLeaf.SPKI)
	addr, wg, serverErr := listenAndServeOurServer(t, certDER, seed, 0, func(s *ourtls.ServerConnT) {
		s.SetClientPin(func(got [32]byte) (bool, string) {
			if got != wrongFP {
				return false, "pin mismatch"
			}
			return true, ""
		})
	})

	c, raw, _ := dialClient(t, addr, "localhost")
	c.SetPin(pinToLeaf(leaf))
	c.SetClientCert(clientCertDER, clientSeed)

	err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pumpClient(c, raw, 0)

	wg.Wait()
	err = <-serverErr
	if err == nil {
		t.Fatalf("expected the server to fail when the client's certificate does not match -client-pin")
	}
}
