// Package tls13 is a TLS 1.3 client and server: the record layer and
// the handshake. The client side was ported from the Zeitlos
// project's tls.c/tls.h -- see that file's own header comment
// (reproduced in substance below) and docs/tls.md for the design
// rationale this port preserves. The server side has no C
// counterpart (zeitlos has no server) and is new design, structured
// the same way.
//
// -- transport agnostic, on purpose --
//
// Neither ClientConnT nor ServerConnT ever touches a socket. Ciphertext
// arrives through Feed and leaves through the send callback passed to
// New/NewServer, so the same connection can run against any
// transport; cmd/tlsclient and cmd/tlsserver wire them to a real
// net.Conn.
//
// -- one suite, one group --
//
//	TLS_CHACHA20_POLY1305_SHA256 (0x1303)
//	x25519                       (0x001d)
//
// A peer that offers neither gets a clear error rather than a
// fallback.
//
// -- the server is authenticated --
//
// The chain is verified (see verify.go in this package) and the
// CertificateVerify signature is checked before the handshake is
// allowed to complete. SetVerify or SetPin MUST be called -- exactly
// one of them -- before Start; without that, Start refuses. There is
// deliberately no way to run this with verification switched off.
//
// -- what is not implemented --
//
//   - No session resumption or 0-RTT.
//   - No client certificates. A CertificateRequest is answered with
//     an empty Certificate; ServerConnT never sends one.
//   - No HelloRetryRequest. Detected and reported as an error.
//   - No renegotiation (not a TLS 1.3 concept).
//   - KeyUpdate IS handled, because a long-lived connection will get
//     one and ignoring it desynchronises the record layer.
package tls13

import (
	"crypto/rand"
	"errors"

	"tls13/crypto/curve25519"
	"tls13/crypto/sha256"
	"tls13/internal/x509"
)

// SendFuncT is called with ciphertext (or, before the handshake
// encrypts, plaintext records) to put on the wire.
type SendFuncT func(data []byte)

// DataFuncT is called with decrypted application data.
type DataFuncT func(data []byte)

// PinFuncT authenticates a server by TOFU pinning instead of a
// certificate chain (for protocols like Gemini, where servers
// typically present self-signed certificates). It is called once per
// handshake, after CertificateVerify has already proved the peer
// holds the leaf's private key, with the SHA-256 of the leaf's
// SubjectPublicKeyInfo. It returns ok=true to accept, or ok=false and
// an optional human-readable reason to refuse.
type PinFuncT func(host string, spkiSHA256 [32]byte) (ok bool, reason string)

type connStateT uint8

const (
	stateInit connStateT = iota
	stateWaitSH
	stateWaitEncrypted // EE, Certificate, CertificateVerify
	// stateWaitFinished exists only for parity with tls.c's
	// ST_WAIT_FINISHED: handleServerFinished's dispatch accepts it
	// alongside stateWaitEncrypted, but nothing in the C, and so
	// nothing here, ever actually transitions into it.
	stateWaitFinished
	stateEstablished
	stateClosed
	stateError
)

// ClientConnT is one TLS 1.3 client connection. It is large -- the
// record and certificate reassembly buffers dominate -- and, like
// tls_ctx_t, is meant to be used one connection at a time via New,
// not shared. Everything it shares with ServerConnT (the record layer,
// handshake reassembly, Write/Close/Progress) lives in the embedded
// connCoreT; see connCoreT.go.
type ClientConnT struct {
	connCoreT

	host string

	state connStateT

	// -- authentication configuration --
	verifyNow int64
	findRoot  RootFinderT
	pinFunc   PinFuncT

	// -- key exchange --
	priv, pub               [32]byte
	clientRandom, sessionID [32]byte

	// -- certificate chain --
	findRootSet   bool
	certBodyArr   [maxCert]byte
	certBody      bufferT
	chain         [][]byte // views into certBodyArr
	leaf          *x509.CertificateT
	haveLeaf      bool
	certRequested bool

	// thCerts is the transcript hash through Certificate, which is
	// what the CertificateVerify signature covers.
	thCerts     [32]byte
	haveThCerts bool

	// -- our own identity, for mTLS -- see SetClientCert. Optional:
	// if the server never sends a CertificateRequest this is never
	// used, and if one arrives without this configured, ClientConnT
	// answers with an empty Certificate, as it always has.
	clientCertDER  [][]byte
	clientCertSeed [32]byte
	hasClientCert  bool
}

// New creates a connection for host (used for SNI, and compared
// against the server's certificate during verification). send is
// called with ciphertext to put on the wire; data is called with
// decrypted application data. Both may be called re-entrantly from
// Feed.
func New(host string, send SendFuncT, data DataFuncT) *ClientConnT {
	c := &ClientConnT{host: host, state: stateInit}
	c.send = send
	c.data = data
	c.recBody = newFixedBuf(c.recBodyArr[:])
	c.hsBody = newFixedBuf(c.hsBodyArr[:])
	c.certBody = newFixedBuf(c.certBodyArr[:])
	return c
}

// SetVerify configures certificate-chain verification. now is Unix
// seconds; 0 means the clock is not set, which chainverify treats as
// a hard failure rather than license to skip date checks. Exactly one
// of SetVerify and SetPin must be called before Start.
func (c *ClientConnT) SetVerify(now int64, findRoot RootFinderT) {
	c.verifyNow = now
	c.findRoot = findRoot
	c.findRootSet = findRoot != nil
}

// SetPin configures TOFU-pin authentication instead of a certificate
// chain. Exactly one of SetVerify and SetPin must be called before
// Start.
func (c *ClientConnT) SetPin(pin PinFuncT) {
	c.pinFunc = pin
}

// SetClientCert configures the certificate ClientConnT presents if the
// server sends a CertificateRequest (mTLS) -- certDER leaf-first,
// seed its Ed25519 private key. Optional, and unrelated to
// SetVerify/SetPin, which authenticate the SERVER, not us.
func (c *ClientConnT) SetClientCert(certDER [][]byte, seed [32]byte) {
	c.clientCertDER = certDER
	c.clientCertSeed = seed
	c.hasClientCert = true
}

// Start builds and sends the ClientHello. It refuses (returning an
// error without sending anything) unless exactly one of SetVerify or
// SetPin was called first.
func (c *ClientConnT) Start() error {
	hasVerify := c.findRootSet
	hasPin := c.pinFunc != nil
	if hasVerify == hasPin {
		return errors.New("tls13: exactly one of SetVerify or SetPin must be configured")
	}

	_, err := rand.Read(c.clientRandom[:])
	if err != nil {
		return err
	}
	_, err = rand.Read(c.sessionID[:])
	if err != nil {
		return err
	}
	_, err = rand.Read(c.priv[:])
	if err != nil {
		return err
	}
	c.pub = curve25519.X25519PublicKey(c.priv)

	c.transcript = *sha256.New()

	var bodyArr [maxHSMsg]byte
	w := newWireWriter(bodyArr[:])
	buildClientHello(c, w)
	if w.over {
		c.fail("tls13: ClientHello did not fit")
		return c.err
	}

	c.sendHandshake(hsClientHello, w.bytesWritten())
	if c.Failed() {
		return c.Err()
	}

	// The dummy ChangeCipherSpec of middlebox compatibility mode: not
	// part of the transcript, means nothing, exists so the exchange
	// looks like a TLS 1.2 resumption to things on the path.
	c.sendRecord(recChangeCipherSpec, []byte{1})
	if c.Failed() {
		return c.Err()
	}

	c.state = stateWaitSH
	return nil
}

// Feed delivers ciphertext (or plaintext, before encryption starts)
// read from the transport. The shared reassembly loop lives in
// connCoreT.feed; hsBufferFor and processHandshakeMsg are this side's
// own answers to the two things it needs from a ClientConnT.
func (c *ClientConnT) Feed(data []byte) {
	c.feed(data, c.hsBufferFor, c.processHandshakeMsg)
}

// Progress reports handshake progress, for diagnosing a flight that
// never completes.
func (c *ClientConnT) Progress() (records, msgs uint32, lastType byte, state byte) {
	records, msgs, lastType = c.progress()
	return records, msgs, lastType, byte(c.state)
}

// fail shadows connCoreT's own, so that a failure routed through
// ClientConnT's dispatch (handshake.go) also updates c.state -- a
// failure connCoreT detects on its own, inside the shared record or
// handshake-reassembly code, updates Failed()/Err() either way, just
// without a more specific c.state to report through Progress.
func (c *ClientConnT) fail(why string) {
	c.state = stateError
	c.connCoreT.fail(why)
}

// markClosed shadows connCoreT's own for the same reason fail does.
func (c *ClientConnT) markClosed() {
	c.state = stateClosed
	c.connCoreT.markClosed()
}

// hsBufferFor routes a Certificate message into its own larger
// buffer -- it is the one message routinely larger than the rest --
// and everything else into the general handshake-message buffer.
func (c *ClientConnT) hsBufferFor(hsType byte) bufferT {
	if hsType == hsCertificate {
		return c.certBody
	}
	return c.hsBody
}
