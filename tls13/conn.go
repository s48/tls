// Package tls13 is a TLS 1.3 client: the record layer and the
// handshake. Ported from the Zeitlos project's tls.c/tls.h -- see
// that file's own header comment (reproduced in substance below) and
// docs/tls.md for the design rationale this port preserves.
//
// -- transport agnostic, on purpose --
//
// Conn never touches a socket. Ciphertext arrives through Feed and
// leaves through the send callback passed to New, so the same Conn
// can run against any transport; cmd/tlsclient wires it to a real
// net.Conn.
//
// -- one suite, one group --
//
//	TLS_CHACHA20_POLY1305_SHA256 (0x1303)
//	x25519                       (0x001d)
//
// A server that offers neither gets a clear error rather than a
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
//     an empty Certificate.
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

// SendFunc is called with ciphertext (or, before the handshake
// encrypts, plaintext records) to put on the wire.
type SendFunc func(data []byte)

// DataFunc is called with decrypted application data.
type DataFunc func(data []byte)

// PinFunc authenticates a server by TOFU pinning instead of a
// certificate chain (for protocols like Gemini, where servers
// typically present self-signed certificates). It is called once per
// handshake, after CertificateVerify has already proved the peer
// holds the leaf's private key, with the SHA-256 of the leaf's
// SubjectPublicKeyInfo. It returns ok=true to accept, or ok=false and
// an optional human-readable reason to refuse.
type PinFunc func(host string, spkiSHA256 [32]byte) (ok bool, reason string)

type connState uint8

const (
	stateInit connState = iota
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

// Conn is one TLS 1.3 client connection. It is large -- the record
// and certificate reassembly buffers dominate -- and, like tls_ctx_t,
// is meant to be used one connection at a time via New, not shared.
type Conn struct {
	host string
	send SendFunc
	data DataFunc

	state connState
	err   error

	// -- authentication configuration --
	verifyNow int64
	findRoot  RootFinder
	pinFunc   PinFunc

	// -- key exchange --
	priv, pub               [32]byte
	clientRandom, sessionID [32]byte

	// -- transcript --
	//
	// thPreMsg is a snapshot of transcript taken immediately BEFORE
	// the current handshake message's header is added. A Finished
	// message's verify_data covers the transcript up to but NOT
	// including itself, and by the time a message has been
	// reassembled it is already in the running hash -- so this has
	// to be snapshotted before, not reconstructed after the fact.
	transcript sha256.Digest
	thPreMsg   sha256.Digest

	// -- schedule --
	handshakeSecret, masterSecret  [32]byte
	clientHSSecret, serverHSSecret [32]byte
	clientAPSecret, serverAPSecret [32]byte

	// -- record protection --
	rxKey, txKey             [32]byte
	rxIV, txIV               [12]byte
	rxSeq, txSeq             uint64
	rxEncrypted, txEncrypted bool

	// -- record reassembly --
	recHeader    [5]byte
	recHeaderLen int
	recWant      int
	recBodyArr   [maxRecord]byte
	recBody      buffer

	nRecords   uint32
	nHSMsgs    uint32
	lastHSType byte

	// -- certificate chain --
	findRootSet   bool
	certBodyArr   [maxCert]byte
	certBody      buffer
	chain         [][]byte // views into certBodyArr
	leaf          *x509.Certificate
	haveLeaf      bool
	chainOk       bool // the leaf is authenticated (chain or pin)
	certRequested bool

	// thCerts is the transcript hash through Certificate, which is
	// what the CertificateVerify signature covers.
	thCerts     [32]byte
	haveThCerts bool

	// -- handshake message reassembly --
	hsBodyArr   [maxHSMsg]byte
	hsBody      buffer
	hsHeader    [4]byte
	hsHeaderLen int
	hsInBody    bool
	hsType      byte
	hsNeed      int
	hsAccum     int
	hsSkipping  bool
	hsDst       buffer // hsBody or certBody, chosen per message
}

// New creates a connection for host (used for SNI, and compared
// against the server's certificate during verification). send is
// called with ciphertext to put on the wire; data is called with
// decrypted application data. Both may be called re-entrantly from
// Feed.
func New(host string, send SendFunc, data DataFunc) *Conn {
	c := &Conn{host: host, send: send, data: data, state: stateInit}
	c.recBody = newFixedBuf(c.recBodyArr[:])
	c.hsBody = newFixedBuf(c.hsBodyArr[:])
	c.certBody = newFixedBuf(c.certBodyArr[:])
	return c
}

// SetVerify configures certificate-chain verification. now is Unix
// seconds; 0 means the clock is not set, which chainverify treats as
// a hard failure rather than license to skip date checks. Exactly one
// of SetVerify and SetPin must be called before Start.
func (c *Conn) SetVerify(now int64, findRoot RootFinder) {
	c.verifyNow = now
	c.findRoot = findRoot
	c.findRootSet = findRoot != nil
}

// SetPin configures TOFU-pin authentication instead of a certificate
// chain. Exactly one of SetVerify and SetPin must be called before
// Start.
func (c *Conn) SetPin(pin PinFunc) {
	c.pinFunc = pin
}

// Start builds and sends the ClientHello. It refuses (returning an
// error without sending anything) unless exactly one of SetVerify or
// SetPin was called first.
func (c *Conn) Start() error {
	hasVerify := c.findRootSet
	hasPin := c.pinFunc != nil
	if hasVerify == hasPin {
		return errors.New("tls13: exactly one of SetVerify or SetPin must be configured")
	}

	if _, err := rand.Read(c.clientRandom[:]); err != nil {
		return err
	}
	if _, err := rand.Read(c.sessionID[:]); err != nil {
		return err
	}
	if _, err := rand.Read(c.priv[:]); err != nil {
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

	sendHandshake(c, hsClientHello, w.bytesWritten())
	if c.state == stateError {
		return c.err
	}

	// The dummy ChangeCipherSpec of middlebox compatibility mode: not
	// part of the transcript, means nothing, exists so the exchange
	// looks like a TLS 1.2 resumption to things on the path.
	sendRecord(c, recChangeCipherSpec, []byte{1})
	if c.state == stateError {
		return c.err
	}

	c.state = stateWaitSH
	return nil
}

// Write sends application data. It fails before the handshake
// completes.
//
// Checked as two explicit conditions -- established AND chainOk --
// deliberately never collapsed into one derived flag, so that
// deferring chain verification (see handleServerFinished) can never
// quietly become skipping it.
func (c *Conn) Write(data []byte) error {
	if c.state != stateEstablished || !c.chainOk {
		return errors.New("tls13: connection is not established")
	}
	for 0 < len(data) {
		n := len(data)
		if 16384 < n {
			n = 16384
		}
		sendRecord(c, recApplicationData, data[:n])
		data = data[n:]
		if c.state == stateError {
			return c.err
		}
	}
	return nil
}

// Close sends close_notify. The underlying transport may be closed
// immediately after; waiting for the peer's reply buys nothing here.
func (c *Conn) Close() {
	if c.state == stateEstablished {
		sendAlert(c, 1, 0) // warning, close_notify
	}
	c.state = stateClosed
}

func (c *Conn) Established() bool { return c.state == stateEstablished }

// Closed reports whether the peer sent close_notify, or Close was
// called -- a clean end of stream, not an error.
func (c *Conn) Closed() bool { return c.state == stateClosed }
func (c *Conn) Failed() bool { return c.state == stateError }

// Err is nil unless something went wrong.
func (c *Conn) Err() error {
	if c.state != stateError {
		return nil
	}
	return c.err
}

// Progress reports handshake progress, for diagnosing a flight that
// never completes.
func (c *Conn) Progress() (records, msgs uint32, lastType byte, state byte) {
	return c.nRecords, c.nHSMsgs, c.lastHSType, byte(c.state)
}

func (c *Conn) fail(why string) {
	if c.state == stateError {
		return
	}
	c.state = stateError
	c.err = errors.New(why)
}
