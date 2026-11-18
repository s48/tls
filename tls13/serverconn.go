// This file is the server-side counterpart to conn.go: the
// role-specific state and dispatch for one TLS 1.3 server connection.
// See conn.go's own header comment for the shared design points
// (transport-agnostic, one suite, one group) and connCoreT.go for
// everything this shares with ClientConnT (the record layer, handshake
// reassembly, Write/Close/Progress).
//
// -- client certificates (mTLS), optional --
//
// ServerConnT only sends CertificateRequest, and only expects a client
// Certificate/CertificateVerify in reply, when SetClientVerify or
// SetClientPin has been called; see those two and handleClientHello.
// Calling neither is the default and is fully backward compatible: no
// CertificateRequest, no client cert, connCoreT's peerAuthOk set true
// the moment the client's Finished verifies, exactly as before this
// existed.
package tls13

import (
	"tls13/crypto/sha256"
	"tls13/internal/x509"
)

// ClientPinFuncT authenticates a client certificate by TOFU pinning
// instead of a CA chain, mirroring PinFuncT's role on the other side.
// Called once per handshake, after the client's CertificateVerify has
// already proved it holds the leaf's private key, with the SHA-256 of
// the leaf's SubjectPublicKeyInfo.
type ClientPinFuncT func(spkiSHA256 [32]byte) (ok bool, reason string)

type serverStateT uint8

const (
	serverStateWaitCH serverStateT = iota
	serverStateWaitFinished
	serverStateEstablished
	serverStateClosed
	serverStateError
)

// ServerConnT is one TLS 1.3 server connection. Like ClientConnT, it is
// meant to be used one connection at a time via NewServer, not
// shared.
type ServerConnT struct {
	connCoreT

	state serverStateT

	// -- identity: supplied at construction, since there is no
	// negotiation of what certificate to present (one leaf, one key,
	// for the life of the process). --
	certDER [][]byte
	seed    [32]byte

	// -- key exchange: the server's own ephemeral X25519 keypair,
	// generated fresh per connection in handleClientHello. --
	priv, pub [32]byte

	// -- mTLS (client certificate) configuration, both optional; see
	// SetClientVerify/SetClientPin. wantClientCert is decided once,
	// in handleClientHello, from whichever of these is set. --
	clientVerifyNow   int64
	clientFindRoot    RootFinderT
	clientFindRootSet bool
	clientPinFunc     ClientPinFuncT
	wantClientCert    bool

	// -- the client's certificate chain, once requested -- mirrors
	// ClientConnT's own chain/leaf/thCerts fields exactly. --
	certBodyArr        [maxCert]byte
	certBody           bufferT
	clientChain        [][]byte // views into certBodyArr
	clientLeaf         *x509.CertificateT
	haveClientLeaf     bool
	clientCertVerified bool // CertificateVerify's signature checked out
	thClientCerts      [32]byte
	haveThClientCerts  bool
}

// NewServer creates a server connection presenting certDER (leaf
// first; just one self-signed leaf for now) and signing with the
// Ed25519 seed matching that leaf's public key. send is called with
// ciphertext (or, before encryption starts, plaintext records) to put
// on the wire; data is called with decrypted application data.
//
// Unlike ClientConnT, there is no Start: a server never speaks first,
// so the handshake begins the moment Feed delivers a ClientHello.
// There is also no SetVerify/SetPin, since there is no client
// certificate to authenticate yet -- the identity to present is
// supplied here instead.
func NewServer(certDER [][]byte, seed [32]byte, send SendFuncT, data DataFuncT) *ServerConnT {
	s := &ServerConnT{
		certDER: certDER,
		seed:    seed,
		state:   serverStateWaitCH,
	}
	s.send = send
	s.data = data
	s.recBody = newFixedBuf(s.recBodyArr[:])
	s.hsBody = newFixedBuf(s.hsBodyArr[:])
	s.certBody = newFixedBuf(s.certBodyArr[:])
	s.transcript = *sha256.New()
	return s
}

// SetClientVerify configures CA-chain verification of the client's
// certificate (mTLS): once called, ServerConnT sends a
// CertificateRequest and requires the client to present a certificate
// that verifies. now is Unix seconds; see VerifyClientChain. At most
// one of SetClientVerify and SetClientPin may be called; calling
// neither (the default) requests no client certificate at all.
func (s *ServerConnT) SetClientVerify(now int64, findRoot RootFinderT) {
	s.clientVerifyNow = now
	s.clientFindRoot = findRoot
	s.clientFindRootSet = findRoot != nil
}

// SetClientPin configures TOFU-pin authentication of the client's
// certificate (mTLS) instead of a CA chain. At most one of
// SetClientVerify and SetClientPin may be called; calling neither
// (the default) requests no client certificate at all.
func (s *ServerConnT) SetClientPin(pin ClientPinFuncT) {
	s.clientPinFunc = pin
}

// Feed delivers ciphertext (or plaintext, before encryption starts)
// read from the transport. The shared reassembly loop lives in
// connCoreT.feed; hsBufferFor and processHandshakeMsg are this side's
// own answers to the two things it needs from a ServerConnT.
func (s *ServerConnT) Feed(data []byte) {
	s.feed(data, s.hsBufferFor, s.processHandshakeMsg)
}

// Progress reports handshake progress, for diagnosing a flight that
// never completes.
func (s *ServerConnT) Progress() (records, msgs uint32, lastType byte, state byte) {
	records, msgs, lastType = s.progress()
	return records, msgs, lastType, byte(s.state)
}

// fail shadows connCoreT's own, so that a failure routed through
// ServerConnT's dispatch (serverhandshake.go) also updates s.state --
// see ClientConnT.fail's comment for why a failure connCoreT detects on
// its own does not need this to still be correct.
func (s *ServerConnT) fail(why string) {
	s.state = serverStateError
	s.connCoreT.fail(why)
}

// markClosed shadows connCoreT's own for the same reason fail does.
func (s *ServerConnT) markClosed() {
	s.state = serverStateClosed
	s.connCoreT.markClosed()
}

// hsBufferFor routes a Certificate message into its own larger
// buffer -- mirrors ClientConnT.hsBufferFor exactly, for the same
// reason: a certificate chain routinely exceeds the size worth
// giving every other message, and this side now receives one too
// whenever mTLS is configured.
func (s *ServerConnT) hsBufferFor(hsType byte) bufferT {
	if hsType == hsCertificate {
		return s.certBody
	}
	return s.hsBody
}
