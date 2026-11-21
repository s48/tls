// This file is the server-side counterpart to conn.go: the
// role-specific state and dispatch for one TLS 1.3 server connection.
// See conn.go's own header comment for the shared design points
// (transport-agnostic, one suite, one group) and connCoreT.go for
// everything this shares with ClientConnT (the record layer, handshake
// reassembly, Write/Close/Progress).
//
// -- mutual TLS is mandatory --
//
// SetClientVerify MUST be called before the first ClientHello
// arrives; see handleClientHello. ServerConnT always sends
// CertificateRequest and always requires the client's certificate to
// verify against the configured CA -- there is no way to run this
// without authenticating the client, the same way SetVerify on
// ClientConnT (conn.go) leaves no way to run without authenticating
// the server.
package tls13

import (
	"tls13/crypto/sha256"
	"tls13/internal/x509"
)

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

	// -- mTLS (client certificate) configuration: mandatory, see
	// SetClientVerify and this file's own header comment. --
	clientVerifyNow   int64
	clientFindRoot    RootFinderT
	clientFindRootSet bool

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
// Ed25519 seed matching that leaf's public key.
//
// Unlike ClientConnT, there is no Start: a server never speaks first,
// so the handshake begins the moment ProcessIncoming delivers a
// ClientHello. There is also no SetVerify, since there is no client
// certificate to authenticate yet -- the identity to present is
// supplied here instead.
func NewServer(certDER [][]byte, seed [32]byte) *ServerConnT {
	s := &ServerConnT{
		certDER: certDER,
		seed:    seed,
		state:   serverStateWaitCH,
	}
	s.recBody = newFixedBuf(s.recBodyArr[:])
	s.hsBody = newFixedBuf(s.hsBodyArr[:])
	s.certBody = newFixedBuf(s.certBodyArr[:])
	s.transcript = *sha256.New()
	return s
}

// SetClientVerify configures CA-chain verification of the client's
// certificate. MUST be called before the first ClientHello arrives --
// mutual TLS is mandatory, not optional; see this file's own header
// comment. now is Unix seconds; see VerifyClientChain.
func (s *ServerConnT) SetClientVerify(now int64, findRoot RootFinderT) {
	s.clientVerifyNow = now
	s.clientFindRoot = findRoot
	s.clientFindRootSet = findRoot != nil
}

// ProcessIncoming processes ciphertext (or, before the handshake
// completes, plaintext) read from the transport, returning bytes to
// write back, any decrypted application data, and an error if the
// connection failed. The shared reassembly loop lives in
// connCoreT.feed; hsBufferFor and processHandshakeMsg are this side's
// own answers to the two things it needs from a ServerConnT.
func (s *ServerConnT) ProcessIncoming(incoming []byte) ([]byte, []byte, error) {
	return s.feed(incoming, s.hsBufferFor, s.processHandshakeMsg)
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
// giving every other message, and this side always receives one too,
// since mTLS is mandatory.
func (s *ServerConnT) hsBufferFor(hsType byte) bufferT {
	if hsType == hsCertificate {
		return s.certBody
	}
	return s.hsBody
}
