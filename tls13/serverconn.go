// This file is the server-side counterpart to conn.go: the
// role-specific state and dispatch for one TLS 1.3 server connection.
// See conn.go's own header comment for the shared design points
// (transport-agnostic, one suite, one group) and connCore.go for
// everything this shares with ClientConn (the record layer, handshake
// reassembly, Write/Close/Progress).
//
// -- no client certificates yet --
//
// ServerConn never sends CertificateRequest, so it never expects a
// client Certificate/CertificateVerify. connCore's peerAuthOk exists
// anyway, checked as a separate condition from Established() -- see
// connCore's Write -- so that adding real client-certificate support
// later only has to change what makes it true, not add a new guard
// at every call site that reads it.
package tls13

import (
	"tls13/crypto/sha256"
)

type serverState uint8

const (
	serverStateWaitCH serverState = iota
	serverStateWaitFinished
	serverStateEstablished
	serverStateClosed
	serverStateError
)

// ServerConn is one TLS 1.3 server connection. Like ClientConn, it is
// meant to be used one connection at a time via NewServer, not
// shared.
type ServerConn struct {
	connCore

	state serverState

	// -- identity: supplied at construction, since there is no
	// negotiation of what certificate to present (one leaf, one key,
	// for the life of the process). --
	certDER [][]byte
	seed    [32]byte

	// -- key exchange: the server's own ephemeral X25519 keypair,
	// generated fresh per connection in handleClientHello. --
	priv, pub [32]byte
}

// NewServer creates a server connection presenting certDER (leaf
// first; just one self-signed leaf for now) and signing with the
// Ed25519 seed matching that leaf's public key. send is called with
// ciphertext (or, before encryption starts, plaintext records) to put
// on the wire; data is called with decrypted application data.
//
// Unlike ClientConn, there is no Start: a server never speaks first,
// so the handshake begins the moment Feed delivers a ClientHello.
// There is also no SetVerify/SetPin, since there is no client
// certificate to authenticate yet -- the identity to present is
// supplied here instead.
func NewServer(certDER [][]byte, seed [32]byte, send SendFunc, data DataFunc) *ServerConn {
	s := &ServerConn{
		certDER: certDER,
		seed:    seed,
		state:   serverStateWaitCH,
	}
	s.send = send
	s.data = data
	s.recBody = newFixedBuf(s.recBodyArr[:])
	s.hsBody = newFixedBuf(s.hsBodyArr[:])
	s.transcript = *sha256.New()
	return s
}

// Feed delivers ciphertext (or plaintext, before encryption starts)
// read from the transport. The shared reassembly loop lives in
// connCore.feed; hsBufferFor and processHandshakeMsg are this side's
// own answers to the two things it needs from a ServerConn.
func (s *ServerConn) Feed(data []byte) {
	s.feed(data, s.hsBufferFor, s.processHandshakeMsg)
}

// Progress reports handshake progress, for diagnosing a flight that
// never completes.
func (s *ServerConn) Progress() (records, msgs uint32, lastType byte, state byte) {
	records, msgs, lastType = s.progress()
	return records, msgs, lastType, byte(s.state)
}

// fail shadows connCore's own, so that a failure routed through
// ServerConn's dispatch (serverhandshake.go) also updates s.state --
// see ClientConn.fail's comment for why a failure connCore detects on
// its own does not need this to still be correct.
func (s *ServerConn) fail(why string) {
	s.state = serverStateError
	s.connCore.fail(why)
}

// markClosed shadows connCore's own for the same reason fail does.
func (s *ServerConn) markClosed() {
	s.state = serverStateClosed
	s.connCore.markClosed()
}

// hsBufferFor always answers hsBody: unlike ClientConn, this side
// never receives a certificate chain (no CertificateRequest is ever
// sent), so the one buffer is enough for everything it does expect
// (ClientHello, Finished, KeyUpdate).
func (s *ServerConn) hsBufferFor(hsType byte) buffer {
	return s.hsBody
}
