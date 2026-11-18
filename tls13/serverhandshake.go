// This file is the server-side handshake: reassembly, dispatch, and
// the outbound flight (ServerHello through Finished), mirroring
// handshake.go's role for the client. See the plan's section 2 for
// the full step-by-step sequencing this follows.
package tls13

import (
	"crypto/rand"
	"errors"

	"tls13/crypto/curve25519"
	"tls13/crypto/ed25519"
)

// processHandshakeMsg dispatches one fully reassembled handshake
// message. Mirrors ClientConn.processHandshakeMsg, but for the much
// smaller set of message types a server ever receives.
func (s *ServerConn) processHandshakeMsg(hsType byte, body []byte, complete bool) {
	switch hsType {

	case hsClientHello:
		if !complete {
			s.fail("tls13: ClientHello too large")
			return
		}
		if s.state != serverStateWaitCH {
			s.fail("tls13: unexpected ClientHello")
			return
		}
		s.handleClientHello(body)

	case hsFinished:
		if !complete {
			s.fail("tls13: Finished too large")
			return
		}
		if s.state != serverStateWaitFinished {
			s.fail("tls13: unexpected Finished")
			return
		}
		s.handleClientFinished(body)

	case hsCertificate, hsCertificateVerify:
		// mTLS seam: no CertificateRequest is ever sent, so a
		// well-behaved client never sends either of these. Reject
		// rather than silently accept an unauthenticated identity
		// claim from a confused or malicious peer.
		s.fail("tls13: unexpected client certificate message")

	case hsKeyUpdate:
		// Handled rather than ignored, for the same reason the client
		// side handles it: ignoring it desynchronises the record
		// layer the moment the peer rekeys.
		if s.state != serverStateEstablished {
			s.fail("tls13: early KeyUpdate")
			return
		}
		UpdateTrafficSecret(&s.clientAPSecret)
		s.rxKey, s.rxIV = TrafficKeys(s.clientAPSecret)
		s.rxSeq = 0
		// request_update == 1 asks us to rekey our side too.
		if 1 <= len(body) && body[0] == 1 {
			s.sendHandshake(hsKeyUpdate, []byte{0})
			UpdateTrafficSecret(&s.serverAPSecret)
			s.txKey, s.txIV = TrafficKeys(s.serverAPSecret)
			s.txSeq = 0
		}

	default:
		// Unknown handshake types are hashed and skipped rather than
		// treated as fatal: the transcript stays correct, which is
		// what matters.
	}
}

// handleClientHello parses the ClientHello and, if it offers what
// this server supports, runs the entire rest of the first flight:
// ServerHello, EncryptedExtensions, Certificate, CertificateVerify,
// and the server's own Finished. See the plan's section 2 for why
// each key-switch happens exactly where it does.
func (s *ServerConn) handleClientHello(body []byte) {
	r := newWireReader(body)
	r.u16()     // legacy_version, ignored
	r.bytes(32) // client random; already in the transcript via feedHandshake

	sidLen := int(r.u8())
	sessionID := r.bytes(sidLen)

	csLen := int(r.u16())
	csEnd := r.at + csLen
	suiteOK := false
	for r.at+2 <= csEnd {
		if r.u16() == suiteChaCha20 {
			suiteOK = true
		}
	}
	r.at = csEnd

	compLen := int(r.u8())
	r.bytes(compLen)

	if r.over {
		s.fail("tls13: truncated ClientHello")
		return
	}
	if !suiteOK {
		s.fail("tls13: client did not offer our cipher suite")
		return
	}

	extTotal := int(r.u16())
	end := r.at + extTotal
	if len(body) < end {
		s.fail("tls13: bad ClientHello extensions")
		return
	}

	var peerKey []byte
	gotVersion := false
	alpnHTTP11 := false

	for r.at+4 <= end {
		extType := r.u16()
		extLen := int(r.u16())
		next := r.at + extLen
		if end < next {
			s.fail("tls13: bad extension length")
			return
		}

		switch extType {
		case extSupportedVersions:
			n := int(r.u8())
			vEnd := r.at + n
			for r.at+2 <= vEnd {
				if r.u16() == 0x0304 {
					gotVersion = true
				}
			}
			r.at = vEnd

		case extKeyShare:
			listLen := int(r.u16())
			listEnd := r.at + listLen
			for r.at+4 <= listEnd {
				group := r.u16()
				klen := int(r.u16())
				kEnd := r.at + klen
				if group == groupX25519 && klen == 32 {
					peerKey = r.bytes(32)
				}
				r.at = kEnd
			}
			r.at = listEnd

		case extALPN:
			n := int(r.u16())
			lEnd := r.at + n
			for r.at+1 <= lEnd {
				pl := int(r.u8())
				proto := r.bytes(pl)
				if proto != nil && string(proto) == "http/1.1" {
					alpnHTTP11 = true
				}
			}
			r.at = lEnd
		}

		r.at = next
	}

	if r.over {
		s.fail("tls13: truncated ClientHello extensions")
		return
	}
	// A client that omits supported_versions is doing TLS 1.2, which
	// this server does not speak.
	if !gotVersion {
		s.fail("tls13: client did not offer TLS 1.3")
		return
	}
	if peerKey == nil {
		s.fail("tls13: client sent no x25519 key share")
		return
	}

	// -- ephemeral keypair, shared secret, handshake secret --
	if _, err := rand.Read(s.priv[:]); err != nil {
		s.fail("tls13: " + err.Error())
		return
	}
	s.pub = curve25519.X25519PublicKey(s.priv)

	var peerArr [32]byte
	copy(peerArr[:], peerKey)
	shared := curve25519.X25519(s.priv, peerArr)

	// An all-zero shared secret means a peer public key in the small
	// subgroup.
	allZero := true
	for _, b := range shared {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		s.fail("tls13: bad client key share")
		return
	}

	early := EarlySecret()
	s.handshakeSecret = HandshakeSecret(early, shared)

	// -- send ServerHello, still plaintext --
	var serverRandom [32]byte
	if _, err := rand.Read(serverRandom[:]); err != nil {
		s.fail("tls13: " + err.Error())
		return
	}

	var shBodyArr [maxHSMsg]byte
	w := newWireWriter(shBodyArr[:])
	buildServerHello(s, w, serverRandom, sessionID)
	if w.over {
		s.fail("tls13: ServerHello did not fit")
		return
	}
	s.sendHandshake(hsServerHello, w.bytesWritten())
	if s.Failed() {
		return
	}

	// -- handshake traffic secrets, same calls the client makes for
	// its own ServerHello handling, sides swapped --
	snapshot := s.transcript
	var th [32]byte
	copy(th[:], snapshot.Sum(nil))
	s.clientHSSecret = DeriveSecret(s.handshakeSecret, "c hs traffic", th)
	s.serverHSSecret = DeriveSecret(s.handshakeSecret, "s hs traffic", th)

	// Switch BOTH tx and rx to handshake keys now: unlike the client,
	// which is mid-flight with the peer, the server's entire
	// remaining first flight goes out with nothing expected back in
	// between, so there is no reason to delay the rx switch.
	s.txKey, s.txIV = TrafficKeys(s.serverHSSecret)
	s.txSeq = 0
	s.txEncrypted = true
	s.rxKey, s.rxIV = TrafficKeys(s.clientHSSecret)
	s.rxSeq = 0
	s.rxEncrypted = true

	// -- EncryptedExtensions --
	var eeBodyArr [maxHSMsg]byte
	w2 := newWireWriter(eeBodyArr[:])
	buildEncryptedExtensions(w2, alpnHTTP11)
	if w2.over {
		s.fail("tls13: EncryptedExtensions did not fit")
		return
	}
	s.sendHandshake(hsEncryptedExtensions, w2.bytesWritten())
	if s.Failed() {
		return
	}

	// mTLS seam: a future CertificateRequest would be sent here,
	// between EncryptedExtensions and Certificate (RFC 8446's
	// message order) -- nothing below depends on this not existing.

	// -- Certificate: one leaf, zero-length request context --
	certMsg, err := buildCertificateMsg(s.certDER)
	if err != nil {
		s.fail("tls13: " + err.Error())
		return
	}
	s.sendHandshake(hsCertificate, certMsg)
	if s.Failed() {
		return
	}

	// -- the transcript through Certificate is what CertificateVerify
	// signs --
	snapshot2 := s.transcript
	var thCerts [32]byte
	copy(thCerts[:], snapshot2.Sum(nil))

	// -- CertificateVerify: sign the same preamble the client already
	// verifies, with the one key type this server supports --
	preamble := certificateVerifyPreamble(thCerts)
	sig := ed25519.Sign(s.seed, preamble)
	s.sendHandshake(hsCertificateVerify, buildCertificateVerifyMsg(sig))
	if s.Failed() {
		return
	}

	// -- the server's own Finished --
	snapshot3 := s.transcript
	var thBeforeOwnFinished [32]byte
	copy(thBeforeOwnFinished[:], snapshot3.Sum(nil))
	serverFinished := Finished(s.serverHSSecret, thBeforeOwnFinished)
	s.sendHandshake(hsFinished, serverFinished[:])
	if s.Failed() {
		return
	}

	// -- application secrets, from the transcript through the
	// server's OWN Finished (now current) --
	snapshot4 := s.transcript
	var thAfter [32]byte
	copy(thAfter[:], snapshot4.Sum(nil))
	s.masterSecret = MasterSecret(s.handshakeSecret)
	s.clientAPSecret = DeriveSecret(s.masterSecret, "c ap traffic", thAfter)
	s.serverAPSecret = DeriveSecret(s.masterSecret, "s ap traffic", thAfter)

	// Switch TX ONLY to application keys: the client has not sent its
	// Finished yet, so rx stays on handshake keys until it does.
	s.txKey, s.txIV = TrafficKeys(s.serverAPSecret)
	s.txSeq = 0

	s.state = serverStateWaitFinished
}

// handleClientFinished is the proof that the client holds the
// handshake secret it was given -- the only authentication a server
// with no client-certificate support has. Mirrors the verification
// half of ClientConn.handleServerFinished, sides swapped.
func (s *ServerConn) handleClientFinished(msg []byte) {
	if len(msg) != HashLen {
		s.fail("tls13: bad Finished length")
		return
	}

	// verify_data covers the transcript up to but not including this
	// message -- thPreMsg was snapshotted before this message's
	// header went into the running hash, in feedHandshake.
	snapshot := s.thPreMsg
	var thBefore [32]byte
	copy(thBefore[:], snapshot.Sum(nil))

	expect := Finished(s.clientHSSecret, thBefore)
	if !constantTimeEqual(expect[:], msg) {
		s.fail("tls13: client Finished did not verify")
		return
	}

	s.rxKey, s.rxIV = TrafficKeys(s.clientAPSecret)
	s.rxSeq = 0

	// mTLS seam: there is no client certificate to check yet, so a
	// verified Finished is currently the whole of client
	// authentication.
	s.peerAuthOk = true

	s.state = serverStateEstablished
	s.markEstablished()
}

// buildServerHello writes the ServerHello body. Mirrors
// buildClientHello's shape; echoes the client's legacy_session_id and
// the one cipher suite this server ever accepts.
func buildServerHello(s *ServerConn, w *wireWriter, serverRandom [32]byte, sessionID []byte) {
	w.u16(0x0303) // legacy_version, always TLS 1.2 here
	w.bytes(serverRandom[:])

	w.u8(byte(len(sessionID)))
	w.bytes(sessionID)

	w.u16(suiteChaCha20)
	w.u8(0) // legacy_compression_method: null

	extAt := w.len16()

	// supported_versions: a single value in a ServerHello, not a
	// list, unlike the ClientHello's.
	w.u16(extSupportedVersions)
	at := w.len16()
	w.u16(0x0304)
	w.patch16(at)

	// key_share: in a ServerHello this is ONE KeyShareEntry directly
	// (group, length-prefixed key) with no enclosing list length,
	// unlike the ClientHello's key_share -- matching exactly what
	// handleServerHello (the client's own parser) already expects.
	w.u16(extKeyShare)
	at = w.len16()
	w.u16(groupX25519)
	k := w.len16()
	w.bytes(s.pub[:])
	w.patch16(k)
	w.patch16(at)

	w.patch16(extAt)
}

// buildEncryptedExtensions writes the EncryptedExtensions body: an
// empty extensions list, unless the client offered ALPN with
// "http/1.1", in which case that one protocol is echoed back. No
// general ALPN negotiation beyond that.
func buildEncryptedExtensions(w *wireWriter, alpnHTTP11 bool) {
	extAt := w.len16()

	if alpnHTTP11 {
		w.u16(extALPN)
		at := w.len16()
		l := w.len16()
		w.u8(8)
		w.string("http/1.1")
		w.patch16(l)
		w.patch16(at)
	}

	w.patch16(extAt)
}

var errCertificateTooLarge = errors.New("certificate message too large")

// buildCertificateMsg builds a Certificate message body (RFC 8446
// section 4.4.2) for certs (leaf first), each with a zero-length
// per-entry extensions list. Every length here is known before any
// byte is written, so this builds the message directly rather than
// through wireWriter's two-pass length-patching (which only handles
// 16-bit lengths; this message's list/entry lengths are 24-bit).
func buildCertificateMsg(certs [][]byte) ([]byte, error) {
	total := 1 + 3 // certificate_request_context length (0) + certificate_list length
	for _, c := range certs {
		total += 3 + len(c) + 2 // cert_data length + cert_data + extensions length (0)
	}
	if maxHSMsg < total {
		return nil, errCertificateTooLarge
	}

	out := make([]byte, total)
	out[0] = 0 // certificate_request_context length

	listLen := total - 4
	out[1] = byte(listLen >> 16)
	out[2] = byte(listLen >> 8)
	out[3] = byte(listLen)

	at := 4
	for _, c := range certs {
		out[at] = byte(len(c) >> 16)
		out[at+1] = byte(len(c) >> 8)
		out[at+2] = byte(len(c))
		at += 3
		copy(out[at:], c)
		at += len(c)
		out[at], out[at+1] = 0, 0 // per-entry extensions length
		at += 2
	}

	return out, nil
}

// buildCertificateVerifyMsg builds a CertificateVerify message body
// for the one signature scheme this server supports: ed25519 (RFC
// 8446 section 4.4.3, 0x0807).
func buildCertificateVerifyMsg(sig [64]byte) []byte {
	out := make([]byte, 4+64)
	out[0], out[1] = 0x08, 0x07
	out[2], out[3] = 0, 64
	copy(out[4:], sig[:])
	return out
}
