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
	"tls13/internal/x509"
)

// processServerHandshakeMsg dispatches one fully reassembled
// handshake message arriving at a server-role ConnT -- feedHandshake
// fails the connection outright, rather than calling this, for one
// too large to reassemble. Mirrors processClientHandshakeMsg
// (handshake.go), but for the much smaller set of message types a
// server ever receives.
func (core *ConnT) processServerHandshakeMsg(hsType byte, body []byte) {
	switch hsType {

	case hsClientHello:
		if core.state != stateWaitCH {
			core.fail("tls13: unexpected ClientHello")
			return
		}
		core.handleClientHello(body)

	case hsFinished:
		if core.state != stateWaitFinished {
			core.fail("tls13: unexpected Finished")
			return
		}
		core.handleClientFinished(body)

	case hsCertificate:
		if core.state != stateWaitFinished {
			core.fail("tls13: unexpected client certificate message")
			return
		}
		core.handleClientCertificate(body)

	case hsCertificateVerify:
		if core.state != stateWaitFinished {
			core.fail("tls13: unexpected client certificate message")
			return
		}
		core.handleClientCertificateVerify(body)

	case hsKeyUpdate:
		// Handled rather than ignored, for the same reason the client
		// side handles it: ignoring it desynchronises the record
		// layer the moment the peer rekeys.
		if core.state != stateEstablished {
			core.fail("tls13: early KeyUpdate")
			return
		}
		UpdateTrafficSecret(&core.clientAPSecret)
		core.rxKey, core.rxIV = TrafficKeys(core.clientAPSecret)
		core.rxSeq = 0
		// request_update == 1 asks us to rekey our side too.
		if 1 <= len(body) && body[0] == 1 {
			core.sendHandshake(hsKeyUpdate, []byte{0})
			UpdateTrafficSecret(&core.serverAPSecret)
			core.txKey, core.txIV = TrafficKeys(core.serverAPSecret)
			core.txSeq = 0
		}

	default:
		// Unknown handshake types are hashed and skipped rather than
		// treated as fatal: the transcript stays correct, which is
		// what matters.
	}
}

// handleClientHello parses the ClientHello and, if it offers what
// this server supports, runs the entire rest of the first flight:
// ServerHello, EncryptedExtensions, CertificateRequest, Certificate,
// CertificateVerify, and the server's own Finished. See the plan's
// section 2 for why each key-switch happens exactly where it does.
func (core *ConnT) handleClientHello(body []byte) {
	// mTLS is mandatory -- see conn.go's own header comment. Checked
	// before anything else, the same way Start refuses before sending
	// anything on a client ConnT if SetVerify was never called.
	if !core.peerFindRootSet {
		core.fail("tls13: SetClientVerify must be configured")
		return
	}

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
		core.fail("tls13: truncated ClientHello")
		return
	}
	if !suiteOK {
		core.fail("tls13: client did not offer our cipher suite")
		return
	}

	extTotal := int(r.u16())
	end := r.at + extTotal
	if len(body) < end {
		core.fail("tls13: bad ClientHello extensions")
		return
	}

	var peerKey []byte
	gotVersion := false

	for r.at+4 <= end {
		extType := r.u16()
		extLen := int(r.u16())
		next := r.at + extLen
		if end < next {
			core.fail("tls13: bad extension length")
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
		}

		r.at = next
	}

	if r.over {
		core.fail("tls13: truncated ClientHello extensions")
		return
	}
	// A client that omits supported_versions is doing TLS 1.2, which
	// this server does not speak.
	if !gotVersion {
		core.fail("tls13: client did not offer TLS 1.3")
		return
	}
	if peerKey == nil {
		core.fail("tls13: client sent no x25519 key share")
		return
	}

	// -- ephemeral keypair, shared secret, handshake secret --
	_, err := rand.Read(core.priv[:])
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}
	core.pub = curve25519.X25519PublicKey(core.priv)

	var peerArr [32]byte
	copy(peerArr[:], peerKey)
	shared := curve25519.X25519(core.priv, peerArr)

	// An all-zero shared secret means a peer public key in the small
	// subgroup.
	if allZero(shared[:]) {
		core.fail("tls13: bad client key share")
		return
	}

	early := EarlySecret()
	core.handshakeSecret = HandshakeSecret(early, shared)

	// -- send ServerHello, still plaintext --
	var serverRandom [32]byte
	_, err = rand.Read(serverRandom[:])
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}

	var shBodyArr [maxHSMsg]byte
	w := newWireWriter(shBodyArr[:])
	buildServerHello(core, w, serverRandom, sessionID)
	if w.over {
		core.fail("tls13: ServerHello did not fit")
		return
	}
	core.sendHandshake(hsServerHello, w.bytesWritten())
	if core.Failed() {
		return
	}

	// -- handshake traffic secrets, same calls the client makes for
	// its own ServerHello handling, sides swapped --
	snapshot := core.transcript
	var th [32]byte
	copy(th[:], snapshot.Sum(nil))
	core.clientHSSecret = DeriveSecret(core.handshakeSecret, "c hs traffic", th)
	core.serverHSSecret = DeriveSecret(core.handshakeSecret, "s hs traffic", th)

	// Switch BOTH tx and rx to handshake keys now: unlike the client,
	// which is mid-flight with the peer, the server's entire
	// remaining first flight goes out with nothing expected back in
	// between, so there is no reason to delay the rx switch.
	core.txKey, core.txIV = TrafficKeys(core.serverHSSecret)
	core.txSeq = 0
	core.txEncrypted = true
	core.rxKey, core.rxIV = TrafficKeys(core.clientHSSecret)
	core.rxSeq = 0
	core.rxEncrypted = true

	// -- EncryptedExtensions --
	var eeBodyArr [maxHSMsg]byte
	w2 := newWireWriter(eeBodyArr[:])
	buildEncryptedExtensions(w2)
	if w2.over {
		core.fail("tls13: EncryptedExtensions did not fit")
		return
	}
	core.sendHandshake(hsEncryptedExtensions, w2.bytesWritten())
	if core.Failed() {
		return
	}

	// -- mTLS: always ask for a client certificate --
	core.sendHandshake(hsCertificateRequest, certificateRequestMsg)
	if core.Failed() {
		return
	}

	// -- Certificate: one leaf, zero-length request context --
	certMsg, err := buildCertificateMsg(core.ownCertDER)
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}
	core.sendHandshake(hsCertificate, certMsg)
	if core.Failed() {
		return
	}

	// -- the transcript through Certificate is what CertificateVerify
	// signs --
	snapshot2 := core.transcript
	var thCerts [32]byte
	copy(thCerts[:], snapshot2.Sum(nil))

	// -- CertificateVerify: sign the same preamble the client already
	// verifies, with the one key type this server supports --
	preamble := certificateVerifyPreamble(thCerts, certVerifyContextServer)
	sig := ed25519.Sign(core.ownCertSeed, preamble)
	core.sendHandshake(hsCertificateVerify, buildCertificateVerifyMsg(sig))
	if core.Failed() {
		return
	}

	// -- the server's own Finished --
	snapshot3 := core.transcript
	var thBeforeOwnFinished [32]byte
	copy(thBeforeOwnFinished[:], snapshot3.Sum(nil))
	serverFinished := Finished(core.serverHSSecret, thBeforeOwnFinished)
	core.sendHandshake(hsFinished, serverFinished[:])
	if core.Failed() {
		return
	}

	// -- application secrets, from the transcript through the
	// server's OWN Finished (now current) --
	snapshot4 := core.transcript
	var thAfter [32]byte
	copy(thAfter[:], snapshot4.Sum(nil))
	core.masterSecret = MasterSecret(core.handshakeSecret)
	core.clientAPSecret = DeriveSecret(core.masterSecret, "c ap traffic", thAfter)
	core.serverAPSecret = DeriveSecret(core.masterSecret, "s ap traffic", thAfter)

	// Switch TX ONLY to application keys: the client has not sent its
	// Finished yet, so rx stays on handshake keys until it does.
	core.txKey, core.txIV = TrafficKeys(core.serverAPSecret)
	core.txSeq = 0

	core.state = stateWaitFinished
}

// handleClientFinished is the proof that the client holds the
// handshake secret it was given, PLUS (mTLS being mandatory) that its
// certificate verified. Mirrors the verification half of the
// client-role handleServerFinished (handshake.go), sides swapped.
func (core *ConnT) handleClientFinished(msg []byte) {
	if len(msg) != HashLen {
		core.fail("tls13: bad Finished length")
		return
	}

	// verify_data covers the transcript up to but not including this
	// message -- thPreMsg was snapshotted before this message's
	// header went into the running hash, in feedHandshake.
	snapshot := core.thPreMsg
	var thBefore [32]byte
	copy(thBefore[:], snapshot.Sum(nil))

	expect := Finished(core.clientHSSecret, thBefore)
	if !constantTimeEqual(expect[:], msg) {
		core.fail("tls13: client Finished did not verify")
		return
	}

	core.rxKey, core.rxIV = TrafficKeys(core.clientAPSecret)
	core.rxSeq = 0

	// A client certificate is mandatory: an empty Certificate (the
	// compliant way to decline) and a Certificate with no matching
	// CertificateVerify both land here the same way -- one check for
	// both. The chain itself, when there was one, was already
	// verified back in handleClientCertificate.
	if !core.havePeerLeaf || !core.peerCertVerified {
		core.fail("tls13: client did not present a certificate")
		return
	}
	core.peerAuthOk = true

	core.state = stateEstablished
	core.markEstablished()
}

// handleClientCertificate parses the client's Certificate message
// (RFC 8446 section 4.4.2) and verifies the chain immediately,
// mirroring the client-role handleCertificate (handshake.go; see its
// own comment for why eagerly, and why the chain itself never has to
// outlive this call) with one difference: an EMPTY chain is not a
// parse failure here -- RFC 8446 lets a client decline a
// CertificateRequest by sending one. Whether that's acceptable is
// handleClientFinished's call, which enforces this server's "a
// client certificate is required" policy.
func (core *ConnT) handleClientCertificate(body []byte) {
	chain, err := parseCertificateList(body)
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}

	if len(chain) == 0 {
		// A compliant decline (see this function's header comment) --
		// not a parse error. core.havePeerLeaf stays false.
		return
	}

	err = VerifyClientChain(chain, core.peerVerifyNow, core.peerFindRoot)
	if err != nil {
		core.fail(err.Error())
		return
	}

	leaf, err := x509.Parse(chain[0])
	if err != nil {
		core.fail("tls13: unparseable client certificate: " + err.Error())
		return
	}

	// Only the public key, not the rest of the parsed leaf, has to
	// outlive this call: CertificateVerify, the very next message,
	// needs it, by which point the shared reassembly buffer has been
	// reset and reused -- so it's copied out into its own small,
	// owned peerKeyT (see that type's own comment).
	core.peerKey = peerKeyT{
		alg:         leaf.KeyAlg,
		rsaModulus:  append([]byte(nil), leaf.RSAModulus...),
		rsaExponent: append([]byte(nil), leaf.RSAExponent...),
		ecPoint:     append([]byte(nil), leaf.ECPoint...),
	}
	core.havePeerLeaf = true

	// The transcript through Certificate is what CertificateVerify
	// signs. Snapshot it now: by the time that message has been
	// reassembled it is itself in the running hash.
	snapshot := core.transcript
	copy(core.thPeerCerts[:], snapshot.Sum(nil))
	core.haveThPeerCerts = true
}

// handleClientCertificateVerify is the proof that the client holds
// the certificate's private key (RFC 8446 section 4.4.3), mirroring
// the client-role handleCertificateVerify (handshake.go) with the
// client's context string.
func (core *ConnT) handleClientCertificateVerify(body []byte) {
	if !core.havePeerLeaf || !core.haveThPeerCerts {
		core.fail("tls13: CertificateVerify before Certificate")
		return
	}
	preamble := certificateVerifyPreamble(core.thPeerCerts, certVerifyContextClient)
	err := verifyCertificateVerify(core.peerKey, preamble, body)
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}
	core.peerCertVerified = true
}

// serverHelloSuffix is every byte of the ServerHello body after
// legacy_session_id that never varies between connections: the one
// cipher suite this server ever accepts, legacy_compression_method
// (null), and the extensions supported_versions (TLS 1.3 only, a
// single value here rather than the ClientHello's list) and key_share
// up to but not including the 32-byte public key itself (which
// varies, but is always exactly 32 bytes, so the lengths around it --
// including the 2-byte extensions block length, 0x002e -- are still
// constant). In a ServerHello, key_share is ONE KeyShareEntry
// directly (group, length-prefixed key) with no enclosing list
// length, unlike the ClientHello's -- matching exactly what
// handleServerHello (the client's own parser) already expects.
var serverHelloSuffix = []byte{
	0x13, 0x03, // cipher_suite: TLS_CHACHA20_POLY1305_SHA256
	0x00, // legacy_compression_method: null

	0x00, 0x2e, // extensions: length 46

	0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
	0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, // key_share: x25519, key length 32
}

// buildServerHello writes the ServerHello body. Mirrors
// buildClientHello's shape; echoes the client's legacy_session_id,
// which (unlike everything after it) is the peer's choice, not ours,
// so it can't be folded into serverHelloSuffix.
func buildServerHello(core *ConnT, w *wireWriterT, serverRandom [32]byte, sessionID []byte) {
	w.u16(0x0303) // legacy_version, always TLS 1.2 here
	w.bytes(serverRandom[:])

	w.u8(byte(len(sessionID)))
	w.bytes(sessionID)

	w.bytes(serverHelloSuffix)
	w.bytes(core.pub[:]) // key_share's public key, the last bytes of the message
}

// buildEncryptedExtensions writes the EncryptedExtensions body: always
// an empty extensions list. No ALPN (this server never speaks HTTP)
// and nothing else this project negotiates belongs here.
func buildEncryptedExtensions(w *wireWriterT) {
	w.u16(0) // extensions: length 0
}

// certificateRequestMsg is the complete, constant CertificateRequest
// body (RFC 8446 section 4.3.2): empty certificate_request_context,
// one signature_algorithms extension (mandatory) naming the one
// algorithm this project can ever sign with -- ed25519 (0x0807). The
// client doesn't need to parse this to know what to offer (it only
// ever has an Ed25519 identity to offer anyway), so nothing on that
// side parses it either.
var certificateRequestMsg = []byte{
	0x00,       // certificate_request_context: length 0
	0x00, 0x08, // extensions: length 8
	0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07, // signature_algorithms: ed25519
}

var errCertificateTooLarge = errors.New("certificate message too large")

// buildCertificateMsg builds a Certificate message body (RFC 8446
// section 4.4.2) for certs (leaf first), each with a zero-length
// per-entry extensions list. Every length here is known before any
// byte is written, so this builds the message directly rather than
// through wireWriterT's two-pass length-patching (which only handles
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
