package tls13

import (
	"bytes"
	"errors"
	"fmt"

	"tls13/crypto/curve25519"
	"tls13/crypto/ecdsa"
	"tls13/crypto/ed25519"
	"tls13/crypto/sha256"
	"tls13/crypto/sha384"
	"tls13/internal/x509"
)

// -- shared wire constants (extensions, groups, suites) --------------

const (
	extSupportedGroups     = 10
	extSignatureAlgorithms = 13
	extSupportedVersions   = 43
	extKeyShare            = 51

	groupX25519   = 0x001d
	suiteChaCha20 = 0x1303
	sigEd25519    = 0x0807
)

// The fixed random value a server puts in ServerHello.random to mean
// HelloRetryRequest (RFC 8446 section 4.1.3). Without this check an
// HRR is parsed as a ServerHello, its "key share" is a group
// identifier rather than a public key, and the handshake fails much
// later with something meaningless.
var hrrRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// processClientHandshakeMsg dispatches one fully reassembled
// handshake message arriving at a client-role ConnT -- feedHandshake
// fails the connection outright, rather than calling this, for one
// too large to reassemble. Ported from process_handshake_msg.
func (core *ConnT) processClientHandshakeMsg(body []byte) {
	switch {

	case core.hsType == hsServerHello && core.state == stateWaitSH:
		core.handleServerHello(body)

	case core.hsType == hsEncryptedExtensions && core.state == stateWaitEE:
		core.handleEncryptedExtensions(body)

	case core.hsType == hsCertificateRequest && core.state == stateWaitCertRequest:
		// Answered with our own Certificate (mTLS is mandatory) but
		// NOT here. RFC 8446 puts the client's Certificate after the
		// server's Finished, in the client's flight, encrypted under
		// the client handshake key, and in the transcript after
		// everything the server sent; see handleServerFinished.
		core.handleCertificateRequest(body)

	case core.hsType == hsCertificate && core.state == stateWaitCertRequest:
		// Legal in TLS, but not here: named explicitly because it is
		// what connecting to a server without mTLS looks like.
		core.abort(alertHandshakeFailure, "tls13: server did not request a client certificate (mTLS is mandatory)")

	case core.hsType == hsCertificate && core.state == stateWaitCert:
		core.handleCertificate(body)

	case core.hsType == hsCertificateVerify && core.state == stateWaitCertVerify:
		core.handleCertificateVerify(body, certVerifyContextServer)

	case core.hsType == hsFinished && core.state == stateWaitFinished:
		core.handleServerFinished(body)

	case core.hsType == hsNewSessionTicket && core.state == stateEstablished:
		// Ignored: there is no resumption here, so a ticket is
		// something to store and never use.

	default:
		core.abort(alertUnexpectedMessage, fmt.Sprintf("tls13: unexpected handshake message %d", core.hsType))
	}
}

// allZero reports whether every byte of b is zero -- an X25519 shared
// secret is all-zero exactly when the peer's public key is in the
// small subgroup, which both handleServerHello and the server-role
// handleClientHello (serverhandshake.go) must reject.
func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// constantTimeEqual reports whether a and b are equal, in time
// independent of where they first differ -- ported from Monocypher's
// crypto_verify32 (used here for comparing a Finished message's
// verify_data, not from crypto/subtle, since this package avoids
// stdlib crypto/* in production code).
func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// readExtension reads the next extension out of an extensions block.
// ok is false if it is truncated or repeats a type already in seen,
// which RFC 8446 section 4.2 forbids.
func readExtension(exts *readBufferT, seen map[uint16]bool) (extType uint16, ext *readBufferT, ok bool) {
	extType = exts.u16()
	ext = exts.sub(int(exts.u16()))
	if exts.over || seen[extType] {
		return 0, nil, false
	}
	seen[extType] = true
	return extType, ext, true
}

// handleServerHello ported from tls.c's handle_server_hello.
func (core *ConnT) handleServerHello(msg []byte) {
	r := newReadBuffer(msg)
	r.u16() // legacy_version
	random := r.bytes(32)
	if r.over {
		core.abort(alertDecodeError, "tls13: truncated ServerHello")
		return
	}

	if bytes.Equal(random, hrrRandom[:]) {
		// Only happens if the server rejects every group offered,
		// and x25519 is universal. Named explicitly so the failure
		// is not a mystery if it ever does.
		core.abort(alertHandshakeFailure, "tls13: server asked for a different key exchange group")
		return
	}

	sidLen := int(r.u8())
	sessionID := r.bytes(sidLen)

	suite := r.u16()
	compression := r.u8()

	if r.over {
		core.abort(alertDecodeError, "tls13: truncated ServerHello")
		return
	}

	// RFC 8446 section 4.1.3: the session id must be ours, echoed, and
	// the compression method null.
	if !bytes.Equal(sessionID, core.sessionID[:]) {
		core.abort(alertIllegalParameter, "tls13: server did not echo our session id")
		return
	}
	if compression != 0 {
		core.abort(alertIllegalParameter, "tls13: bad ServerHello compression method")
		return
	}
	if suite != suiteChaCha20 {
		core.abort(alertIllegalParameter, "tls13: server chose a cipher suite we did not offer")
		return
	}

	exts := r.sub(int(r.u16()))
	if !r.complete() {
		core.abort(alertDecodeError, "tls13: bad ServerHello extensions")
		return
	}

	var peer []byte
	gotVersion := false
	seen := map[uint16]bool{}

	for 0 < exts.len() {
		extType, ext, ok := readExtension(exts, seen)
		if !ok {
			core.abort(alertDecodeError, "tls13: bad ServerHello extensions")
			return
		}

		switch extType {
		case extSupportedVersions:
			version := ext.u16()
			if !ext.complete() {
				core.abort(alertDecodeError, "tls13: bad supported_versions extension")
				return
			}
			if version != 0x0304 {
				core.abort(alertProtocolVersion, "tls13: server did not select TLS 1.3")
				return
			}
			gotVersion = true

		case extKeyShare:
			group := ext.u16()
			key := ext.bytes(int(ext.u16()))
			if !ext.complete() {
				core.abort(alertDecodeError, "tls13: bad key_share extension")
				return
			}
			if group != groupX25519 || len(key) != 32 {
				core.abort(alertIllegalParameter, "tls13: server key share is not x25519")
				return
			}
			peer = key

		default:
			// RFC 8446 section 4.2: a response to something we did
			// not ask for. (What we did ask for, other than the two
			// above, is not answered in a ServerHello.)
			core.abort(unexpectedExtensionAlert(extType), "tls13: unexpected ServerHello extension")
			return
		}
	}

	// A server that omits supported_versions is doing TLS 1.2. That
	// is not a downgrade to accept quietly: everything below
	// depends on 1.3 framing.
	if !gotVersion {
		core.abort(alertProtocolVersion, "tls13: server did not select TLS 1.3")
		return
	}
	if peer == nil {
		core.abort(alertMissingExtension, "tls13: server sent no key share")
		return
	}

	shared := curve25519.X25519(core.priv, ([32]byte)(peer))

	// An all-zero shared secret means a peer public key in the small
	// subgroup.
	if allZero(shared[:]) {
		core.abort(alertIllegalParameter, "tls13: bad server key share")
		return
	}

	early := EarlySecret()
	core.handshakeSecret = HandshakeSecret(early, shared)

	// The transcript hash is taken as a snapshot: the running
	// transcript has to keep accumulating for the messages still to
	// come.
	th := ([32]byte)(core.transcript.Sum())

	core.clientHSSecret = DeriveSecret(core.handshakeSecret, "c hs traffic", th)
	core.serverHSSecret = DeriveSecret(core.handshakeSecret, "s hs traffic", th)

	TrafficKeys(core.serverHSSecret, &core.rx)
	core.rxEncrypted = true

	// Nothing more goes out until the server's Finished has arrived,
	// unless it is an alert.
	TrafficKeys(core.clientHSSecret, &core.tx)
	core.txEncrypted = true

	core.state = stateWaitEE
}

// handleEncryptedExtensions checks the server's EncryptedExtensions.
// Nothing in it is acted on, but a server may only answer what our
// ClientHello asked (RFC 8446 section 4.2), and of that only
// supported_groups -- the server's preferences, for use on a later
// connection -- is allowed in this message.
func (core *ConnT) handleEncryptedExtensions(body []byte) {
	r := newReadBuffer(body)
	exts := r.sub(int(r.u16()))
	if !r.complete() {
		core.abort(alertDecodeError, "tls13: bad EncryptedExtensions")
		return
	}

	seen := map[uint16]bool{}
	for 0 < exts.len() {
		extType, _, ok := readExtension(exts, seen)
		if !ok {
			core.abort(alertDecodeError, "tls13: bad EncryptedExtensions")
			return
		}
		if extType != extSupportedGroups {
			core.abort(unexpectedExtensionAlert(extType), "tls13: unexpected extension in EncryptedExtensions")
			return
		}
	}

	core.state = stateWaitCertRequest
}

// unexpectedExtensionAlert picks the alert for an extension the server
// may not send where it did: one our ClientHello never offered, or one
// it did offer but that does not belong in this message (RFC 8446
// section 4.2).
func unexpectedExtensionAlert(extType uint16) byte {
	switch extType {
	case extSupportedVersions, extSupportedGroups, extSignatureAlgorithms, extKeyShare:
		return alertIllegalParameter
	}
	return alertUnsupportedExtension
}

// readSigAlgs parses a signature_algorithms extension. hasEd25519
// reports whether it lists the one algorithm this project signs with;
// ok is false if it is malformed.
func readSigAlgs(ext *readBufferT) (hasEd25519, ok bool) {
	algs := ext.sub(int(ext.u16()))
	for 0 < algs.len() {
		if algs.u16() == sigEd25519 {
			hasEd25519 = true
		}
	}
	return hasEd25519, algs.complete() && ext.complete()
}

// handleCertificateRequest checks the server's CertificateRequest (RFC
// 8446 section 4.3.2). It is answered later, in handleServerFinished;
// all that has to be known now is that our answer, which is always an
// Ed25519 signature, will be one the server accepts. Unlike a server's
// other extensions these are requests, not answers, so ones we do not
// recognize MUST be ignored.
func (core *ConnT) handleCertificateRequest(body []byte) {
	r := newReadBuffer(body)
	context := r.bytes(int(r.u8()))
	exts := r.sub(int(r.u16()))
	if !r.complete() {
		core.abort(alertDecodeError, "tls13: bad CertificateRequest")
		return
	}
	if len(context) != 0 {
		// Only used in post-handshake authentication.
		core.abort(alertIllegalParameter, "tls13: bad CertificateRequest context")
		return
	}

	gotSigAlgs := false
	sigAlgOK := false
	seen := map[uint16]bool{}
	for 0 < exts.len() {
		extType, ext, ok := readExtension(exts, seen)
		if !ok {
			core.abort(alertDecodeError, "tls13: bad CertificateRequest extensions")
			return
		}
		if extType == extSignatureAlgorithms {
			gotSigAlgs = true
			sigAlgOK, ok = readSigAlgs(ext)
			if !ok {
				core.abort(alertDecodeError, "tls13: bad signature_algorithms extension")
				return
			}
		}
	}
	if !gotSigAlgs {
		core.abort(alertMissingExtension, "tls13: CertificateRequest has no signature_algorithms")
		return
	}
	if !sigAlgOK {
		core.abort(alertHandshakeFailure, "tls13: server does not accept ed25519 signatures")
		return
	}

	core.state = stateWaitCert
}

// parseCertificateList parses a Certificate message's body (RFC 8446
// section 4.4.2) into its chain of raw DER certificates, leaf first.
// Shared between the client parsing the server's Certificate and the
// server parsing a client's (mTLS) -- the wire shape is identical.
//
// An empty return is not itself an error: whether an empty chain is
// acceptable is the caller's call (a server allows it, as a
// compliant decline of CertificateRequest; a client does not).
func parseCertificateList(body []byte) ([][]byte, error) {
	r := newReadBuffer(body)
	context := r.bytes(int(r.u8()))
	list := r.sub(r.u24())
	if !r.complete() {
		return nil, errors.New("malformed Certificate")
	}
	if len(context) != 0 {
		// Only used in post-handshake authentication.
		return nil, errors.New("bad Certificate context")
	}

	var chain [][]byte

	for 0 < list.len() {
		cert := list.bytes(list.u24())
		list.bytes(int(list.u16())) // extensions, ignored
		if list.over {
			return nil, errors.New("malformed certificate entry")
		}
		if len(cert) == 0 {
			return nil, errors.New("empty certificate entry")
		}
		if MaxChain <= len(chain) {
			// More certificates than a real chain ever has.
			// Refusing beats silently ignoring the tail, since the
			// ignored part might be the one that mattered.
			return nil, errors.New("certificate chain too long")
		}
		chain = append(chain, cert)
	}

	return chain, nil
}

// handleCertificate parses the Certificate message (RFC 8446 section
// 4.4.2) and verifies the chain immediately, right here, so it never
// has to outlive this call -- it's a view into the shared reassembly
// buffer, about to be reused by the very next handshake message.
//
// A failure is remembered (peerChainErr) rather than acted on
// immediately: tls.c's handle_certificate (and this port's own
// earlier behavior) deferred the whole check, verification included,
// until after the client's own Finished was sent, purely so the
// server wouldn't be left waiting on us before it could start
// verifying our own chain. Verifying eagerly keeps that benefit
// without the buffering it used to cost -- only failING eagerly would
// give it back up, by stopping us from ever sending our flight at
// all. See handleServerFinished for where peerChainErr is finally
// acted on.
func (core *ConnT) handleCertificate(body []byte) {
	chain, err := parseCertificateList(body)
	if err != nil {
		core.abort(alertDecodeError, "tls13: "+err.Error())
		return
	}
	if len(chain) == 0 {
		core.abort(alertDecodeError, "tls13: server sent an empty chain")
		return
	}

	core.peerChainErr = VerifyChain(chain, core.host, core.peerVerifyNow, core.peerFindRoot)

	leaf, err := x509.Parse(chain[0])
	if err != nil {
		core.abort(alertBadCertificate, "tls13: unparseable server certificate: "+err.Error())
		return
	}

	// Only the public key, not the rest of the parsed leaf, has to
	// outlive this call: CertificateVerify, the very next message,
	// needs it, by which point the shared reassembly buffer has been
	// reset and reused -- so it's copied out into its own small,
	// owned peerKeyT (see that type's own comment).
	core.peerKey = peerKeyT{
		alg:     leaf.KeyAlg,
		ecPoint: append([]byte(nil), leaf.ECPoint...),
	}
	core.havePeerLeaf = true

	// The transcript through Certificate is what CertificateVerify
	// signs. Snapshot it now: by the time that message has been
	// reassembled it is itself in the running hash.
	core.thPeerCerts = core.transcript.Sum()

	core.state = stateWaitCertVerify
}

// The two context strings a CertificateVerify's preamble can use (RFC
// 8446 section 4.4.3) -- one for the server's signature, one for a
// client's, over mTLS. Nothing else ever needs these literals.
const (
	certVerifyContextServer = "TLS 1.3, server CertificateVerify"
	certVerifyContextClient = "TLS 1.3, client CertificateVerify"
)

// certificateVerifyPreamble builds the fixed byte sequence that a
// CertificateVerify's signature covers (RFC 8446 section 4.4.3): 64
// spaces, then context, then the transcript hash through Certificate.
// The 64 spaces and the context string exist to make this signature
// useless in any other protocol.
//
// Shared by the client (verifying the server's, and -- over mTLS --
// signing its own) and the server (signing its own, and -- over mTLS
// -- verifying the client's), which is why this lives in one place
// rather than four.
func certificateVerifyPreamble(transcriptHash []byte, context string) []byte {
	preamble := make([]byte, 64, 64+len(context)+1+HashLen)
	for i := 0; i < 64; i++ {
		preamble[i] = 0x20
	}
	preamble = append(preamble, context...)
	preamble = append(preamble, 0x00)
	preamble = append(preamble, transcriptHash...)
	return preamble
}

// peerKeyT is the public key material verifyCertificateVerify needs
// out of the peer's leaf -- nothing else. A small, explicit copy
// (ecPoint is at most a few hundred bytes), kept because it has to
// outlive the Certificate message's own reassembly-buffer lifetime --
// see handleCertificate's own comment on why the rest of the parsed
// leaf doesn't need to.
type peerKeyT struct {
	alg     x509.KeyAlgT
	ecPoint []byte
}

// verifyCertificateVerify checks a CertificateVerify message body
// against the peer's public key and preamble (RFC 8446 section
// 4.4.3). Shared between a client checking the server's
// CertificateVerify and a server checking a client's (mTLS) -- the
// algorithm switch and per-algorithm verification are identical
// either way. On failure it also returns the alert to send.
func verifyCertificateVerify(key peerKeyT, preamble []byte, body []byte) (alert byte, err error) {
	if len(body) < 4 {
		return alertDecodeError, errors.New("truncated CertificateVerify")
	}

	alg := uint16(body[0])<<8 | uint16(body[1])
	siglen := int(uint16(body[2])<<8 | uint16(body[3]))
	if 4+siglen != len(body) {
		return alertDecodeError, errors.New("bad CertificateVerify length")
	}
	sig := body[4 : 4+siglen]

	hash := sha256.Sum256(preamble)

	switch alg {

	case 0x0403: // ecdsa_secp256r1_sha256
		if key.alg != x509.KeyECP256 || len(key.ecPoint) != 65 {
			return alertIllegalParameter, errors.New("signature algorithm does not match the key")
		}
		r, s, err := ecdsaSplit(sig)
		if err != nil {
			return alertDecodeError, errors.New("malformed ECDSA CertificateVerify: " + err.Error())
		}
		if !ecdsa.Verify(ecdsa.P256, key.ecPoint, r, s, hash[:]) {
			return alertDecryptError, errors.New("the peer did not prove it holds its own key")
		}

	// P-384 and Ed25519 keys. Offered so that a peer whose key is
	// one of these can sign at all; without them the handshake ends
	// in an alert before anything was verified.
	case 0x0503: // ecdsa_secp384r1_sha384
		if key.alg != x509.KeyECP384 || len(key.ecPoint) != 97 {
			return alertIllegalParameter, errors.New("signature algorithm does not match the key")
		}
		r, s, err := ecdsaSplit(sig)
		if err != nil {
			return alertDecodeError, errors.New("malformed ECDSA CertificateVerify: " + err.Error())
		}
		h384 := sha384.Sum384(preamble)
		if !ecdsa.Verify(ecdsa.P384, key.ecPoint, r, s, h384[:]) {
			return alertDecryptError, errors.New("the peer did not prove it holds its own key")
		}

	case 0x0807: // ed25519
		// Signs the content itself, not a hash of it (RFC 8446
		// section 4.4.3, RFC 8032).
		if key.alg != x509.KeyEd25519 || len(key.ecPoint) != 32 {
			return alertIllegalParameter, errors.New("signature algorithm does not match the key")
		}
		if siglen != 64 || !ed25519.Verify(key.ecPoint, preamble, sig) {
			return alertDecryptError, errors.New("the peer did not prove it holds its own key")
		}

	default:
		return alertIllegalParameter, errors.New("unsupported CertificateVerify algorithm")
	}

	return 0, nil
}

// handleCertificateVerify is the proof that the server holds the
// leaf's private key (RFC 8446 section 4.4.3). Without this the chain
// means nothing: a chain is public, so anyone can replay one. Ported
// from handle_certificate_verify.
func (core *ConnT) handleCertificateVerify(body []byte, context string) {
	if !core.havePeerLeaf || core.thPeerCerts == nil {
		core.abort(alertUnexpectedMessage, "tls13: CertificateVerify before Certificate")
		return
	}
	preamble := certificateVerifyPreamble(core.thPeerCerts, context)
	alert, err := verifyCertificateVerify(core.peerKey, preamble, body)
	if err != nil {
		core.abort(alert, "tls13: "+err.Error())
		return
	}
	core.peerCertVerified = true

	core.state = stateWaitFinished
}

// handleServerFinished verifies the server's Finished, derives
// application secrets, sends the client's flight (Certificate,
// CertificateVerify, then Finished -- mTLS being mandatory, the
// server's CertificateRequest has to have arrived before its
// Certificate was accepted), switches to application traffic keys, and
// ONLY THEN acts on peerChainErr -- the chain itself was already
// verified back in handleCertificate, but failing on it here, rather
// than there, is what lets our own flight go out regardless, so the
// server can start verifying OUR chain without waiting on the
// server's own to finish first. The earlier havePeerLeaf/
// peerCertVerified check is different: it isn't about trust, just
// whether Certificate and CertificateVerify actually arrived at all,
// and there is nothing to send our own flight IN RESPONSE TO if they
// didn't.
func (core *ConnT) handleServerFinished(msg []byte) {
	if len(msg) != HashLen {
		core.abort(alertDecodeError, "tls13: bad Finished length")
		return
	}

	// verify_data covers the transcript UP TO but NOT INCLUDING this
	// message -- and by now this message is already in the running
	// hash, header and all. That is why thPreMsg exists: it was
	// copied before the header went in.
	thBefore := ([32]byte)(core.thPreMsg.Sum())

	expect := Finished(core.serverHSSecret, thBefore)
	if !constantTimeEqual(expect[:], msg) {
		// Either the server is not who it shares a secret with, or
		// the schedule is wrong.
		core.abort(alertDecryptError, "tls13: server Finished did not verify")
		return
	}

	// The server must have sent a certificate and proved it holds
	// the matching key. Reaching Finished without both means it
	// skipped a message, and continuing would authenticate nothing.
	// (The chain itself was already verified in handleCertificate.)
	if !core.havePeerLeaf || !core.peerCertVerified {
		core.abort(alertUnexpectedMessage, "tls13: server never sent a certificate")
		return
	}

	// Application secrets come from the transcript THROUGH the
	// server Finished -- which is now current, since it was added
	// before this function ran.
	thAfter := ([32]byte)(core.transcript.Sum())

	core.masterSecret = MasterSecret(core.handshakeSecret)

	// The client's own Finished is sent under the HANDSHAKE keys,
	// current since handleServerHello, and covers the same transcript,
	// so it has to go out before the transmit keys are switched.
	//
	// The requested client Certificate (plus the CertificateVerify
	// proving we hold its key) comes first and is part of what our
	// Finished covers -- but not of the application secrets above,
	// which RFC 8446 section 7.1 takes from the transcript through
	// the SERVER's Finished.
	certMsg, err := buildCertificateMsg(core.ownCertDER)
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}
	core.sendHandshake(hsCertificate, certMsg)
	if core.Failed() {
		return
	}

	thClientCerts := core.transcript.Sum()
	preamble := certificateVerifyPreamble(thClientCerts, certVerifyContextClient)
	sig := ed25519.Sign(core.ownCertSeed, preamble)
	core.sendHandshake(hsCertificateVerify, buildCertificateVerifyMsg(sig))
	if core.Failed() {
		return
	}

	thFin := ([32]byte)(core.transcript.Sum())

	verify := Finished(core.clientHSSecret, thFin)
	core.sendHandshake(hsFinished, verify[:])
	if core.Failed() {
		return
	}

	core.clientAPSecret = DeriveSecret(core.masterSecret, "c ap traffic", thAfter)
	TrafficKeys(core.clientAPSecret, &core.tx)
	core.serverAPSecret = DeriveSecret(core.masterSecret, "s ap traffic", thAfter)
	TrafficKeys(core.serverAPSecret, &core.rx)

	// NOW the chain's trust, with our own flight already on the
	// wire -- see this function's own comment for why here and not
	// in handleCertificate, where it was actually computed.
	if core.peerChainErr != nil {
		core.abort(alertBadCertificate, core.peerChainErr.Error())
		return
	}
	core.peerAuthOk = true

	core.state = stateEstablished
	core.markEstablished()
}
