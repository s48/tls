package tls13

import (
	"bytes"
	"errors"

	"tls13/crypto/curve25519"
	"tls13/crypto/ecdsa"
	"tls13/crypto/ed25519"
	"tls13/crypto/rsa"
	"tls13/crypto/sha256"
	"tls13/crypto/sha384"
	"tls13/internal/x509"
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
func (core *ConnT) processClientHandshakeMsg(hsType byte, body []byte) {
	switch hsType {

	case hsServerHello:
		if core.state != stateWaitSH {
			core.fail("tls13: unexpected ServerHello")
			return
		}
		core.handleServerHello(body)

	case hsEncryptedExtensions:
		// Nothing here is acted on: a server that selected ALPN would
		// say so here, but this client never offers ALPN, so there is
		// no content negotiation to react to.

	case hsCertificate:
		core.handleCertificate(body)

	case hsCertificateVerify:
		core.handleCertificateVerify(body)

	case hsCertificateRequest:
		// Answered with our own Certificate (mTLS is mandatory) but
		// NOT here. RFC 8446 puts the client's Certificate after the
		// server's Finished, in the client's flight, encrypted under
		// the client handshake key, and in the transcript after
		// everything the server sent; see handleServerFinished.
		if core.state == stateEstablished {
			core.fail("tls13: unexpected post-handshake CertificateRequest")
			return
		}
		if len(body) < 1 || body[0] != 0 {
			core.fail("tls13: bad CertificateRequest")
			return
		}
		core.certRequested = true

	case hsFinished:
		if core.state != stateWaitEncrypted {
			core.fail("tls13: unexpected Finished")
			return
		}
		core.handleServerFinished(body)

	case hsNewSessionTicket:
		// Arrives after the handshake and is ignored: there is no
		// resumption here, so a ticket is something to store and
		// never use.

	case hsKeyUpdate:
		// Handled rather than ignored. A server that sends one has
		// already switched its own keys, so ignoring it means
		// every subsequent record fails to decrypt.
		if core.state != stateEstablished {
			core.fail("tls13: early KeyUpdate")
			return
		}
		UpdateTrafficSecret(&core.serverAPSecret)
		core.rxKey, core.rxIV = TrafficKeys(core.serverAPSecret)
		core.rxSeq = 0
		// request_update == 1 asks us to rekey our side too.
		if 1 <= len(body) && body[0] == 1 {
			core.sendHandshake(hsKeyUpdate, []byte{0})
			UpdateTrafficSecret(&core.clientAPSecret)
			core.txKey, core.txIV = TrafficKeys(core.clientAPSecret)
			core.txSeq = 0
		}

	default:
		// Unknown handshake types are hashed and skipped rather
		// than treated as fatal: the transcript stays correct,
		// which is what matters.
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

// handleServerHello ported from tls.c's handle_server_hello.
func (core *ConnT) handleServerHello(msg []byte) {
	r := newWireReader(msg)
	r.u16() // legacy_version
	random := r.bytes(32)
	if r.over {
		core.fail("tls13: truncated ServerHello")
		return
	}

	if bytes.Equal(random, hrrRandom[:]) {
		// Only happens if the server rejects every group offered,
		// and x25519 is universal. Named explicitly so the failure
		// is not a mystery if it ever does.
		core.fail("tls13: server asked for a different key exchange group")
		return
	}

	sidLen := int(r.u8())
	r.bytes(sidLen) // echoed session id, not checked

	suite := r.u16()
	r.u8() // legacy_compression_method

	if r.over {
		core.fail("tls13: truncated ServerHello")
		return
	}

	if suite != suiteChaCha20 {
		core.fail("tls13: server chose a cipher suite we did not offer")
		return
	}

	extTotal := int(r.u16())
	end := r.at + extTotal
	if len(msg) < end {
		core.fail("tls13: bad ServerHello extensions")
		return
	}

	var peer []byte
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
			if r.u16() != 0x0304 {
				core.fail("tls13: server did not select TLS 1.3")
				return
			}
			gotVersion = true
		case extKeyShare:
			group := r.u16()
			klen := int(r.u16())
			if group != groupX25519 || klen != 32 {
				core.fail("tls13: server key share is not x25519")
				return
			}
			peer = r.bytes(32)
		}

		r.at = next
	}

	// A server that omits supported_versions is doing TLS 1.2. That
	// is not a downgrade to accept quietly: everything below
	// depends on 1.3 framing.
	if !gotVersion {
		core.fail("tls13: server did not select TLS 1.3")
		return
	}
	if peer == nil {
		core.fail("tls13: server sent no key share")
		return
	}

	var peerArr [32]byte
	copy(peerArr[:], peer)
	shared := curve25519.X25519(core.priv, peerArr)

	// An all-zero shared secret means a peer public key in the small
	// subgroup.
	if allZero(shared[:]) {
		core.fail("tls13: bad server key share")
		return
	}

	early := EarlySecret()
	core.handshakeSecret = HandshakeSecret(early, shared)

	// The transcript hash is taken as a SNAPSHOT: the running
	// transcript has to keep accumulating for the messages still to
	// come.
	snapshot := core.transcript
	var th [32]byte
	copy(th[:], snapshot.Sum(nil))

	core.clientHSSecret = DeriveSecret(core.handshakeSecret, "c hs traffic", th)
	core.serverHSSecret = DeriveSecret(core.handshakeSecret, "s hs traffic", th)

	core.rxKey, core.rxIV = TrafficKeys(core.serverHSSecret)
	core.rxSeq = 0
	core.rxEncrypted = true

	core.state = stateWaitEncrypted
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
	if len(body) < 1 {
		return nil, errors.New("truncated Certificate")
	}

	at := 1 + int(body[0]) // certificate_request_context
	if len(body) < at+3 {
		return nil, errors.New("truncated Certificate")
	}

	listLen := int(body[at])<<16 | int(body[at+1])<<8 | int(body[at+2])
	at += 3
	listEnd := at + listLen
	if len(body) < listEnd {
		return nil, errors.New("bad certificate list length")
	}

	var chain [][]byte

	for at+3 <= listEnd {
		clen := int(body[at])<<16 | int(body[at+1])<<8 | int(body[at+2])
		at += 3
		if listEnd < at+clen {
			return nil, errors.New("bad certificate length")
		}

		if len(chain) < MaxChain {
			chain = append(chain, body[at:at+clen])
		} else {
			// More certificates than a real chain ever has.
			// Refusing beats silently ignoring the tail, since the
			// ignored part might be the one that mattered.
			return nil, errors.New("certificate chain too long")
		}

		at += clen

		if listEnd < at+2 {
			return nil, errors.New("truncated certificate entry")
		}
		extLen := int(body[at])<<8 | int(body[at+1])
		at += 2 + extLen
		if listEnd < at {
			return nil, errors.New("bad certificate extensions")
		}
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
		core.fail("tls13: " + err.Error())
		return
	}
	if len(chain) == 0 {
		core.fail("tls13: server sent an empty chain")
		return
	}

	core.peerChainErr = VerifyChain(chain, core.host, core.peerVerifyNow, core.peerFindRoot)

	leaf, err := x509.Parse(chain[0])
	if err != nil {
		core.fail("tls13: unparseable server certificate: " + err.Error())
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
func certificateVerifyPreamble(transcriptHash [HashLen]byte, context string) []byte {
	preamble := make([]byte, 0, 64+len(context)+1+HashLen)
	for i := 0; i < 64; i++ {
		preamble = append(preamble, 0x20)
	}
	preamble = append(preamble, context...)
	preamble = append(preamble, 0x00)
	preamble = append(preamble, transcriptHash[:]...)
	return preamble
}

// peerKeyT is the public key material verifyCertificateVerify needs
// out of the peer's leaf -- nothing else. A small, explicit copy
// (rsaModulus/rsaExponent/ecPoint are at most a few hundred bytes),
// kept because it has to outlive the Certificate message's own
// reassembly-buffer lifetime -- see handleCertificate's own comment
// on why the rest of the parsed leaf doesn't need to.
type peerKeyT struct {
	alg                     x509.KeyAlgT
	rsaModulus, rsaExponent []byte
	ecPoint                 []byte
}

// verifyCertificateVerify checks a CertificateVerify message body
// against the peer's public key and preamble (RFC 8446 section
// 4.4.3). Shared between a client checking the server's
// CertificateVerify and a server checking a client's (mTLS) -- the
// algorithm switch and per-algorithm verification are identical
// either way.
func verifyCertificateVerify(key peerKeyT, preamble []byte, body []byte) error {
	if len(body) < 4 {
		return errors.New("truncated CertificateVerify")
	}

	alg := uint16(body[0])<<8 | uint16(body[1])
	siglen := int(uint16(body[2])<<8 | uint16(body[3]))
	if 4+siglen != len(body) {
		return errors.New("bad CertificateVerify length")
	}
	sig := body[4 : 4+siglen]

	hash := sha256.Sum256(preamble)

	switch alg {

	case 0x0804: // rsa_pss_rsae_sha256
		if key.alg != x509.KeyRSA {
			return errors.New("signature algorithm does not match the key")
		}
		if !rsa.VerifyPSSSHA256(key.rsaModulus, key.rsaExponent, sig, hash) {
			return errors.New("the peer did not prove it holds its own key")
		}

	case 0x0403: // ecdsa_secp256r1_sha256
		if key.alg != x509.KeyECP256 || len(key.ecPoint) != 65 {
			return errors.New("signature algorithm does not match the key")
		}
		r, s, err := ecdsaSplit(sig)
		if err != nil {
			return errors.New("malformed ECDSA CertificateVerify: " + err.Error())
		}
		if !ecdsa.Verify(ecdsa.P256, key.ecPoint, r, s, hash[:]) {
			return errors.New("the peer did not prove it holds its own key")
		}

	// P-384 and Ed25519 keys. Offered so that a peer whose key is
	// one of these can sign at all; without them the handshake ends
	// in an alert before anything was verified.
	case 0x0503: // ecdsa_secp384r1_sha384
		if key.alg != x509.KeyECP384 || len(key.ecPoint) != 97 {
			return errors.New("signature algorithm does not match the key")
		}
		r, s, err := ecdsaSplit(sig)
		if err != nil {
			return errors.New("malformed ECDSA CertificateVerify: " + err.Error())
		}
		h384 := sha384.Sum384(preamble)
		if !ecdsa.Verify(ecdsa.P384, key.ecPoint, r, s, h384[:]) {
			return errors.New("the peer did not prove it holds its own key")
		}

	case 0x0807: // ed25519
		// Signs the content itself, not a hash of it (RFC 8446
		// section 4.4.3, RFC 8032).
		if key.alg != x509.KeyEd25519 || len(key.ecPoint) != 32 {
			return errors.New("signature algorithm does not match the key")
		}
		if siglen != 64 || !ed25519.Verify(key.ecPoint, preamble, sig) {
			return errors.New("the peer did not prove it holds its own key")
		}

	// PKCS#1 v1.5 is NOT accepted here, even though certificates use
	// it constantly. TLS 1.3 forbids it for handshake signatures
	// (RFC 8446 section 4.4.3).
	default:
		return errors.New("unsupported CertificateVerify algorithm")
	}

	return nil
}

// handleCertificateVerify is the proof that the server holds the
// leaf's private key (RFC 8446 section 4.4.3). Without this the chain
// means nothing: a chain is public, so anyone can replay one. Ported
// from handle_certificate_verify.
func (core *ConnT) handleCertificateVerify(body []byte) {
	if !core.havePeerLeaf || !core.haveThPeerCerts {
		core.fail("tls13: CertificateVerify before Certificate")
		return
	}
	preamble := certificateVerifyPreamble(core.thPeerCerts, certVerifyContextServer)
	err := verifyCertificateVerify(core.peerKey, preamble, body)
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}
	core.peerCertVerified = true
}

// handleServerFinished verifies the server's Finished, derives
// application secrets, sends the client's flight (Certificate,
// CertificateVerify, then Finished -- mTLS being mandatory, the
// server's CertificateRequest is required to have arrived by now, or
// this fails outright), switches to application traffic keys, and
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
		core.fail("tls13: bad Finished length")
		return
	}

	// verify_data covers the transcript UP TO but NOT INCLUDING this
	// message -- and by now this message is already in the running
	// hash, header and all. That is why thPreMsg exists: it was
	// copied before the header went in.
	snapshot := core.thPreMsg
	var thBefore [32]byte
	copy(thBefore[:], snapshot.Sum(nil))

	expect := Finished(core.serverHSSecret, thBefore)
	if !constantTimeEqual(expect[:], msg) {
		// Either the server is not who it shares a secret with, or
		// the schedule is wrong.
		core.fail("tls13: server Finished did not verify")
		return
	}

	// The server must have sent a certificate and proved it holds
	// the matching key. Reaching Finished without both means it
	// skipped a message, and continuing would authenticate nothing.
	// (The chain itself was already verified in handleCertificate.)
	if !core.havePeerLeaf || !core.peerCertVerified {
		core.fail("tls13: server never sent a certificate")
		return
	}

	// Application secrets come from the transcript THROUGH the
	// server Finished -- which is now current, since it was added
	// before this function ran.
	snapshot2 := core.transcript
	var thAfter [32]byte
	copy(thAfter[:], snapshot2.Sum(nil))

	core.masterSecret = MasterSecret(core.handshakeSecret)
	core.clientAPSecret = DeriveSecret(core.masterSecret, "c ap traffic", thAfter)
	core.serverAPSecret = DeriveSecret(core.masterSecret, "s ap traffic", thAfter)

	// The client's own Finished is sent under the HANDSHAKE keys and
	// covers the same transcript, so it has to go out before the
	// transmit keys are switched.
	core.txKey, core.txIV = TrafficKeys(core.clientHSSecret)
	core.txSeq = 0
	core.txEncrypted = true

	// The requested client Certificate (plus the CertificateVerify
	// proving we hold its key) comes first and is part of what our
	// Finished covers -- but not of the application secrets above,
	// which RFC 8446 section 7.1 takes from the transcript through
	// the SERVER's Finished. certRequested being false here means
	// the server never sent CertificateRequest at all, which mTLS
	// being mandatory makes a protocol failure, not a quieter path.
	if !core.certRequested {
		core.fail("tls13: server did not request a client certificate (mTLS is mandatory)")
		return
	}

	certMsg, err := buildCertificateMsg(core.ownCertDER)
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}
	core.sendHandshake(hsCertificate, certMsg)
	if core.Failed() {
		return
	}

	snapshotCerts := core.transcript
	var thClientCerts [32]byte
	copy(thClientCerts[:], snapshotCerts.Sum(nil))

	preamble := certificateVerifyPreamble(thClientCerts, certVerifyContextClient)
	sig := ed25519.Sign(core.ownCertSeed, preamble)
	core.sendHandshake(hsCertificateVerify, buildCertificateVerifyMsg(sig))
	if core.Failed() {
		return
	}

	var thFin [32]byte
	snapshot3 := core.transcript
	copy(thFin[:], snapshot3.Sum(nil))

	verify := Finished(core.clientHSSecret, thFin)
	core.sendHandshake(hsFinished, verify[:])
	if core.Failed() {
		return
	}

	core.txKey, core.txIV = TrafficKeys(core.clientAPSecret)
	core.txSeq = 0
	core.rxKey, core.rxIV = TrafficKeys(core.serverAPSecret)
	core.rxSeq = 0

	// NOW the chain's trust, with our own flight already on the
	// wire -- see this function's own comment for why here and not
	// in handleCertificate, where it was actually computed.
	if core.peerChainErr != nil {
		core.fail(core.peerChainErr.Error())
		return
	}
	core.peerAuthOk = true

	core.state = stateEstablished
	core.markEstablished()
}
