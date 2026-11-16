package tls13

import (
	"bytes"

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

// feedHandshake reassembles handshake bytes, which may span records
// and may be several messages in one record. Written as a streaming
// state machine rather than "reassemble a message then parse it"
// because a certificate chain is routinely larger than any buffer
// worth spending here, and it still has to reach the transcript byte
// for byte. Ported from tls.c's feed_handshake.
func (c *Conn) feedHandshake(p []byte) {
	for len(p) > 0 && c.state != stateError {

		if !c.hsInBody {
			take := 4 - c.hsHeaderLen
			if take > len(p) {
				take = len(p)
			}
			copy(c.hsHeader[c.hsHeaderLen:], p[:take])
			c.hsHeaderLen += take
			p = p[take:]

			if c.hsHeaderLen < 4 {
				return
			}

			// Snapshot BEFORE the header goes into the running
			// hash. A Finished arriving later needs the transcript
			// as it stood at exactly this instant.
			c.thPreMsg = c.transcript

			c.transcript.Write(c.hsHeader[:])

			c.hsType = c.hsHeader[0]
			c.hsNeed = int(c.hsHeader[1])<<16 | int(c.hsHeader[2])<<8 | int(c.hsHeader[3])
			c.hsHeaderLen = 0
			c.hsAccum = 0
			c.hsInBody = true

			// The Certificate message goes into its own buffer; it
			// is the one message routinely larger than the rest
			// and it is no longer something that can be skipped.
			if c.hsType == hsCertificate {
				c.hsDst = c.certBody
			} else {
				c.hsDst = c.hsBody
			}
			c.hsDst.Reset()
			c.hsSkipping = c.hsNeed > c.hsDst.Cap()

			c.nHSMsgs++
			c.lastHSType = c.hsType

			if c.hsNeed == 0 {
				c.processHandshakeMsg(c.hsType, nil, true)
				c.hsInBody = false
			}

			continue
		}

		take := c.hsNeed - c.hsAccum
		if take > len(p) {
			take = len(p)
		}

		c.transcript.Write(p[:take])

		if !c.hsSkipping {
			if _, err := c.hsDst.Write(p[:take]); err != nil {
				c.fail("tls13: handshake message too large")
				return
			}
		}

		c.hsAccum += take
		p = p[take:]

		if c.hsAccum == c.hsNeed {
			var body []byte
			if !c.hsSkipping {
				body = c.hsDst.Bytes()
			}
			c.processHandshakeMsg(c.hsType, body, !c.hsSkipping)
			c.hsInBody = false
			c.hsAccum = 0
		}
	}
}

// processHandshakeMsg dispatches one fully- (or, for an oversized
// skipped message, never-) reassembled handshake message. Ported
// from process_handshake_msg.
func (c *Conn) processHandshakeMsg(hsType byte, body []byte, complete bool) {
	switch hsType {

	case hsServerHello:
		if !complete {
			c.fail("tls13: ServerHello too large")
			return
		}
		if c.state != stateWaitSH {
			c.fail("tls13: unexpected ServerHello")
			return
		}
		c.handleServerHello(body)

	case hsEncryptedExtensions:
		// Nothing here is acted on: ALPN was offered, and a server
		// that selected something other than http/1.1 would say so
		// here, but there is no content negotiation to react to it.

	case hsCertificate:
		if !complete {
			c.fail("tls13: certificate chain too large")
			return
		}
		c.handleCertificate(body)

	case hsCertificateVerify:
		if !complete {
			c.fail("tls13: CertificateVerify too large")
			return
		}
		c.handleCertificateVerify(body)

	case hsCertificateRequest:
		// Answered with an empty Certificate -- what a client with
		// no certificate sends -- but NOT here. RFC 8446 puts the
		// client's Certificate after the server's Finished, in the
		// client's flight, encrypted under the client handshake
		// key, and in the transcript after everything the server
		// sent; see handleServerFinished.
		if c.state == stateEstablished {
			c.fail("tls13: unexpected post-handshake CertificateRequest")
			return
		}
		if !complete || len(body) < 1 || body[0] != 0 {
			c.fail("tls13: bad CertificateRequest")
			return
		}
		c.certRequested = true

	case hsFinished:
		if !complete {
			c.fail("tls13: Finished too large")
			return
		}
		if c.state != stateWaitEncrypted && c.state != stateWaitFinished {
			c.fail("tls13: unexpected Finished")
			return
		}
		c.handleServerFinished(body)

	case hsNewSessionTicket:
		// Arrives after the handshake and is ignored: there is no
		// resumption here, so a ticket is something to store and
		// never use.

	case hsKeyUpdate:
		// Handled rather than ignored. A server that sends one has
		// already switched its own keys, so ignoring it means
		// every subsequent record fails to decrypt.
		if c.state != stateEstablished {
			c.fail("tls13: early KeyUpdate")
			return
		}
		UpdateTrafficSecret(&c.serverAPSecret)
		c.rxKey, c.rxIV = TrafficKeys(c.serverAPSecret)
		c.rxSeq = 0
		// request_update == 1 asks us to rekey our side too.
		if len(body) >= 1 && body[0] == 1 {
			sendHandshake(c, hsKeyUpdate, []byte{0})
			UpdateTrafficSecret(&c.clientAPSecret)
			c.txKey, c.txIV = TrafficKeys(c.clientAPSecret)
			c.txSeq = 0
		}

	default:
		// Unknown handshake types are hashed and skipped rather
		// than treated as fatal: the transcript stays correct,
		// which is what matters.
	}
}

// handleServerHello ported from tls.c's handle_server_hello.
func (c *Conn) handleServerHello(msg []byte) {
	r := newWireReader(msg)
	r.u16() // legacy_version
	random := r.bytes(32)
	if r.over {
		c.fail("tls13: truncated ServerHello")
		return
	}

	if bytes.Equal(random, hrrRandom[:]) {
		// Only happens if the server rejects every group offered,
		// and x25519 is universal. Named explicitly so the failure
		// is not a mystery if it ever does.
		c.fail("tls13: server asked for a different key exchange group")
		return
	}

	sidLen := int(r.u8())
	r.bytes(sidLen) // echoed session id, not checked

	suite := r.u16()
	r.u8() // legacy_compression_method

	if r.over {
		c.fail("tls13: truncated ServerHello")
		return
	}

	if suite != suiteChaCha20 {
		c.fail("tls13: server chose a cipher suite we did not offer")
		return
	}

	extTotal := int(r.u16())
	end := r.at + extTotal
	if end > len(msg) {
		c.fail("tls13: bad ServerHello extensions")
		return
	}

	var peer []byte
	gotVersion := false

	for r.at+4 <= end {
		extType := r.u16()
		extLen := int(r.u16())
		next := r.at + extLen
		if next > end {
			c.fail("tls13: bad extension length")
			return
		}

		switch extType {
		case extSupportedVersions:
			if r.u16() != 0x0304 {
				c.fail("tls13: server did not select TLS 1.3")
				return
			}
			gotVersion = true
		case extKeyShare:
			group := r.u16()
			klen := int(r.u16())
			if group != groupX25519 || klen != 32 {
				c.fail("tls13: server key share is not x25519")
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
		c.fail("tls13: server did not select TLS 1.3")
		return
	}
	if peer == nil {
		c.fail("tls13: server sent no key share")
		return
	}

	var peerArr [32]byte
	copy(peerArr[:], peer)
	shared := curve25519.X25519(c.priv, peerArr)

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
		c.fail("tls13: bad server key share")
		return
	}

	early := EarlySecret()
	c.handshakeSecret = HandshakeSecret(early, shared)

	// The transcript hash is taken as a SNAPSHOT: the running
	// transcript has to keep accumulating for the messages still to
	// come.
	snapshot := c.transcript
	var th [32]byte
	copy(th[:], snapshot.Sum(nil))

	c.clientHSSecret = DeriveSecret(c.handshakeSecret, "c hs traffic", th)
	c.serverHSSecret = DeriveSecret(c.handshakeSecret, "s hs traffic", th)

	c.rxKey, c.rxIV = TrafficKeys(c.serverHSSecret)
	c.rxSeq = 0
	c.rxEncrypted = true

	c.state = stateWaitEncrypted
}

// handleCertificate parses the Certificate message (RFC 8446 section
// 4.4.2) and records the chain as views into certBody -- which lives
// as long as the connection, so nothing is copied. Ported from
// handle_certificate.
func (c *Conn) handleCertificate(body []byte) {
	if len(body) < 1 {
		c.fail("tls13: truncated Certificate")
		return
	}

	at := 1 + int(body[0]) // certificate_request_context
	if at+3 > len(body) {
		c.fail("tls13: truncated Certificate")
		return
	}

	listLen := int(body[at])<<16 | int(body[at+1])<<8 | int(body[at+2])
	at += 3
	listEnd := at + listLen
	if listEnd > len(body) {
		c.fail("tls13: bad certificate list length")
		return
	}

	c.chain = nil

	for at+3 <= listEnd {
		clen := int(body[at])<<16 | int(body[at+1])<<8 | int(body[at+2])
		at += 3
		if at+clen > listEnd {
			c.fail("tls13: bad certificate length")
			return
		}

		if len(c.chain) < MaxChain {
			c.chain = append(c.chain, body[at:at+clen])
		} else {
			// More certificates than a real chain ever has.
			// Refusing beats silently ignoring the tail, since the
			// ignored part might be the one that mattered.
			c.fail("tls13: certificate chain too long")
			return
		}

		at += clen

		if at+2 > listEnd {
			c.fail("tls13: truncated certificate entry")
			return
		}
		extLen := int(body[at])<<8 | int(body[at+1])
		at += 2 + extLen
		if at > listEnd {
			c.fail("tls13: bad certificate extensions")
			return
		}
	}

	if len(c.chain) == 0 {
		c.fail("tls13: server sent an empty chain")
		return
	}

	// The leaf is parsed here because CertificateVerify -- the very
	// next message -- needs its public key.
	leaf, err := x509.Parse(c.chain[0])
	if err != nil {
		c.fail("tls13: unparseable server certificate: " + err.Error())
		return
	}
	c.leaf = leaf
	c.haveLeaf = true

	// The transcript through Certificate is what CertificateVerify
	// signs. Snapshot it now: by the time that message has been
	// reassembled it is itself in the running hash.
	snapshot := c.transcript
	copy(c.thCerts[:], snapshot.Sum(nil))
	c.haveThCerts = true

	// The chain is NOT verified here. It is verified after our
	// Finished has been sent -- see handleServerFinished. See
	// tls.c's handle_certificate for the full rationale (verifying
	// here is the textbook order and it is what this client used to
	// do; some servers close an idle socket before a slow chain
	// check finishes).
}

// parseECDSASignature splits an X.509/TLS ECDSA-Sig-Value (DER
// SEQUENCE{INTEGER r, INTEGER s}) into its two components. Trailing
// bytes after the two INTEGERs make the signature malformed, not
// something to silently ignore -- that closes a malleability path.
// handleCertificateVerify is the proof that the peer holds the leaf's
// private key (RFC 8446 section 4.4.3). Without this the chain means
// nothing: a chain is public, so anyone can replay one. Ported from
// handle_certificate_verify.
func (c *Conn) handleCertificateVerify(body []byte) {
	if !c.haveLeaf || !c.haveThCerts {
		c.fail("tls13: CertificateVerify before Certificate")
		return
	}
	if len(body) < 4 {
		c.fail("tls13: truncated CertificateVerify")
		return
	}

	alg := uint16(body[0])<<8 | uint16(body[1])
	siglen := int(uint16(body[2])<<8 | uint16(body[3]))
	if 4+siglen != len(body) {
		c.fail("tls13: bad CertificateVerify length")
		return
	}
	sig := body[4 : 4+siglen]

	// The signed content is a fixed preamble, then the transcript.
	// The 64 spaces and the context string exist to make this
	// signature useless in any other protocol.
	signedContent := make([]byte, 0, 64+33+1+HashLen)
	for i := 0; i < 64; i++ {
		signedContent = append(signedContent, 0x20)
	}
	signedContent = append(signedContent, "TLS 1.3, server CertificateVerify"...)
	signedContent = append(signedContent, 0x00)
	signedContent = append(signedContent, c.thCerts[:]...)

	hash := sha256.Sum256(signedContent)

	switch alg {

	case 0x0804: // rsa_pss_rsae_sha256
		if c.leaf.KeyAlg != x509.KeyRSA {
			c.fail("tls13: signature algorithm does not match the key")
			return
		}
		if !rsa.VerifyPSSSHA256(c.leaf.RSAModulus, c.leaf.RSAExponent, sig, hash) {
			c.fail("tls13: the server did not prove it holds its own key")
			return
		}

	case 0x0403: // ecdsa_secp256r1_sha256
		if c.leaf.KeyAlg != x509.KeyECP256 || len(c.leaf.ECPoint) != 65 {
			c.fail("tls13: signature algorithm does not match the key")
			return
		}
		r, s, err := ecdsaSplit(sig)
		if err != nil {
			c.fail("tls13: malformed ECDSA CertificateVerify: " + err.Error())
			return
		}
		if !ecdsa.Verify(ecdsa.P256, c.leaf.ECPoint, r, s, hash[:]) {
			c.fail("tls13: the server did not prove it holds its own key")
			return
		}

	// P-384 and Ed25519 keys. Offered so that a server whose key is
	// one of these can sign at all; without them the handshake ends
	// in an alert before anything was verified.
	case 0x0503: // ecdsa_secp384r1_sha384
		if c.leaf.KeyAlg != x509.KeyECP384 || len(c.leaf.ECPoint) != 97 {
			c.fail("tls13: signature algorithm does not match the key")
			return
		}
		r, s, err := ecdsaSplit(sig)
		if err != nil {
			c.fail("tls13: malformed ECDSA CertificateVerify: " + err.Error())
			return
		}
		h384 := sha384.Sum384(signedContent)
		if !ecdsa.Verify(ecdsa.P384, c.leaf.ECPoint, r, s, h384[:]) {
			c.fail("tls13: the server did not prove it holds its own key")
			return
		}

	case 0x0807: // ed25519
		// Signs the content itself, not a hash of it (RFC 8446
		// section 4.4.3, RFC 8032).
		if c.leaf.KeyAlg != x509.KeyEd25519 || len(c.leaf.ECPoint) != 32 {
			c.fail("tls13: signature algorithm does not match the key")
			return
		}
		if siglen != 64 || !ed25519.Verify(c.leaf.ECPoint, signedContent, sig) {
			c.fail("tls13: the server did not prove it holds its own key")
			return
		}

	// PKCS#1 v1.5 is NOT accepted here, even though certificates use
	// it constantly. TLS 1.3 forbids it for handshake signatures
	// (RFC 8446 section 4.4.3).
	default:
		c.fail("tls13: unsupported CertificateVerify algorithm")
	}
}

// handleServerFinished verifies the server's Finished, derives
// application secrets, sends the client's flight (an empty
// Certificate if one was requested, then Finished), switches to
// application traffic keys, and ONLY THEN verifies the certificate
// chain (or pin) -- with the client's Finished already on the wire,
// so the server is not left waiting on a slow verification. Every
// step here is in the exact order tls.c's handle_server_finished
// uses; see tls.c's own comment for why (the chain check used to run
// before the client's Finished, and some real servers close an idle
// socket before it finishes).
func (c *Conn) handleServerFinished(msg []byte) {
	if len(msg) != HashLen {
		c.fail("tls13: bad Finished length")
		return
	}

	// verify_data covers the transcript UP TO but NOT INCLUDING this
	// message -- and by now this message is already in the running
	// hash, header and all. That is why thPreMsg exists: it was
	// copied before the header went in.
	snapshot := c.thPreMsg
	var thBefore [32]byte
	copy(thBefore[:], snapshot.Sum(nil))

	expect := Finished(c.serverHSSecret, thBefore)
	if !constantTimeEqual(expect[:], msg) {
		// Either the server is not who it shares a secret with, or
		// the schedule is wrong.
		c.fail("tls13: server Finished did not verify")
		return
	}

	// The server must have sent a certificate and proved it holds
	// the matching key. Reaching Finished without both means it
	// skipped a message, and continuing would authenticate nothing.
	// The CHAIN is checked below, after our Finished goes out.
	if !c.haveLeaf {
		c.fail("tls13: server never sent a certificate")
		return
	}

	// Application secrets come from the transcript THROUGH the
	// server Finished -- which is now current, since it was added
	// before this function ran.
	snapshot2 := c.transcript
	var thAfter [32]byte
	copy(thAfter[:], snapshot2.Sum(nil))

	c.masterSecret = MasterSecret(c.handshakeSecret)
	c.clientAPSecret = DeriveSecret(c.masterSecret, "c ap traffic", thAfter)
	c.serverAPSecret = DeriveSecret(c.masterSecret, "s ap traffic", thAfter)

	// The client's own Finished is sent under the HANDSHAKE keys and
	// covers the same transcript, so it has to go out before the
	// transmit keys are switched.
	c.txKey, c.txIV = TrafficKeys(c.clientHSSecret)
	c.txSeq = 0
	c.txEncrypted = true

	// A requested client Certificate comes first, empty, and is part
	// of what our Finished covers -- but not of the application
	// secrets above, which RFC 8446 section 7.1 takes from the
	// transcript through the SERVER's Finished.
	var thFin [32]byte
	if c.certRequested {
		sendHandshake(c, hsCertificate, []byte{0, 0, 0, 0}) // ctx len 0, list len 0
		if c.state == stateError {
			return
		}
		snapshot3 := c.transcript
		copy(thFin[:], snapshot3.Sum(nil))
	} else {
		thFin = thAfter
	}

	verify := Finished(c.clientHSSecret, thFin)
	sendHandshake(c, hsFinished, verify[:])
	if c.state == stateError {
		return
	}

	c.txKey, c.txIV = TrafficKeys(c.clientAPSecret)
	c.txSeq = 0
	c.rxKey, c.rxIV = TrafficKeys(c.serverAPSecret)
	c.rxSeq = 0

	// NOW the chain, with our Finished already on the wire so the
	// server is not waiting on us while this runs.
	//
	// Or, in pin mode, the leaf's public key against the pin.
	// CertificateVerify has already proved the peer holds that key,
	// so a matching pin is the same server as last time.
	if c.pinFunc != nil {
		fp := sha256.Sum256(c.leaf.SPKI)
		ok, reason := c.pinFunc(c.host, fp)
		if !ok {
			if reason == "" {
				reason = "tls13: certificate does not match its pin"
			}
			c.fail(reason)
			return
		}
		c.chainOk = true
	} else {
		if err := VerifyChain(c.chain, c.host, c.verifyNow, c.findRoot); err != nil {
			c.fail(err.Error())
			return
		}
		c.chainOk = true
	}

	c.state = stateEstablished
}
