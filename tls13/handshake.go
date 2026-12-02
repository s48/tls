package tls13

import (
	"bytes"
	"errors"
	"strconv"

	"github.com/s48/tls/crypto/curve25519"
	"github.com/s48/tls/crypto/ecdsa"
	"github.com/s48/tls/crypto/ed25519"
	"github.com/s48/tls/crypto/sha256"
	"github.com/s48/tls/crypto/sha384"
	"github.com/s48/tls/internal/x509"
)

// Extensions, groups, suites and signature algorithms.

const (
	extSupportedGroups     = 10
	extSignatureAlgorithms = 13
	extSupportedVersions   = 43
	extKeyShare            = 51

	groupX25519   = 0x001d
	suiteChaCha20 = 0x1303
	sigEd25519    = 0x0807
)

// The ServerHello.random that means HelloRetryRequest (RFC 8446 section
// 4.1.3).
var hrrRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// processClientHandshakeMsg dispatches a handshake message received by
// a client.
func (core *ConnT) processClientHandshakeMsg(body []byte) {
	switch {

	case core.hsType == hsServerHello && core.state == stateWaitSH:
		core.handleServerHello(body)

	case core.hsType == hsEncryptedExtensions && core.state == stateWaitEE:
		core.handleEncryptedExtensions(body)

	case core.hsType == hsCertificateRequest && core.state == stateWaitCertRequest:
		// Answered later, in handleServerFinished.
		core.handleCertificateRequest(body)

	case core.hsType == hsCertificate && core.state == stateWaitCertRequest:
		// Legal in TLS, but here it means a server without mTLS.
		core.abort(alertHandshakeFailure, "tls13: server did not request a client certificate (mTLS is mandatory)")

	case core.hsType == hsCertificate && core.state == stateWaitCert:
		core.handleCertificate(body)

	case core.hsType == hsCertificateVerify && core.state == stateWaitCertVerify:
		core.handleCertificateVerify(body, certVerifyContextServer)

	case core.hsType == hsFinished && core.state == stateWaitFinished:
		core.handleServerFinished(body)

	case core.hsType == hsNewSessionTicket && core.state == stateEstablished:
		// Ignored: there is no resumption.

	default:
		core.abort(alertUnexpectedMessage, "tls13: unexpected handshake message "+strconv.Itoa(int(core.hsType)))
	}
}

// allZero reports whether every byte of b is zero. An X25519 shared
// secret is all-zero exactly when the peer's public key has small
// order, and must be rejected.
func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// constantTimeEqual reports whether a and b are equal, in time
// independent of where they differ.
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

// The extension types read so far from one extensions block, which
// RFC 8446 section 4.2 forbids repeating. A block has few extensions,
// so a list does.
type extensionTypesT struct {
	types []uint16
}

// add adds extType, returning false if it is already there.
func (seen *extensionTypesT) add(extType uint16) bool {
	for _, t := range seen.types {
		if t == extType {
			return false
		}
	}
	seen.types = append(seen.types, extType)
	return true
}

// readExtension reads the next extension out of an extensions block.
// ok is false if it is truncated or repeats a type already in seen.
func readExtension(exts *readBufferT, seen *extensionTypesT) (extType uint16, ext *readBufferT, ok bool) {
	extType = exts.u16()
	ext = exts.sub(int(exts.u16()))
	if exts.over || !seen.add(extType) {
		return 0, nil, false
	}
	return extType, ext, true
}

// handleServerHello checks the ServerHello and derives the handshake
// keys.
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
	seen := &extensionTypesT{}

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
			// RFC 8446 section 4.2: a response to something we did not ask
			// for.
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

// handleEncryptedExtensions checks the server's EncryptedExtensions and
// acts on nothing in it. Of what our ClientHello asked for, only
// supported_groups may be answered here (RFC 8446 section 4.2).
func (core *ConnT) handleEncryptedExtensions(body []byte) {
	r := newReadBuffer(body)
	exts := r.sub(int(r.u16()))
	if !r.complete() {
		core.abort(alertDecodeError, "tls13: bad EncryptedExtensions")
		return
	}

	seen := &extensionTypesT{}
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
// may not send where it did: one we never offered, or one that does not
// belong in this message (RFC 8446 section 4.2).
func unexpectedExtensionAlert(extType uint16) byte {
	switch extType {
	case extSupportedVersions, extSupportedGroups, extSignatureAlgorithms, extKeyShare:
		return alertIllegalParameter
	}
	return alertUnsupportedExtension
}

// readSigAlgs parses a signature_algorithms extension. hasEd25519
// reports whether it lists Ed25519, the one algorithm we sign with; ok
// is false if it is malformed.
func readSigAlgs(ext *readBufferT) (hasEd25519, ok bool) {
	algs := ext.sub(int(ext.u16()))
	for 0 < algs.len() {
		if algs.u16() == sigEd25519 {
			hasEd25519 = true
		}
	}
	return hasEd25519, algs.complete() && ext.complete()
}

// handleCertificateRequest checks that the server will accept the
// Ed25519 signature sent in handleServerFinished (RFC 8446 section
// 4.3.2). Extensions here are requests, so unrecognized ones must be
// ignored.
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
	seen := &extensionTypesT{}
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

// parseCertificateList parses a Certificate message (RFC 8446 section
// 4.4.2), from either side, into its raw DER certificates, leaf first.
// Whether an empty chain is acceptable is up to the caller.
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
			// Refused, as an ignored tail might be what mattered.
			return nil, errors.New("certificate chain too long")
		}
		chain = append(chain, cert)
	}

	return chain, nil
}

// handleCertificate parses the server's Certificate and verifies its
// chain at once, as the chain is a view into the reassembly buffer. A
// verification failure is kept in peerChainErr until our own flight has
// been sent; see handleServerFinished.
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

	// See peerKeyT.
	core.peerKey = peerKeyT{
		alg:     leaf.KeyAlg,
		ecPoint: append([]byte(nil), leaf.ECPoint...),
	}
	core.havePeerLeaf = true

	// What CertificateVerify signs.
	core.thPeerCerts = core.transcript.Sum()

	core.state = stateWaitCertVerify
}

// The CertificateVerify context strings (RFC 8446 section 4.4.3).
const (
	certVerifyContextServer = "TLS 1.3, server CertificateVerify"
	certVerifyContextClient = "TLS 1.3, client CertificateVerify"
)

// certificateVerifyPreamble builds what a CertificateVerify signs (RFC
// 8446 section 4.4.3): 64 spaces, the context, a zero byte, and the
// transcript hash through Certificate.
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

// peerKeyT is a copy of the peer's public key, kept because
// CertificateVerify needs it after Certificate's buffer has been
// reused.
type peerKeyT struct {
	alg     x509.KeyAlgT
	ecPoint []byte
}

// verifyCertificateVerify checks a CertificateVerify from either side
// against the peer's public key (RFC 8446 section 4.4.3). On failure it
// also returns the alert to send.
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
		// Signs the content itself, not a hash of it.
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

// handleCertificateVerify checks the peer's proof that it holds the
// leaf's private key. Without it the chain, which is public, means
// nothing.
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

// handleServerFinished verifies the server's Finished, derives the
// application secrets, and sends our Certificate, CertificateVerify and
// Finished. Only then does it act on peerChainErr, so that the server
// can start on our chain without waiting for us to check its own.
func (core *ConnT) handleServerFinished(msg []byte) {
	if len(msg) != HashLen {
		core.abort(alertDecodeError, "tls13: bad Finished length")
		return
	}

	// verify_data covers the transcript before this message.
	thBefore := ([32]byte)(core.thPreMsg.Sum())

	expect := Finished(core.serverHSSecret, thBefore)
	if !constantTimeEqual(expect[:], msg) {
		core.abort(alertDecryptError, "tls13: server Finished did not verify")
		return
	}

	// Reaching Finished without both means that a message was skipped. The
	// chain itself was verified in handleCertificate.
	if !core.havePeerLeaf || !core.peerCertVerified {
		core.abort(alertUnexpectedMessage, "tls13: server never sent a certificate")
		return
	}

	// Application secrets come from the transcript through the server's
	// Finished, which is current now.
	thAfter := ([32]byte)(core.transcript.Sum())

	core.masterSecret = MasterSecret(core.handshakeSecret)

	// Our flight goes out under the handshake keys. It is covered by our
	// Finished but not by the application secrets.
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

	// Our flight is queued, so now the chain's trust can be acted on.
	if core.peerChainErr != nil {
		core.abort(alertBadCertificate, core.peerChainErr.Error())
		return
	}
	core.peerAuthOk = true

	core.state = stateEstablished
	core.markEstablished()
}
