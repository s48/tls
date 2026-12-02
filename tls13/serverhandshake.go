// The server side of the handshake.

package tls13

import (
	"crypto/rand"
	"errors"
	"strconv"

	"github.com/s48/tls/crypto/curve25519"
	"github.com/s48/tls/crypto/ed25519"
	"github.com/s48/tls/internal/x509"
)

// processServerHandshakeMsg dispatches a handshake message received by
// a server.
func (core *ConnT) processServerHandshakeMsg(body []byte) {
	switch {

	case core.hsType == hsClientHello && core.state == stateWaitCH:
		core.handleClientHello(body)

	case core.hsType == hsCertificate && core.state == stateWaitCert:
		core.handleClientCertificate(body)

	case core.hsType == hsCertificateVerify && core.state == stateWaitCertVerify:
		core.handleCertificateVerify(body, certVerifyContextClient)

	case core.hsType == hsFinished && core.state == stateWaitFinished:
		core.handleClientFinished(body)

	default:
		core.abort(alertUnexpectedMessage, "tls13: unexpected handshake message "+strconv.Itoa(int(core.hsType)))
	}
}

// handleClientHello checks the ClientHello and sends the server's whole
// flight: ServerHello, EncryptedExtensions, CertificateRequest,
// Certificate, CertificateVerify and Finished.
func (core *ConnT) handleClientHello(body []byte) {
	// mTLS is mandatory; see the package comment.
	if !core.peerFindRootSet {
		core.fail("tls13: SetClientVerify must be configured")
		return
	}

	r := newReadBuffer(body)
	r.u16()     // legacy_version, ignored
	r.bytes(32) // client random; already in the transcript via feedHandshake

	sidLen := int(r.u8())
	sessionID := r.bytes(sidLen)

	suites := r.sub(int(r.u16()))
	suiteOK := false
	for 0 < suites.len() {
		if suites.u16() == suiteChaCha20 {
			suiteOK = true
		}
	}

	compression := r.bytes(int(r.u8()))

	if r.over || !suites.complete() {
		core.abort(alertDecodeError, "tls13: malformed ClientHello")
		return
	}
	if 32 < sidLen {
		core.abort(alertDecodeError, "tls13: ClientHello session id too long")
		return
	}
	if len(compression) != 1 || compression[0] != 0 {
		// RFC 8446 section 4.1.2: exactly one method, null.
		core.abort(alertIllegalParameter, "tls13: bad ClientHello compression methods")
		return
	}
	if !suiteOK {
		core.abort(alertHandshakeFailure, "tls13: client did not offer our cipher suite")
		return
	}

	exts := r.sub(int(r.u16()))
	if !r.complete() {
		core.abort(alertDecodeError, "tls13: bad ClientHello extensions")
		return
	}

	var peerKey []byte
	gotVersion := false
	gotSigAlgs := false
	sigAlgOK := false
	seen := &extensionTypesT{}

	for 0 < exts.len() {
		extType, ext, ok := readExtension(exts, seen)
		if !ok {
			core.abort(alertDecodeError, "tls13: bad ClientHello extensions")
			return
		}

		switch extType {
		case extSupportedVersions:
			versions := ext.sub(int(ext.u8()))
			for 0 < versions.len() {
				if versions.u16() == 0x0304 {
					gotVersion = true
				}
			}
			if !versions.complete() || !ext.complete() {
				core.abort(alertDecodeError, "tls13: bad supported_versions extension")
				return
			}

		case extSignatureAlgorithms:
			gotSigAlgs = true
			sigAlgOK, ok = readSigAlgs(ext)
			if !ok {
				core.abort(alertDecodeError, "tls13: bad signature_algorithms extension")
				return
			}

		case extKeyShare:
			shares := ext.sub(int(ext.u16()))
			for 0 < shares.len() {
				group := shares.u16()
				key := shares.bytes(int(shares.u16()))
				if group == groupX25519 && len(key) == 32 {
					peerKey = key
				}
			}
			if !shares.complete() || !ext.complete() {
				core.abort(alertDecodeError, "tls13: bad key_share extension")
				return
			}

		default:
			// RFC 8446 section 4.1.2: a server MUST ignore
			// extensions it does not recognize.
		}
	}

	// A client that omits supported_versions is doing TLS 1.2, which
	// this server does not speak.
	if !gotVersion {
		core.abort(alertProtocolVersion, "tls13: client did not offer TLS 1.3")
		return
	}
	if peerKey == nil {
		core.abort(alertHandshakeFailure, "tls13: client sent no x25519 key share")
		return
	}

	// Required of any client that wants certificate authentication (RFC
	// 8446 section 9.2). This server always signs with Ed25519.
	if !gotSigAlgs {
		core.abort(alertMissingExtension, "tls13: client sent no signature_algorithms")
		return
	}
	if !sigAlgOK {
		core.abort(alertHandshakeFailure, "tls13: client does not accept ed25519 signatures")
		return
	}

	// -- ephemeral keypair, shared secret, handshake secret --
	_, err := rand.Read(core.priv[:])
	if err != nil {
		core.fail("tls13: " + err.Error())
		return
	}
	core.pub = curve25519.X25519PublicKey(core.priv)
	shared := curve25519.X25519(core.priv, ([32]byte)(peerKey))

	// See allZero.
	if allZero(shared[:]) {
		core.abort(alertIllegalParameter, "tls13: bad client key share")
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
	w := newWriteBuffer(shBodyArr[:])
	buildServerHello(core, w, serverRandom, sessionID)
	if w.over {
		core.fail("tls13: ServerHello did not fit")
		return
	}
	core.sendHandshake(hsServerHello, w.Bytes())
	if core.Failed() {
		return
	}

	// -- handshake traffic secrets; both directions switch now --
	th := ([32]byte)(core.transcript.Sum())
	core.clientHSSecret = DeriveSecret(core.handshakeSecret, "c hs traffic", th)
	core.serverHSSecret = DeriveSecret(core.handshakeSecret, "s hs traffic", th)

	TrafficKeys(core.serverHSSecret, &core.tx)
	core.txEncrypted = true
	TrafficKeys(core.clientHSSecret, &core.rx)
	core.rxEncrypted = true

	// -- EncryptedExtensions --
	var eeBodyArr [maxHSMsg]byte
	w2 := newWriteBuffer(eeBodyArr[:])
	buildEncryptedExtensions(w2)
	if w2.over {
		core.fail("tls13: EncryptedExtensions did not fit")
		return
	}
	core.sendHandshake(hsEncryptedExtensions, w2.Bytes())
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

	// -- CertificateVerify signs the transcript through Certificate --
	thCerts := core.transcript.Sum()
	preamble := certificateVerifyPreamble(thCerts, certVerifyContextServer)
	sig := ed25519.Sign(core.ownCertSeed, preamble)
	core.sendHandshake(hsCertificateVerify, buildCertificateVerifyMsg(sig))
	if core.Failed() {
		return
	}

	// -- the server's own Finished --
	thBeforeOwnFinished := ([32]byte)(core.transcript.Sum())
	serverFinished := Finished(core.serverHSSecret, thBeforeOwnFinished)
	core.sendHandshake(hsFinished, serverFinished[:])
	if core.Failed() {
		return
	}

	// -- application secrets, from the transcript through our Finished --
	thAfter := ([32]byte)(core.transcript.Sum())
	core.masterSecret = MasterSecret(core.handshakeSecret)
	core.clientAPSecret = DeriveSecret(core.masterSecret, "c ap traffic", thAfter)
	core.serverAPSecret = DeriveSecret(core.masterSecret, "s ap traffic", thAfter)

	// Only tx: the client's Finished will use the handshake keys.
	TrafficKeys(core.serverAPSecret, &core.tx)

	core.state = stateWaitCert
}

// handleClientFinished verifies the client's Finished and that it
// authenticated with a certificate.
func (core *ConnT) handleClientFinished(msg []byte) {
	if len(msg) != HashLen {
		core.abort(alertDecodeError, "tls13: bad Finished length")
		return
	}

	// verify_data covers the transcript before this message.
	thBefore := ([32]byte)(core.thPreMsg.Sum())

	expect := Finished(core.clientHSSecret, thBefore)
	if !constantTimeEqual(expect[:], msg) {
		core.abort(alertDecryptError, "tls13: client Finished did not verify")
		return
	}

	TrafficKeys(core.clientAPSecret, &core.rx)

	// A client that declined, by sending an empty Certificate, ends up here
	// with neither. The chain itself was verified in
	// handleClientCertificate.
	if !core.havePeerLeaf || !core.peerCertVerified {
		core.abort(alertCertificateRequired, "tls13: client did not present a certificate")
		return
	}
	core.peerAuthOk = true

	core.state = stateEstablished
	core.markEstablished()
}

// handleClientCertificate parses the client's Certificate and verifies
// its chain at once, as the chain is a view into the reassembly buffer.
// An empty chain is a legal way to decline; handleClientFinished
// rejects it.
func (core *ConnT) handleClientCertificate(body []byte) {
	chain, err := parseCertificateList(body)
	if err != nil {
		core.abort(alertDecodeError, "tls13: "+err.Error())
		return
	}

	if len(chain) == 0 {
		// Declined, so there is no CertificateVerify to come.
		core.state = stateWaitFinished
		return
	}

	err = VerifyClientChain(chain, core.peerVerifyNow, core.peerFindRoot)
	if err != nil {
		core.abort(alertBadCertificate, err.Error())
		return
	}

	leaf, err := x509.Parse(chain[0])
	if err != nil {
		core.abort(alertBadCertificate, "tls13: unparseable client certificate: "+err.Error())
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

// serverHelloSuffix is the part of the ServerHello that never varies,
// from cipher_suite up to the public key in key_share. Unlike in a
// ClientHello, key_share is a single entry, not a list.
var serverHelloSuffix = []byte{
	0x13, 0x03, // cipher_suite: TLS_CHACHA20_POLY1305_SHA256
	0x00, // legacy_compression_method: null

	0x00, 0x2e, // extensions: length 46

	0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
	0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, // key_share: x25519, key length 32
}

// buildServerHello writes the ServerHello body into w, echoing the
// client's legacy_session_id.
func buildServerHello(core *ConnT, w *writeBufferT, serverRandom [32]byte, sessionID []byte) {
	w.u16(0x0303) // legacy_version, always TLS 1.2 here
	w.Write(serverRandom[:])

	w.u8(byte(len(sessionID)))
	w.Write(sessionID)

	w.Write(serverHelloSuffix)
	w.Write(core.pub[:]) // key_share's public key, the last bytes of the message
}

// buildEncryptedExtensions writes the EncryptedExtensions body: always
// an empty list.
func buildEncryptedExtensions(w *writeBufferT) {
	w.u16(0) // extensions: length 0
}

// certificateRequestMsg is the CertificateRequest body (RFC 8446
// section 4.3.2): an empty context and a signature_algorithms listing
// only Ed25519.
var certificateRequestMsg = []byte{
	0x00,       // certificate_request_context: length 0
	0x00, 0x08, // extensions: length 8
	0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07, // signature_algorithms: ed25519
}

var errCertificateTooLarge = errors.New("certificate message too large")

// buildCertificateMsg builds a Certificate message body (RFC 8446
// section 4.4.2) for certs, leaf first, with no extensions.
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

// buildCertificateVerifyMsg builds a CertificateVerify message body for
// an Ed25519 signature.
func buildCertificateVerifyMsg(sig [64]byte) []byte {
	out := make([]byte, 4+64)
	out[0], out[1] = 0x08, 0x07
	out[2], out[3] = 0, 64
	copy(out[4:], sig[:])
	return out
}
