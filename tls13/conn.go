// Package tls13 is a TLS 1.3 client and server, both driven through one
// connection type, ConnT. New makes a client and NewServer a server;
// the record layer, reassembly and keys are shared, and only the
// message handling (handshake.go, serverhandshake.go) depends on the
// role.
//
// ConnT never touches a socket. Ciphertext goes in through
// ProcessIncoming, and bytes for the transport are returned by
// ProcessIncoming, Start, Send and Close.
//
// There is one cipher suite, TLS_CHACHA20_POLY1305_SHA256, and one
// group, x25519. A peer that does not offer them gets an error, not a
// fallback.
//
// Mutual authentication is mandatory and cannot be switched off: the
// server always requests a client certificate, and each side verifies
// the other's chain and CertificateVerify. SetVerify and SetClientCert
// must be called before Start, and SetClientVerify before a server's
// first ClientHello.
//
// Not implemented: session resumption, 0-RTT, and HelloRetryRequest
// (reported as an error). KeyUpdate is handled but never originated.
package tls13

import (
	"crypto/rand"
	"errors"
	"slices"
	"strconv"

	"github.com/s48/tls/crypto/curve25519"
	"github.com/s48/tls/crypto/sha256"
)

// TlsStatusT is a connection's coarse lifecycle state. The
// finer-grained connStateT is kept in step with it.
type TlsStatusT uint8

const (
	StatusHandshaking TlsStatusT = iota
	StatusEstablished
	StatusClosed
	StatusFailed
)

func (s TlsStatusT) String() string {
	switch s {
	case StatusHandshaking:
		return "handshaking"
	case StatusEstablished:
		return "established"
	case StatusClosed:
		return "closed"
	case StatusFailed:
		return "failed"
	default:
		return "unknown"
	}
}

type connStateT uint8

// Each state before stateEstablished accepts exactly one handshake
// message type; anything else fails the connection. The order is part
// of what the handshake authenticates: a second Certificate accepted
// after CertificateVerify, say, would replace a proven chain with an
// unproven one.
const (
	stateInit            connStateT = iota // client only: before Start
	stateWaitCH                            // server only: NewServer's initial state
	stateWaitSH                            // client only: ClientHello sent, waiting on ServerHello
	stateWaitEE                            // client only: waiting on EncryptedExtensions
	stateWaitCertRequest                   // client only: waiting on CertificateRequest
	stateWaitCert                          // shared: waiting on the peer's Certificate
	stateWaitCertVerify                    // shared: waiting on the peer's CertificateVerify
	stateWaitFinished                      // shared: waiting on the peer's Finished
	stateEstablished                       // shared
	stateClosed                            // shared
	stateError                             // shared
)

// ConnT is one TLS 1.3 connection, in the role given by amServer. It is
// large, mostly because of its reassembly buffer.
type ConnT struct {
	amServer bool
	state    connStateT

	outBufs [][]byte // bytes queued for the transport, drained by drainOut
	appBuf  []byte   // decrypted application data queued, drained by ProcessIncoming

	err error

	status TlsStatusT

	// peerAuthOk reports whether the peer is authenticated. Sending and
	// delivering application data require both Established() and this, as
	// two explicit conditions, so that deferring authentication can never
	// quietly become skipping it.
	peerAuthOk bool

	// This side's ephemeral X25519 keypair.
	priv, pub [32]byte

	// Our own identity, from NewServer or SetClientCert. haveOwnCert is
	// only used by a client, to check that SetClientCert was called.
	ownCertDER  [][]byte
	ownCertSeed [32]byte
	haveOwnCert bool

	// How to verify the peer's chain, from SetVerify or SetClientVerify.
	peerVerifyNow   int64
	peerFindRoot    RootFinderT
	peerFindRootSet bool

	// What CertificateVerify needs from the Certificate message before it:
	// the peer's public key and the transcript hash through Certificate.
	peerKey      peerKeyT
	havePeerLeaf bool
	thPeerCerts  []byte

	// peerCertVerified reports whether the peer's CertificateVerify
	// signature checked out. The Finished handlers fail without it.
	peerCertVerified bool

	// thPreMsg is the transcript as it was before the current handshake
	// message, which is what a Finished message covers.
	transcript sha256.DigestT
	thPreMsg   sha256.DigestT

	// Key schedule.
	handshakeSecret, masterSecret  [32]byte
	clientHSSecret, serverHSSecret [32]byte
	clientAPSecret, serverAPSecret [32]byte

	// Record protection.
	rx, tx                   trafficKeysT
	rxEncrypted, txEncrypted bool

	nRecords   uint32
	nHSMsgs    uint32
	lastHSType byte

	// Handshake message reassembly: one buffer, sized for the largest
	// incoming message.
	hsBodyArr   [maxCert]byte
	hsBody      *writeBufferT
	hsHeader    [4]byte
	hsHeaderLen int
	hsInBody    bool
	hsType      byte
	hsNeed      int
	hsAccum     int

	host string

	// Client only, as is peerChainErr.
	clientRandom, sessionID [32]byte

	// peerChainErr is the result of verifying the server's chain.
	// handleCertificate sets it and handleServerFinished acts on it.
	peerChainErr error
}

// New creates a client connection to host, the name the server's
// certificate must match.
func New(host string) *ConnT {
	c := &ConnT{host: host, state: stateInit, amServer: false}
	c.init()
	return c
}

// NewServer creates a server connection that presents certDER (leaf
// first) and signs with the Ed25519 seed matching the leaf's public
// key. There is no Start: the handshake begins when ProcessIncoming
// delivers a ClientHello.
func NewServer(certDER [][]byte, seed [32]byte) *ConnT {
	s := &ConnT{state: stateWaitCH, amServer: true}
	s.init()
	s.ownCertDER = certDER
	s.ownCertSeed = seed
	s.haveOwnCert = true
	s.transcript = *sha256.New()
	return s
}

// init sets up the reassembly buffer over its backing array.
func (core *ConnT) init() {
	core.hsBody = newWriteBuffer(core.hsBodyArr[:])
}

// SetVerify configures verification of the server's certificate. now is
// Unix seconds; 0 means the clock is not set, which makes verification
// fail. Client only.
func (core *ConnT) SetVerify(now int64, findRoot RootFinderT) {
	if core.amServer {
		core.fail("tls13: SetVerify called on a server connection")
		return
	}
	core.setPeerVerify(now, findRoot)
}

// SetClientVerify configures verification of the client's certificate.
// now is as for SetVerify. Server only.
func (core *ConnT) SetClientVerify(now int64, findRoot RootFinderT) {
	if !core.amServer {
		core.fail("tls13: SetClientVerify called on a client connection")
		return
	}
	core.setPeerVerify(now, findRoot)
}

// setPeerVerify is the body that SetVerify and SetClientVerify share.
func (core *ConnT) setPeerVerify(now int64, findRoot RootFinderT) {
	core.peerVerifyNow = now
	core.peerFindRoot = findRoot
	core.peerFindRootSet = findRoot != nil
}

// SetClientCert configures the certificate a client presents: certDER
// is leaf first, and seed is its Ed25519 private key. Client only.
func (core *ConnT) SetClientCert(certDER [][]byte, seed [32]byte) {
	if core.amServer {
		core.fail("tls13: SetClientCert called on a server connection")
		return
	}
	core.ownCertDER = certDER
	core.ownCertSeed = seed
	core.haveOwnCert = true
}

// Start returns the ClientHello to write to the transport. It fails
// unless SetVerify and SetClientCert were called first. Client only.
func (core *ConnT) Start() ([]byte, error) {
	if core.amServer {
		core.fail("tls13: Start called on a server connection")
		return core.drainOut(), core.Err()
	}
	if !core.peerFindRootSet {
		return nil, errors.New("tls13: SetVerify must be configured")
	}
	if !core.haveOwnCert {
		return nil, errors.New("tls13: SetClientCert must be configured")
	}

	_, err := rand.Read(core.clientRandom[:])
	if err != nil {
		return nil, err
	}
	_, err = rand.Read(core.sessionID[:])
	if err != nil {
		return nil, err
	}
	_, err = rand.Read(core.priv[:])
	if err != nil {
		return nil, err
	}
	core.pub = curve25519.X25519PublicKey(core.priv)

	core.transcript = *sha256.New()

	var bodyArr [maxHSMsg]byte
	w := newWriteBuffer(bodyArr[:])
	buildClientHello(core, w)
	if w.over {
		core.fail("tls13: ClientHello did not fit")
		return core.drainOut(), core.err
	}

	core.sendHandshake(hsClientHello, w.Bytes())
	if core.Failed() {
		return core.drainOut(), core.Err()
	}

	// The dummy ChangeCipherSpec of middlebox compatibility mode. Not part
	// of the transcript.
	core.sendRecord(recChangeCipherSpec, []byte{1})
	if core.Failed() {
		return core.drainOut(), core.Err()
	}

	core.state = stateWaitSH
	return core.drainOut(), nil
}

// Progress reports handshake progress, for diagnosing a flight that
// never completes.
func (core *ConnT) Progress() (records, msgs uint32, lastType byte, state byte) {
	return core.nRecords, core.nHSMsgs, core.lastHSType, byte(core.state)
}

func (core *ConnT) Failed() bool      { return core.status == StatusFailed }
func (core *ConnT) Closed() bool      { return core.status == StatusClosed }
func (core *ConnT) Established() bool { return core.status == StatusEstablished }

// Err is nil unless something went wrong.
func (core *ConnT) Err() error {
	if core.status != StatusFailed {
		return nil
	}
	return core.err
}

// fail records why the connection failed and ends it without telling
// the peer. It is for local errors and for failures the peer reported;
// when the peer is what went wrong, use abort.
func (core *ConnT) fail(why string) {
	if core.status == StatusFailed {
		return
	}
	core.status = StatusFailed
	core.err = errors.New(why)
	core.state = stateError
}

// abort is fail preceded by a fatal alert to the peer, under whatever
// keys are current, as RFC 8446 section 6.2 requires.
func (core *ConnT) abort(alert byte, why string) {
	if !core.Failed() {
		core.sendAlert(alertLevelFatal, alert)
	}
	core.fail(why)
}

// markClosed ends the connection in an orderly way.
func (core *ConnT) markClosed() {
	core.status = StatusClosed
	core.state = stateClosed
}

// markEstablished sets only status; its callers set state themselves.
func (core *ConnT) markEstablished() { core.status = StatusEstablished }

// drainOut returns and clears the bytes queued for the transport
// since the last drain.
func (core *ConnT) drainOut() []byte {
	out := slices.Concat(core.outBufs...)
	core.outBufs = nil
	return out
}

// drainApp returns and clears the decrypted application data queued
// since the last drain.
func (core *ConnT) drainApp() []byte {
	app := core.appBuf
	core.appBuf = nil
	return app
}

// Status reports the connection's coarse lifecycle state.
func (core *ConnT) Status() TlsStatusT { return core.status }

// Send encrypts appData and returns the bytes to write to the
// transport. It fails before the handshake completes. See peerAuthOk
// for why two conditions are checked.
func (core *ConnT) Send(appData []byte) ([]byte, error) {
	if !core.Established() || !core.peerAuthOk {
		return nil, errors.New("tls13: connection is not established")
	}
	// 'index' is the next part to send.
	for index := 0; index < len(appData); {
		n := len(appData) - index
		if 16384 < n {
			n = 16384
		}
		core.sendRecord(recApplicationData, appData[index:index+n])
		index += n
		if core.Failed() {
			return core.drainOut(), core.err
		}
	}
	return core.drainOut(), nil
}

// Close returns a close_notify to write to the transport, which may be
// closed immediately after.
func (core *ConnT) Close() ([]byte, error) {
	if core.Established() {
		core.sendAlert(alertLevelWarning, alertCloseNotify)
	}
	failed := core.Failed()
	core.markClosed()
	if failed {
		return core.drainOut(), core.err
	}
	return core.drainOut(), nil
}

// sendRecord queues one record, encrypted if transmit keys are active.
func (core *ConnT) sendRecord(recType byte, body []byte) {
	if core.Failed() {
		return
	}

	if !core.txEncrypted {
		header, err := plaintextRecordBytes(recType, len(body))
		if err != nil {
			core.fail(err.Error())
			return
		}
		core.outBufs = append(core.outBufs, header, body)
		return
	}

	out, err := sealRecord(&core.tx, recType, body)
	if err != nil {
		core.fail(err.Error())
		return
	}
	core.outBufs = append(core.outBufs, out...)
}

func (core *ConnT) sendAlert(level, desc byte) {
	core.sendRecord(recAlert, []byte{level, desc})
}

// sendHandshake adds the 4-byte handshake header to body, adds the
// result to the transcript, and sends it. The transcript covers
// messages, not record framing.
func (core *ConnT) sendHandshake(hsType byte, body []byte) {
	if maxHSMsg < len(body) {
		core.fail("tls13: handshake message too large")
		return
	}

	msg := make([]byte, 4+len(body))
	msg[0] = hsType
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)

	core.transcript.Write(msg)

	core.sendRecord(recHandshake, msg)
}

// ProcessIncoming processes the complete TLS records at the front of
// data. It returns bytes to write to the transport, decrypted
// application data, the number of unprocessed trailing bytes of data,
// and an error if the connection failed.
//
// The caller must prepend the trailing bytes to what it passes next,
// and must write the returned bytes even when there is an error, as
// they include the alert.
//
// 'index' is the next data to process.
func (core *ConnT) ProcessIncoming(data []byte) ([]byte, []byte, int, error) {
	index := 0
	for index < len(data) && !core.Failed() && !core.Closed() {
		n := core.processIncomingMessage(data[index:])
		if n == 0 {
			break
		}
		index += n
	}
	return core.drainOut(), core.drainApp(), len(data) - index, core.Err()
}

// processIncomingMessage processes the record at the front of data and
// returns the number of bytes that it took, or zero if the record is
// incomplete.
func (core *ConnT) processIncomingMessage(data []byte) int {
	if len(data) < 5 {
		return 0
	}
	bodyLen := int(data[3])<<8 | int(data[4])
	if maxRecord < bodyLen {
		core.abort(alertRecordOverflow, "tls13: oversized record")
		return 0
	}
	if len(data) < 5+bodyLen {
		return 0
	}

	recType := data[0]
	body := data[5 : 5+bodyLen]
	core.processRecord(recType, body)
	return 5 + bodyLen
}

// processRecord handles one complete record.
func (core *ConnT) processRecord(recType byte, body []byte) {

	if core.rxEncrypted && recType != recApplicationData {
		core.processPlaintextRecord(recType, body)
		return
	}

	if core.rxEncrypted {
		core.nRecords++

		innerType, plain, ok := openRecord(&core.rx, body)
		if !ok {
			// Enough detail to tell a failure just after a key change from
			// one in the middle of a stream.
			core.abort(alertBadRecordMAC, "tls13: record "+strconv.Itoa(int(core.nRecords))+
				" ("+strconv.Itoa(len(body))+" bytes, seq "+strconv.Itoa(int(core.rx.seq))+
				") failed to decrypt")
			return
		}
		recType = innerType
		body = plain

	} else if recType == recChangeCipherSpec {
		// Middlebox compatibility noise, which must not reach the
		// transcript.
		return
	}

	switch recType {

	case recHandshake:
		core.nRecords++
		core.feedHandshake(body)

	case recApplicationData:
		// Two conditions; see peerAuthOk.
		if !core.Established() || !core.peerAuthOk {
			core.abort(alertUnexpectedMessage, "tls13: early application data")
			return
		}
		if 0 < len(body) {
			core.appBuf = append(core.appBuf, body...)
		}

	case recAlert:
		if 2 <= len(body) {
			// close_notify is an orderly shutdown, and has to be answered
			// before the state changes, or the peer may wait for it.
			if body[1] == alertCloseNotify {
				if core.Established() {
					core.sendAlert(alertLevelWarning, alertCloseNotify)
				}
				core.markClosed()
				return
			}
			core.fail("tls13: peer sent alert " + strconv.Itoa(int(body[1])))
		} else {
			core.abort(alertDecodeError, "tls13: malformed alert")
		}

	default:
		core.abort(alertUnexpectedMessage, "tls13: unknown record type")
	}
}

// processPlaintextRecord handles a record that arrived unprotected
// after the peer's records should have been encrypted. Anyone on the
// path can forge one, so nothing in it can be acted on.
func (core *ConnT) processPlaintextRecord(recType byte, body []byte) {
	// Middlebox compatibility noise (RFC 8446 section 5): dropped, but
	// only in its one legal form and only before the peer's Finished.
	if recType == recChangeCipherSpec && !core.Established() &&
		len(body) == 1 && body[0] == 1 {
		return
	}

	// A peer that failed before it had keys can only say so in plaintext.
	// This is fatal even for close_notify; the alert only makes for a
	// better error message.
	if recType == recAlert && !core.Established() && core.rx.seq == 0 && 2 <= len(body) {
		core.fail("tls13: peer sent plaintext alert " + strconv.Itoa(int(body[1])))
		return
	}

	core.abort(alertUnexpectedMessage, "tls13: unexpected plaintext record")
}

// feedHandshake reassembles handshake messages, which may span records
// or share one, and dispatches them.  'index' is the next data to process.
func (core *ConnT) feedHandshake(p []byte) {
	index := 0
	for index < len(p) && !core.Failed() {

		if !core.hsInBody {
			take := 4 - core.hsHeaderLen
			if len(p)-index < take {
				take = len(p) - index
			}
			copy(core.hsHeader[core.hsHeaderLen:], p[index:index+take])
			core.hsHeaderLen += take
			index += take

			if core.hsHeaderLen < 4 {
				return
			}

			// Snapshot before the header goes in; see thPreMsg.
			core.thPreMsg = core.transcript

			core.transcript.Write(core.hsHeader[:])

			core.hsType = core.hsHeader[0]
			core.hsNeed = int(core.hsHeader[1])<<16 | int(core.hsHeader[2])<<8 | int(core.hsHeader[3])
			core.hsHeaderLen = 0
			core.hsAccum = 0
			core.hsInBody = true

			core.hsBody.Reset()
			if core.hsBody.Cap() < core.hsNeed {
				core.abort(alertHandshakeFailure, "tls13: handshake message too large")
				return
			}

			core.nHSMsgs++
			core.lastHSType = core.hsType

			if core.hsNeed == 0 {
				core.processHandshakeMsg(nil, len(p)-index)
				core.hsInBody = false
			}

			continue
		}

		take := core.hsNeed - core.hsAccum
		if len(p)-index < take {
			take = len(p) - index
		}

		core.transcript.Write(p[index : index+take])
		core.hsBody.Write(p[index : index+take]) // can't fail: hsNeed already checked against Cap()

		core.hsAccum += take
		index += take

		if core.hsAccum == core.hsNeed {
			core.processHandshakeMsg(core.hsBody.Bytes(), len(p)-index)
			core.hsInBody = false
			core.hsAccum = 0
		}
	}
}

// processHandshakeMsg handles KeyUpdate, which is the same in both
// roles, and dispatches anything else by role. trailing is how many
// more bytes of handshake data the record held.
func (core *ConnT) processHandshakeMsg(body []byte, trailing int) {
	// The receive keys change after each of these, so whatever follows has
	// to be in a new record (RFC 8446 section 5.1). Otherwise, plaintext
	// packed in behind a ServerHello would be treated as though it had been
	// encrypted.
	switch core.hsType {
	case hsClientHello, hsServerHello, hsFinished, hsKeyUpdate:
		if trailing != 0 {
			core.abort(alertUnexpectedMessage, "tls13: handshake data spans a key change")
			return
		}
	}

	if core.hsType == hsKeyUpdate {
		// The peer has already switched its own keys, so this cannot be
		// ignored.
		if core.state != stateEstablished {
			core.abort(alertUnexpectedMessage, "tls13: early KeyUpdate")
			return
		}
		if len(body) != 1 {
			core.abort(alertDecodeError, "tls13: bad KeyUpdate")
			return
		}
		if 1 < body[0] {
			core.abort(alertIllegalParameter, "tls13: bad KeyUpdate")
			return
		}
		rxSecret, txSecret := &core.serverAPSecret, &core.clientAPSecret
		if core.amServer {
			rxSecret, txSecret = &core.clientAPSecret, &core.serverAPSecret
		}
		UpdateTrafficSecret(rxSecret)
		TrafficKeys(*rxSecret, &core.rx)
		// request_update: rekey our side too.
		if body[0] == 1 {
			core.sendHandshake(hsKeyUpdate, []byte{0})
			UpdateTrafficSecret(txSecret)
			TrafficKeys(*txSecret, &core.tx)
		}
	} else if core.amServer {
		core.processServerHandshakeMsg(body)
	} else {
		core.processClientHandshakeMsg(body)
	}
}
