// Package tls13 is a TLS 1.3 client and server: the record layer and
// the handshake, both driven through one connection type, ConnT. The
// client role was ported from the Zeitlos project's tls.c/tls.h --
// see that file's own header comment (reproduced in substance below)
// and docs/tls.md for the design rationale this port preserves. The
// server role has no C counterpart (zeitlos has no server) and is new
// design, structured the same way.
//
// -- one type, two roles --
//
// ConnT.amServer picks which role a given connection plays: New
// builds a client (amServer false), NewServer builds a server
// (amServer true). The record layer, handshake reassembly, and
// secrets/keys are identical either way; only the state machine's own
// states and the handshake-message dispatch
// (processClientHandshakeMsg/processServerHandshakeMsg, in
// handshake.go/serverhandshake.go) are genuinely role-specific. A few
// configuration methods (Start, SetVerify, SetClientCert,
// SetClientVerify) only make sense for one role -- calling one
// against the other fails gracefully via ConnT.fail rather than
// panicking, since that's a caller bug, not something a real peer can
// trigger.
//
// -- transport agnostic, on purpose --
//
// ConnT never touches a socket. Ciphertext arrives through
// ProcessIncoming and outgoing bytes come back as its return value,
// so the same connection can run against any transport; cmd/tlsclient
// and cmd/tlsserver wire it to a real net.Conn. Outgoing bytes
// accumulate in outBuf and decrypted application data in appBuf,
// both drained (returned, then
// cleared) by whichever public method -- ProcessIncoming, Send,
// Close, or Start -- just produced them.
//
// -- one suite, one group --
//
//	TLS_CHACHA20_POLY1305_SHA256 (0x1303)
//	x25519                       (0x001d)
//
// A peer that offers neither gets a clear error rather than a
// fallback.
//
// -- mutual authentication is mandatory, in both directions --
//
// A client ConnT verifies the server's chain (see verify.go) and its
// CertificateVerify signature before the handshake is allowed to
// complete; SetVerify MUST be called before Start, or Start refuses.
// The server always sends CertificateRequest, and a client ConnT
// always answers it with the certificate SetClientCert configured and
// a CertificateVerify proving it holds that certificate's key;
// SetClientCert MUST also be called before Start.
//
// A server ConnT always sends CertificateRequest and always requires
// the client's certificate to verify against the configured CA;
// SetClientVerify MUST be called before the first ClientHello arrives
// (see handleClientHello). There is deliberately no way to run this
// with verification, in either direction, switched off.
//
// -- what is not implemented --
//
//   - No session resumption or 0-RTT.
//   - No HelloRetryRequest. Detected and reported as an error.
//   - No renegotiation (not a TLS 1.3 concept).
//   - KeyUpdate IS handled, because a long-lived connection will get
//     one and ignoring it desynchronises the record layer.
package tls13

import (
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"tls13/crypto/curve25519"
	"tls13/crypto/sha256"
)

// TlsStatusT is a connection's coarse lifecycle state: still
// handshaking, established, closed, or failed. It is ConnT's own
// internal status field's type, and what Status exposes -- the same
// enum, not two translated between. The finer-grained "which message
// is expected next" state
// (connStateT) is role-specific and kept in step with status at the
// few points where it changes.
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
// message type (see processHandshakeMsg); anything else, including a
// type this implementation does not know, fails the connection. Both
// flights have a fixed order, and the order is part of what the
// handshake authenticates: a second Certificate accepted after
// CertificateVerify, say, would replace a proven chain with an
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

// ConnT is one TLS 1.3 connection, playing either role depending on
// amServer. It is large -- the record and certificate reassembly
// buffers dominate -- and, like tls_ctx_t, is meant to be used one
// connection at a time via New/NewServer, not shared.
type ConnT struct {
	amServer bool
	state    connStateT

	outBufs [][]byte // bytes queued for the transport, drained by drainOut
	appBuf []byte // decrypted application data queued, drained by ProcessIncoming

	err error

	status TlsStatusT // see TlsStatusT's own comment just above

	// peerAuthOk reports whether the peer's certificate chain has
	// verified -- mTLS being mandatory, this gates both sides the
	// same way. Write and inbound application-data delivery both gate
	// on Established() AND this, as two explicit conditions, never
	// collapsed into one, so that deferring authentication can never
	// quietly become skipping it.
	peerAuthOk bool

	// -- key exchange: this side's own ephemeral X25519 keypair. A
	// client ConnT generates it in Start; a server one generates it
	// in handleClientHello, fresh per connection either way. --
	priv, pub [32]byte

	// -- our own identity, to present to the peer during the
	// handshake's Certificate/CertificateVerify exchange. A server
	// ConnT's is fixed at construction (NewServer's certDER/seed); a
	// client one's is configured via SetClientCert and is mandatory
	// before Start -- haveOwnCert is what Start checks for that, and
	// is simply always true on a server ConnT, which has no
	// equivalent check to make. --
	ownCertDER  [][]byte
	ownCertSeed [32]byte
	haveOwnCert bool

	// -- verifying the PEER's certificate chain: SetVerify (client
	// role) and SetClientVerify (server role) both configure these
	// same fields, one authenticating the server, the other the
	// client. --
	peerVerifyNow   int64
	peerFindRoot    RootFinderT
	peerFindRootSet bool

	// -- the peer's certificate, once its Certificate message has
	// parsed and its chain has verified (both happen immediately, in
	// handleCertificate/handleClientCertificate -- see that comment
	// for why the chain itself is never stored here). peerKey is its
	// own small owned copy of just the public key (see peerKeyT's own
	// comment, in handshake.go), since that has to survive into the
	// next message (CertificateVerify). thPeerCerts is the transcript
	// hash through the Certificate message, which is what that
	// CertificateVerify signature covers. --
	peerKey         peerKeyT
	havePeerLeaf    bool
	thPeerCerts     []byte

	// peerCertVerified reports whether the peer's CertificateVerify
	// signature checked out -- set by handleCertificateVerify
	// (client role) / handleClientCertificateVerify (server role).
	// Reaching Finished with havePeerLeaf true but this still false
	// means a Certificate arrived with no matching CertificateVerify
	// -- a skipped message, not a benign absence -- and the Finished
	// handler on both sides must fail rather than treat the chain as
	// proven.
	peerCertVerified bool

	// -- transcript --
	//
	// thPreMsg is a snapshot of transcript taken immediately BEFORE
	// the current handshake message's header is added. A Finished
	// message's verify_data covers the transcript up to but NOT
	// including itself, and by the time a message has been
	// reassembled it is already in the running hash -- so this has
	// to be snapshotted before, not reconstructed after the fact.
	transcript sha256.DigestT
	thPreMsg   sha256.DigestT

	// -- schedule --
	handshakeSecret, masterSecret  [32]byte
	clientHSSecret, serverHSSecret [32]byte
	clientAPSecret, serverAPSecret [32]byte

	// -- record protection --
	rx, tx                   trafficKeysT
	rxEncrypted, txEncrypted bool

	nRecords   uint32
	nHSMsgs    uint32
	lastHSType byte

	// -- handshake message reassembly -- one buffer for every
	// incoming handshake message type, Certificate included, sized
	// for the largest of them (maxCert: a real certificate chain
	// routinely exceeds every other message here by a wide margin). --
	hsBodyArr   [maxCert]byte
	hsBody      *writeBufferT
	hsHeader    [4]byte
	hsHeaderLen int
	hsInBody    bool
	hsType      byte
	hsNeed      int
	hsAccum     int

	host string

	// -- key exchange -- client only
	clientRandom, sessionID [32]byte

	// peerChainErr holds the result of verifying the server's chain
	// -- computed eagerly in handleCertificate, but not acted on
	// until the end of handleServerFinished. See both functions' own
	// comments. Client only: a server's own flight always goes out
	// before it ever reads the client's certificate at all, simply
	// because of how the handshake is laid out, so it has nothing to
	// gain from deferring the same way.
	peerChainErr error
}

// New creates a client connection for host (used for SNI, and
// compared against the server's certificate during verification).
func New(host string) *ConnT {
	c := &ConnT{host: host, state: stateInit, amServer: false}
	c.init()
	return c
}

// NewServer creates a server connection presenting certDER (leaf
// first; just one self-signed leaf for now) and signing with the
// Ed25519 seed matching that leaf's public key.
//
// Unlike a client ConnT, there is no Start: a server never speaks
// first, so the handshake begins the moment ProcessIncoming delivers
// a ClientHello. There is also no SetVerify, since there is no client
// certificate to authenticate yet -- the identity to present is
// supplied here instead.
func NewServer(certDER [][]byte, seed [32]byte) *ConnT {
	s := &ConnT{state: stateWaitCH, amServer: true}
	s.init()
	s.ownCertDER = certDER
	s.ownCertSeed = seed
	s.haveOwnCert = true
	s.transcript = *sha256.New()
	return s
}

// init wires up the handshake reassembly buffer against its own
// backing array. Called by both New and NewServer, identically -- the
// one piece of their construction that never differed.
func (core *ConnT) init() {
	core.hsBody = newWriteBuffer(core.hsBodyArr[:])
}

// SetVerify configures certificate-chain verification of the SERVER's
// certificate. now is Unix seconds; 0 means the clock is not set,
// which chainverify treats as a hard failure rather than license to
// skip date checks. Must be called before Start. Client only.
func (core *ConnT) SetVerify(now int64, findRoot RootFinderT) {
	if core.amServer {
		core.fail("tls13: SetVerify called on a server connection")
		return
	}
	core.setPeerVerify(now, findRoot)
}

// SetClientVerify configures CA-chain verification of the CLIENT's
// certificate. MUST be called before the first ClientHello arrives --
// mutual TLS is mandatory, not optional. now is Unix seconds; see
// VerifyClientChain. Server only.
func (core *ConnT) SetClientVerify(now int64, findRoot RootFinderT) {
	if !core.amServer {
		core.fail("tls13: SetClientVerify called on a client connection")
		return
	}
	core.setPeerVerify(now, findRoot)
}

// setPeerVerify is the body SetVerify/SetClientVerify share. They
// stay separate, role-facing names -- which direction of
// authentication each configures is part of the public API's
// meaning, not an accident of duplication.
func (core *ConnT) setPeerVerify(now int64, findRoot RootFinderT) {
	core.peerVerifyNow = now
	core.peerFindRoot = findRoot
	core.peerFindRootSet = findRoot != nil
}

// SetClientCert configures the certificate a client ConnT presents in
// answer to the server's CertificateRequest (mTLS is mandatory, so
// this always arrives) -- certDER leaf-first, seed its Ed25519
// private key. Unrelated to SetVerify, which authenticates the
// SERVER, not us; both must be called before Start. Client only.
func (core *ConnT) SetClientCert(certDER [][]byte, seed [32]byte) {
	if core.amServer {
		core.fail("tls13: SetClientCert called on a server connection")
		return
	}
	core.ownCertDER = certDER
	core.ownCertSeed = seed
	core.haveOwnCert = true
}

// Start builds the ClientHello and returns the bytes to write to the
// transport. It refuses (returning an error and no bytes) unless both
// SetVerify and SetClientCert were called first. Client only.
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

	// The dummy ChangeCipherSpec of middlebox compatibility mode: not
	// part of the transcript, means nothing, exists so the exchange
	// looks like a TLS 1.2 resumption to things on the path.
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

// fail records why the connection failed and moves the state machine
// to its terminal error state -- both status (role-agnostic) and
// state (role-specific) at once, since there's only one type to keep
// them in step on.
//
// Nothing is sent to the peer: this is for a misused or broken local
// end, and for a peer that has already reported a failure of its own.
// When the peer is what went wrong, use abort.
func (core *ConnT) fail(why string) {
	if core.status == StatusFailed {
		return
	}
	core.status = StatusFailed
	core.err = errors.New(why)
	core.state = stateError
}

// abort is fail for an error the peer is to be told about, as RFC 8446
// section 6.2 requires, with a fatal alert under whatever keys are
// current. The alert is queued like any other output, so a caller has
// to write what ProcessIncoming returns even when it also returns an
// error.
func (core *ConnT) abort(alert byte, why string) {
	if !core.Failed() {
		core.sendAlert(alertLevelFatal, alert)
	}
	core.fail(why)
}

// markClosed is markEstablished's counterpart for the closed terminal
// state -- see that function's own comment for why state is set here
// too, directly, rather than by each call site the way stateEstablished
// is.
func (core *ConnT) markClosed() {
	core.status = StatusClosed
	core.state = stateClosed
}

// markEstablished only sets status: unlike fail/markClosed, every
// call site also sets state = stateEstablished explicitly right
// beside this call (see handleServerFinished/handleClientFinished),
// since establishing is the one terminal transition that always
// happens from a specific, already-known state rather than from
// anywhere.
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
// transport. It fails before the handshake completes.
//
// Checked as two explicit conditions -- Established() AND
// peerAuthOk -- deliberately never collapsed into one derived flag,
// so that deferring authentication (chain/pin verification on the
// client side; a client certificate on the server side) can never
// quietly become skipping it.
func (core *ConnT) Send(appData []byte) ([]byte, error) {
	if !core.Established() || !core.peerAuthOk {
		return nil, errors.New("tls13: connection is not established")
	}
	for 0 < len(appData) {
		n := len(appData)
		if 16384 < n {
			n = 16384
		}
		core.sendRecord(recApplicationData, appData[:n])
		appData = appData[n:]
		if core.Failed() {
			return core.drainOut(), core.err
		}
	}
	return core.drainOut(), nil
}

// Close sends close_notify and returns the bytes to write to the
// transport. The underlying transport may be closed immediately
// after; waiting for the peer's reply buys nothing here.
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

// sendRecord emits one record, encrypting it when transmit keys are
// active. Ported from tls.c's send_record. Role-agnostic: a ConnT
// calls this identically whichever role it's playing.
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

// sendHandshake wraps body in its 4-byte handshake header, feeds the
// whole thing to the transcript, and sends it. Ported from
// send_handshake.
//
// The transcript covers handshake MESSAGES, not records: headers in,
// record framing out.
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

// ProcessIncoming processes zero or more complete TLS records at the
// front of data, returning bytes to write back, any decrypted
// application data, the number of trailing bytes of data that were
// not part of a complete record, and an error if the connection
// failed -- in which case the bytes to write back still have to be
// written, as they include the alert telling the peer so. The caller
// must save those trailing bytes and prepend them
// to whatever it reads next before calling ProcessIncoming again.
func (core *ConnT) ProcessIncoming(data []byte) ([]byte, []byte, int, error) {
	for 0 < len(data) && !core.Failed() && !core.Closed() {
		remaining := core.processIncomingMessage(data)
		if len(remaining) == len(data) {
			break
		}
		data = remaining
	}
	return core.drainOut(), core.drainApp(), len(data), core.Err()
}

// processIncomingMessage processes the one complete record at the
// front of data, if data contains one, and returns data advanced past
// it. If data does not yet contain a full record (a 5-byte header
// plus its declared body length), it is returned completely
// unchanged -- the caller (ProcessIncoming) uses that to know nothing
// was consumed.
func (core *ConnT) processIncomingMessage(data []byte) []byte {
	if len(data) < 5 {
		return data
	}
	bodyLen := int(data[3])<<8 | int(data[4])
	if maxRecord < bodyLen {
		core.abort(alertRecordOverflow, "tls13: oversized record")
		return data
	}
	if len(data) < 5+bodyLen {
		return data
	}

	recType := data[0]
	body := data[5 : 5+bodyLen]
	core.processRecord(recType, body)
	return data[5+bodyLen:]
}

// processRecord handles one fully-reassembled record. Ported from
// tls.c's process_record.
func (core *ConnT) processRecord(recType byte, body []byte) {

	if core.rxEncrypted && recType != recApplicationData {
		core.processPlaintextRecord(recType, body)
		return
	}

	if core.rxEncrypted {
		core.nRecords++

		innerType, plain, ok := openRecord(&core.rx, body)
		if !ok {
			// Which record, how long, and under which keys. A tag
			// mismatch on the first record after a key change is a
			// different bug from one in the middle of a stream.
			core.abort(alertBadRecordMAC, fmt.Sprintf(
				"tls13: record %d (%d bytes, seq %d) failed to decrypt",
				core.nRecords, len(body), core.rx.seq))
			return
		}
		recType = innerType
		body = plain

	} else if recType == recChangeCipherSpec {
		// Middlebox compatibility noise. Legal at any point before
		// the handshake completes, means nothing, and must NOT
		// reach the transcript.
		return
	}

	switch recType {

	case recHandshake:
		core.nRecords++
		core.feedHandshake(body)

	case recApplicationData:
		// peerAuthOk as well as Established() -- see the comment on
		// Send for why this is never collapsed into one flag.
		if !core.Established() || !core.peerAuthOk {
			core.abort(alertUnexpectedMessage, "tls13: early application data")
			return
		}
		if 0 < len(body) {
			core.appBuf = append(core.appBuf, body...)
		}

	case recAlert:
		if 2 <= len(body) {
			// close_notify is an orderly shutdown, not a failure --
			// and it must be ANSWERED with one of our own before
			// the state changes, or the peer sits waiting for it
			// (OpenSSL's unwrap() blocks until the client replies).
			if body[1] == alertCloseNotify {
				if core.Established() {
					core.sendAlert(alertLevelWarning, alertCloseNotify)
				}
				core.markClosed()
				return
			}
			core.fail(fmt.Sprintf("tls13: peer sent alert %d", body[1]))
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

	// A peer that failed before it had keys can only say so in
	// plaintext. This is fatal either way, close_notify included; the
	// alert only makes for a better error message.
	if recType == recAlert && !core.Established() && core.rx.seq == 0 && 2 <= len(body) {
		core.fail(fmt.Sprintf("tls13: peer sent plaintext alert %d", body[1]))
		return
	}

	core.abort(alertUnexpectedMessage, "tls13: unexpected plaintext record")
}

// feedHandshake reassembles handshake bytes, which may span records
// and may be several messages in one record. Written as a streaming
// state machine rather than "reassemble a message then parse it"
// because a certificate chain is routinely larger than any buffer
// worth spending here, and it still has to reach the transcript byte
// for byte. Ported from tls.c's feed_handshake. Dispatches each
// reassembled message to processClientHandshakeMsg/
// processServerHandshakeMsg by amServer, the one genuinely
// role-specific thing this needs.
func (core *ConnT) feedHandshake(p []byte) {
	for 0 < len(p) && !core.Failed() {

		if !core.hsInBody {
			take := 4 - core.hsHeaderLen
			if len(p) < take {
				take = len(p)
			}
			copy(core.hsHeader[core.hsHeaderLen:], p[:take])
			core.hsHeaderLen += take
			p = p[take:]

			if core.hsHeaderLen < 4 {
				return
			}

			// Snapshot BEFORE the header goes into the running
			// hash. A Finished arriving later needs the transcript
			// as it stood at exactly this instant.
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
				core.processHandshakeMsg(nil, len(p))
				core.hsInBody = false
			}

			continue
		}

		take := core.hsNeed - core.hsAccum
		if len(p) < take {
			take = len(p)
		}

		core.transcript.Write(p[:take])
		core.hsBody.Write(p[:take]) // can't fail: hsNeed already checked against Cap()

		core.hsAccum += take
		p = p[take:]

		if core.hsAccum == core.hsNeed {
			core.processHandshakeMsg(core.hsBody.Bytes(), len(p))
			core.hsInBody = false
			core.hsAccum = 0
		}
	}
}

// processHandshakeMsg dispatches one reassembled message. trailing is
// how many more bytes of handshake data its record held.
//
// The key update handler is the same for server and client so we
// handle it here. Our rx direction always ratchets the peer's AP
// secret (serverAPSecret for a client, clientAPSecret for a server);
// our tx direction always ratchets our own.
func (core *ConnT) processHandshakeMsg(body []byte, trailing int) {
	// The receive keys change after each of these, so whatever follows
	// has to be in a new record, under the new keys (RFC 8446 section
	// 5.1). Otherwise, plaintext packed in behind a ServerHello would
	// be treated as though it had been encrypted.
	switch core.hsType {
	case hsClientHello, hsServerHello, hsFinished, hsKeyUpdate:
		if trailing != 0 {
			core.abort(alertUnexpectedMessage, "tls13: handshake data spans a key change")
			return
		}
	}

	if core.hsType == hsKeyUpdate {
		// Handled rather than ignored. A server that sends one has
		// already switched its own keys, so ignoring it means
		// every subsequent record fails to decrypt.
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
		// request_update == 1 asks us to rekey our side too.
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
