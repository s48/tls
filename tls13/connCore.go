// This file holds everything that is genuinely identical between a
// client connection (ClientConnT, conn.go) and a server connection
// (ServerConnT, serverconn.go): the record layer, handshake-message
// reassembly, and the handful of public methods (Send, Close,
// Status, Progress's counters) whose logic never actually depended
// on which side of the handshake they were running.
//
// Neither side ever calls out to a send/data callback or touches a
// transport: outgoing bytes accumulate in outBuf and decrypted
// application data in appBuf, both drained (returned, then cleared)
// by whichever public method -- ProcessIncoming, Send, Close, or
// ClientConnT's own Start -- just produced them. See tlsconn.go for
// the TlsConnT interface this makes both sides satisfy.
//
// What's NOT here, on purpose: the state machine's own constants and
// transition logic (a client speaks first via Start; a server never
// does, and the two sides have different state spaces entirely), and
// the handshake-message DISPATCH (what a fully-reassembled message
// actually causes to happen) -- both inherently role-specific, and
// kept on ClientConnT/ServerConnT themselves.
//
// connCoreT is embedded in both ClientConnT and ServerConnT, not the
// other way around, and it never holds a reference back to whichever
// one embeds it. The one genuinely role-specific thing the shared
// reassembly loop still needs -- what to do with a handshake message
// once it is complete -- is passed in as a plain function value on
// each call to feed, by ClientConnT.ProcessIncoming/
// ServerConnT.ProcessIncoming, rather than stored on connCoreT
// itself. That keeps the dependency pointing one way only:
// ClientConnT/ServerConnT use connCoreT, connCoreT never calls back
// into them. (Which buffer a message reassembles into used to be a
// second such function value, back when each side kept its own
// separate Certificate buffer; now that certBody lives here too,
// hsBufferFor is just a connCoreT method.)
package tls13

import (
	"errors"
	"fmt"

	"tls13/crypto/sha256"
	"tls13/internal/x509"
)

// dispatchHSFuncT handles one fully- (or, for an oversized skipped
// message, never-) reassembled handshake message. Genuinely
// role-specific (client and server dispatch completely different
// message sets), so -- unlike hsBufferFor, now a plain connCoreT
// method -- this still has to be passed in on each call to feed; see
// ClientConnT.ProcessIncoming/ServerConnT.ProcessIncoming, the only
// callers.
type dispatchHSFuncT func(hsType byte, body []byte, complete bool)

// TlsStatusT is a connection's coarse lifecycle state: still
// handshaking, established, closed, or failed. It is both
// connCoreT's own internal status field's type (below) and what
// TlsConnT.Status (tlsconn.go) exposes -- the same enum, not two
// translated between. The finer-grained "which message is expected
// next" state is role-specific (connStateT, serverStateT) and lives
// on ClientConnT/ServerConnT, which keep it in step with status at
// the few points where it changes.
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

// connCoreT holds the state and logic that is identical regardless of
// which side of the handshake is running: record protection in both
// directions, the running transcript hash, record and handshake
// reassembly, and the three public methods (Write, Close, and
// Progress's counters) whose bodies never actually touched
// role-specific state.
type connCoreT struct {
	outBuf []byte // bytes queued for the transport, drained by ProcessIncoming/Send/Close/Start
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

	// -- key exchange: this side's own ephemeral X25519 keypair.
	// ClientConnT generates it in Start; ServerConnT generates it in
	// handleClientHello, fresh per connection either way. --
	priv, pub [32]byte

	// -- our own identity, to present to the peer during the
	// handshake's Certificate/CertificateVerify exchange. ServerConnT's
	// is fixed at construction (NewServer's certDER/seed); ClientConnT's
	// is configured via SetClientCert and is mandatory before Start --
	// haveOwnCert is what Start checks for that, and is simply always
	// true on a ServerConnT, which has no equivalent check to make. --
	ownCertDER  [][]byte
	ownCertSeed [32]byte
	haveOwnCert bool

	// -- verifying the PEER's certificate chain: ClientConnT's
	// SetVerify and ServerConnT's SetClientVerify both configure these
	// same fields, one authenticating the server, the other the
	// client. --
	peerVerifyNow   int64
	peerFindRoot    RootFinderT
	peerFindRootSet bool

	// -- the peer's certificate chain, once its Certificate message
	// has parsed -- certBody/certBodyArr are where the bytes
	// physically live (routinely larger than any other handshake
	// message, hence their own buffer); peerChain is views into
	// certBodyArr, peerLeaf its parsed first entry. thPeerCerts is
	// the transcript hash through that Certificate message, which is
	// what the peer's CertificateVerify signature covers. --
	certBodyArr     [maxCert]byte
	certBody        bufferT
	peerChain       [][]byte
	peerLeaf        *x509.CertificateT
	havePeerLeaf    bool
	thPeerCerts     [32]byte
	haveThPeerCerts bool

	// peerCertVerified reports whether the peer's CertificateVerify
	// signature checked out -- set by handleCertificateVerify
	// (ClientConnT) / handleClientCertificateVerify (ServerConnT).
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
	rxKey, txKey             [32]byte
	rxIV, txIV               [12]byte
	rxSeq, txSeq             uint64
	rxEncrypted, txEncrypted bool

	// -- record reassembly --
	recHeader    [5]byte
	recHeaderLen int
	recWant      int
	recBodyArr   [maxRecord]byte
	recBody      bufferT

	nRecords   uint32
	nHSMsgs    uint32
	lastHSType byte

	// -- handshake message reassembly --
	hsBodyArr   [maxHSMsg]byte
	hsBody      bufferT
	hsHeader    [4]byte
	hsHeaderLen int
	hsInBody    bool
	hsType      byte
	hsNeed      int
	hsAccum     int
	hsSkipping  bool
	hsDst       bufferT // hsBody, or (for a Certificate message) certBody
}

// hsBufferFor picks which buffer an incoming handshake message of
// hsType reassembles into: a Certificate message -- mTLS being
// mandatory, both sides always receive one -- into its own larger
// buffer, since a real chain routinely exceeds the size worth giving
// every other message, and everything else into the general
// handshake-message buffer.
func (core *connCoreT) hsBufferFor(hsType byte) bufferT {
	if hsType == hsCertificate {
		return core.certBody
	}
	return core.hsBody
}

func (core *connCoreT) Failed() bool      { return core.status == StatusFailed }
func (core *connCoreT) Closed() bool      { return core.status == StatusClosed }
func (core *connCoreT) Established() bool { return core.status == StatusEstablished }

// Err is nil unless something went wrong.
func (core *connCoreT) Err() error {
	if core.status != StatusFailed {
		return nil
	}
	return core.err
}

func (core *connCoreT) fail(why string) {
	if core.status == StatusFailed {
		return
	}
	core.status = StatusFailed
	core.err = errors.New(why)
}

func (core *connCoreT) markClosed()      { core.status = StatusClosed }
func (core *connCoreT) markEstablished() { core.status = StatusEstablished }

// init wires up the three reassembly buffers against their own
// backing arrays. Called by both New and NewServer, identically --
// the one piece of their construction that never differed.
func (core *connCoreT) init() {
	core.recBody = newFixedBuf(core.recBodyArr[:])
	core.hsBody = newFixedBuf(core.hsBodyArr[:])
	core.certBody = newFixedBuf(core.certBodyArr[:])
}

// drainOut returns and clears the bytes queued for the transport
// since the last drain.
func (core *connCoreT) drainOut() []byte {
	out := core.outBuf
	core.outBuf = nil
	return out
}

// drainApp returns and clears the decrypted application data queued
// since the last drain.
func (core *connCoreT) drainApp() []byte {
	app := core.appBuf
	core.appBuf = nil
	return app
}

// Status reports the connection's coarse lifecycle state.
func (core *connCoreT) Status() TlsStatusT { return core.status }

// Send encrypts appData and returns the bytes to write to the
// transport. It fails before the handshake completes.
//
// Checked as two explicit conditions -- Established() AND
// peerAuthOk -- deliberately never collapsed into one derived flag,
// so that deferring authentication (chain/pin verification on the
// client side; a client certificate on the server side) can never
// quietly become skipping it.
func (core *connCoreT) Send(appData []byte) ([]byte, error) {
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
func (core *connCoreT) Close() ([]byte, error) {
	if core.Established() {
		core.sendAlert(1, 0) // warning, close_notify
	}
	failed := core.Failed()
	core.markClosed()
	if failed {
		return core.drainOut(), core.err
	}
	return core.drainOut(), nil
}

// progress reports the counters behind Progress; the state byte
// itself is role-specific (ClientConnT and ServerConnT each have their
// own notion of which handshake message is expected next) and is
// appended by their own Progress methods.
func (core *connCoreT) progress() (records, msgs uint32, lastType byte) {
	return core.nRecords, core.nHSMsgs, core.lastHSType
}

// sendRecord emits one record, encrypting it when transmit keys are
// active. Ported from tls.c's send_record. Role-agnostic: a
// ClientConnT and a ServerConnT call this identically.
func (core *connCoreT) sendRecord(recType byte, body []byte) {
	if core.Failed() {
		return
	}

	if !core.txEncrypted {
		out, err := plaintextRecordBytes(recType, body)
		if err != nil {
			core.fail(err.Error())
			return
		}
		core.outBuf = append(core.outBuf, out...)
		return
	}

	out, err := sealRecord(core.txKey, core.txIV, core.txSeq, recType, body)
	if err != nil {
		core.fail(err.Error())
		return
	}
	core.txSeq++
	core.outBuf = append(core.outBuf, out...)
}

func (core *connCoreT) sendAlert(level, desc byte) {
	core.sendRecord(recAlert, []byte{level, desc})
}

// sendHandshake wraps body in its 4-byte handshake header, feeds the
// whole thing to the transcript, and sends it. Ported from
// send_handshake.
//
// The transcript covers handshake MESSAGES, not records: headers in,
// record framing out.
func (core *connCoreT) sendHandshake(hsType byte, body []byte) {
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

// feed delivers ciphertext (or plaintext, before encryption starts)
// read from the transport. Ported from tls_feed: a streaming state
// machine over 5-byte record headers plus bodies, since records may
// arrive split across many calls. dispatchHS supplies the one
// genuinely role-specific thing a reassembled handshake message
// needs; see ClientConnT.ProcessIncoming/ServerConnT.ProcessIncoming,
// the only callers.
func (core *connCoreT) feed(data []byte, dispatchHS dispatchHSFuncT) ([]byte, []byte, error) {

	for 0 < len(data) && !core.Failed() && !core.Closed() {

		if core.recWant == 0 {
			take := 5 - core.recHeaderLen
			if len(data) < take {
				take = len(data)
			}
			copy(core.recHeader[core.recHeaderLen:], data[:take])
			core.recHeaderLen += take
			data = data[take:]

			if core.recHeaderLen < 5 {
				return core.drainOut(), core.drainApp(), core.Err()
			}

			body := int(core.recHeader[3])<<8 | int(core.recHeader[4])
			if maxRecord < body {
				core.fail("tls13: oversized record")
				return core.drainOut(), core.drainApp(), core.Err()
			}
			core.recWant = body
			core.recHeaderLen = 0

			// A zero-length record is legal for some types and is
			// simply nothing to process.
			if core.recWant == 0 {
				recType := core.recHeader[0]
				core.processRecord(recType, nil, dispatchHS)
				continue
			}

			continue
		}

		take := core.recWant - core.recBody.Len()
		if len(data) < take {
			take = len(data)
		}
		n, err := core.recBody.Write(data[:take])
		if err != nil {
			core.fail("tls13: oversized record")
			return core.drainOut(), core.drainApp(), core.Err()
		}
		data = data[n:]

		if core.recBody.Len() == core.recWant {
			recType := core.recHeader[0]
			bodyLen := core.recWant
			body := make([]byte, bodyLen)
			copy(body, core.recBody.Bytes())
			core.recBody.Reset()
			core.recWant = 0
			core.processRecord(recType, body, dispatchHS)
		}
	}
	return core.drainOut(), core.drainApp(), core.Err()
}

// processRecord handles one fully-reassembled record. Ported from
// tls.c's process_record.
func (core *connCoreT) processRecord(recType byte, body []byte, dispatchHS dispatchHSFuncT) {

	if core.rxEncrypted && recType == recApplicationData {
		core.nRecords++

		innerType, plain, ok := openRecord(core.rxKey, core.rxIV, core.rxSeq, body)
		if !ok {
			// Which record, how long, and under which keys. A tag
			// mismatch on the first record after a key change is a
			// different bug from one in the middle of a stream.
			core.fail(fmt.Sprintf(
				"tls13: record %d (%d bytes, seq %d) failed to decrypt",
				core.nRecords, len(body), core.rxSeq))
			return
		}
		core.rxSeq++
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
		core.feedHandshake(body, dispatchHS)

	case recApplicationData:
		// peerAuthOk as well as Established() -- see the comment on
		// Send for why this is never collapsed into one flag.
		if !core.Established() || !core.peerAuthOk {
			core.fail("tls13: early application data")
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
			if body[1] == 0 {
				if core.Established() {
					core.sendAlert(1, 0)
				}
				core.markClosed()
				return
			}
			core.fail(fmt.Sprintf("tls13: peer sent alert %d", body[1]))
		} else {
			core.fail("tls13: malformed alert")
		}

	default:
		core.fail("tls13: unknown record type")
	}
}

// feedHandshake reassembles handshake bytes, which may span records
// and may be several messages in one record. Written as a streaming
// state machine rather than "reassemble a message then parse it"
// because a certificate chain is routinely larger than any buffer
// worth spending here, and it still has to reach the transcript byte
// for byte. Ported from tls.c's feed_handshake.
func (core *connCoreT) feedHandshake(p []byte, dispatchHS dispatchHSFuncT) {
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

			core.hsDst = core.hsBufferFor(core.hsType)
			core.hsDst.Reset()
			core.hsSkipping = core.hsDst.Cap() < core.hsNeed

			core.nHSMsgs++
			core.lastHSType = core.hsType

			if core.hsNeed == 0 {
				dispatchHS(core.hsType, nil, true)
				core.hsInBody = false
			}

			continue
		}

		take := core.hsNeed - core.hsAccum
		if len(p) < take {
			take = len(p)
		}

		core.transcript.Write(p[:take])

		if !core.hsSkipping {
			_, err := core.hsDst.Write(p[:take])
			if err != nil {
				core.fail("tls13: handshake message too large")
				return
			}
		}

		core.hsAccum += take
		p = p[take:]

		if core.hsAccum == core.hsNeed {
			var body []byte
			if !core.hsSkipping {
				body = core.hsDst.Bytes()
			}
			dispatchHS(core.hsType, body, !core.hsSkipping)
			core.hsInBody = false
			core.hsAccum = 0
		}
	}
}
