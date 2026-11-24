package tls13

import "errors"

const (
	recChangeCipherSpec = 20
	recAlert            = 21
	recHandshake        = 22
	recApplicationData  = 23
)

const (
	hsClientHello         = 1
	hsServerHello         = 2
	hsNewSessionTicket    = 4
	hsEncryptedExtensions = 8
	hsCertificate         = 11
	hsCertificateRequest  = 13
	hsCertificateVerify   = 15
	hsFinished            = 20
	hsKeyUpdate           = 24
)

// Alert levels and descriptions (RFC 8446 section 6).
const (
	alertLevelWarning = 1
	alertLevelFatal   = 2

	alertCloseNotify          = 0
	alertUnexpectedMessage    = 10
	alertBadRecordMAC         = 20
	alertRecordOverflow       = 22
	alertHandshakeFailure     = 40
	alertBadCertificate       = 42
	alertIllegalParameter     = 47
	alertDecodeError          = 50
	alertDecryptError         = 51
	alertProtocolVersion      = 70
	alertMissingExtension     = 109
	alertUnsupportedExtension = 110
	alertCertificateRequired  = 116
)

var errOversizedRecord = errors.New("tls13: outgoing record too large")

// plaintextRecordBytes builds a plaintext (pre-encryption) record:
// the 5-byte header plus body, unchanged. Used before either side
// has activated transmit keys.
func plaintextRecordBytes(recType byte, bodyLen int) ([]byte, error) {
	if maxRecord < bodyLen {
		return nil, errOversizedRecord
	}
	return []byte{recType, 3, 3, byte(bodyLen >> 8), byte(bodyLen)}, nil
}

// sealRecord builds one encrypted TLS 1.3 record for innerType/body
// under key/iv at sequence number seq. Role-agnostic: a client and a
// server call this identically, each with its own key/iv/seq --
// which, since ConnT's own logic for this is role-agnostic, means in
// practice this is called from exactly one place, ConnT's own
// sendRecord.
//
// TLS 1.3 wraps everything after the handshake keys are established
// in an outer record whose type says application_data regardless of
// what is inside; the real type is appended to the plaintext and
// recovered after decryption (see openRecord). The additional data is
// the outer header exactly as it goes on the wire, INCLUDING the
// length of the ciphertext and tag.
func sealRecord(keys *trafficKeysT, innerType byte, body []byte) ([][]byte, error) {
	inner := len(body) + 1 + TagLen
	if maxRecord < inner {
		return nil, errOversizedRecord
	}
	ad, _ := plaintextRecordBytes(recApplicationData, inner)
	plainWithType := make([]byte, len(body)+1)
	copy(plainWithType, body)
	plainWithType[len(body)] = innerType // the real content type, inside

	nonce := Nonce(keys.iv, keys.seq)
	ciphertext, tag := AEADSeal(keys.key, nonce, ad, plainWithType)
	keys.seq++

	return [][]byte{ad, ciphertext, tag[:]}, nil
}

// openRecord decrypts outerBody -- the ciphertext and tag that
// followed an already-consumed 5-byte record header -- under
// keys.key/keys.iv at sequence number keys.seq, and recovers the real
// inner content type by stripping trailing zero padding. Role-
// agnostic, the inverse of sealRecord; ok is false on a short body, a
// failed AEAD tag, or padding that leaves nothing behind.
func openRecord(keys *trafficKeysT, outerBody []byte) (innerType byte, plain []byte, ok bool) {
	if len(outerBody) < TagLen+1 {
		return 0, nil, false
	}
	plainLen := len(outerBody) - TagLen

	var ad [5]byte
	ad[0] = recApplicationData
	ad[1], ad[2] = 0x03, 0x03
	ad[3] = byte(len(outerBody) >> 8)
	ad[4] = byte(len(outerBody))

	nonce := Nonce(keys.iv, keys.seq)
	tag := ([TagLen]byte)(outerBody[plainLen:])

	opened, okOpen := AEADOpen(keys.key, nonce, ad[:], outerBody[:plainLen], tag)
	if !okOpen {
		return 0, nil, false
	}
	keys.seq++

	// The real content type is the last non-zero byte; everything
	// after it is padding the peer chose to add.
	n := len(opened)
	for 0 < n && opened[n-1] == 0 {
		n--
	}
	if n == 0 {
		return 0, nil, false
	}
	return opened[n-1], opened[:n-1], true
}
