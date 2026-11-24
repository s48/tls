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

// plaintextRecordBytes builds a 5-byte record header.
func plaintextRecordBytes(recType byte, bodyLen int) ([]byte, error) {
	if maxRecord < bodyLen {
		return nil, errOversizedRecord
	}
	return []byte{recType, 3, 3, byte(bodyLen >> 8), byte(bodyLen)}, nil
}

// sealRecord encrypts one record, returned in pieces. The outer type is
// always application_data; the real one is appended to the plaintext.
// The additional data is the outer header, including the length of
// ciphertext and tag.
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

// openRecord is the inverse of sealRecord. outerBody is the record
// without its header. ok is false for a short body, a bad tag, or
// nothing but padding.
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

	// The real type is the last non-zero byte; the rest is padding.
	n := len(opened)
	for 0 < n && opened[n-1] == 0 {
		n--
	}
	if n == 0 {
		return 0, nil, false
	}
	return opened[n-1], opened[:n-1], true
}
