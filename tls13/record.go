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

var errOversizedRecord = errors.New("tls13: outgoing record too large")

// plaintextRecordBytes builds a plaintext (pre-encryption) record:
// the 5-byte header plus body, unchanged. Used before either side
// has activated transmit keys.
func plaintextRecordBytes(recType byte, body []byte) ([]byte, error) {
	if maxRecord < len(body) {
		return nil, errOversizedRecord
	}
	out := make([]byte, 5+len(body))
	out[0] = recType
	out[1], out[2] = 0x03, 0x03
	out[3] = byte(len(body) >> 8)
	out[4] = byte(len(body))
	copy(out[5:], body)
	return out, nil
}

// sealRecord builds one encrypted TLS 1.3 record for innerType/body
// under key/iv at sequence number seq. Role-agnostic: a client and a
// server call this identically, each with its own key/iv/seq --
// which, since connCoreT holds the role-agnostic parts of both, means
// in practice this is called from exactly one place, connCoreT's
// sendRecord.
//
// TLS 1.3 wraps everything after the handshake keys are established
// in an outer record whose type says application_data regardless of
// what is inside; the real type is appended to the plaintext and
// recovered after decryption (see openRecord). The additional data is
// the outer header exactly as it goes on the wire, INCLUDING the
// length of the ciphertext and tag.
func sealRecord(key [32]byte, iv [12]byte, seq uint64, innerType byte, body []byte) ([]byte, error) {
	inner := len(body) + 1 + TagLen
	if maxRecord < inner {
		return nil, errOversizedRecord
	}

	var ad [5]byte
	ad[0] = recApplicationData
	ad[1], ad[2] = 0x03, 0x03
	ad[3] = byte(inner >> 8)
	ad[4] = byte(inner)

	plainWithType := make([]byte, len(body)+1)
	copy(plainWithType, body)
	plainWithType[len(body)] = innerType // the real content type, inside

	nonce := Nonce(iv, seq)
	ciphertext, tag := AEADSeal(key, nonce, ad[:], plainWithType)

	out := make([]byte, 0, 5+len(ciphertext)+TagLen)
	out = append(out, ad[:]...)
	out = append(out, ciphertext...)
	out = append(out, tag[:]...)
	return out, nil
}

// openRecord decrypts outerBody -- the ciphertext and tag that
// followed an already-consumed 5-byte record header -- under key/iv
// at sequence number seq, and recovers the real inner content type by
// stripping trailing zero padding. Role-agnostic, the inverse of
// sealRecord; ok is false on a short body, a failed AEAD tag, or
// padding that leaves nothing behind.
func openRecord(key [32]byte, iv [12]byte, seq uint64, outerBody []byte) (innerType byte, plain []byte, ok bool) {
	if len(outerBody) < TagLen+1 {
		return 0, nil, false
	}
	plainLen := len(outerBody) - TagLen

	var ad [5]byte
	ad[0] = recApplicationData
	ad[1], ad[2] = 0x03, 0x03
	ad[3] = byte(len(outerBody) >> 8)
	ad[4] = byte(len(outerBody))

	nonce := Nonce(iv, seq)
	var tag [TagLen]byte
	copy(tag[:], outerBody[plainLen:])

	opened, okOpen := AEADOpen(key, nonce, ad[:], outerBody[:plainLen], tag)
	if !okOpen {
		return 0, nil, false
	}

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
