package tls13

import (
	"fmt"
)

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

// sendRecord emits one record, encrypting it when transmit keys are
// active. Ported from tls.c's send_record.
//
// TLS 1.3 wraps everything after the handshake keys are established
// in an outer record whose type says application_data regardless of
// what is inside; the real type is appended to the plaintext and
// recovered after decryption.
func sendRecord(c *Conn, recType byte, body []byte) {
	if c.state == stateError {
		return
	}

	if !c.txEncrypted {
		if maxRecord < len(body) {
			c.fail("tls13: outgoing record too large")
			return
		}
		out := make([]byte, 5+len(body))
		out[0] = recType
		out[1], out[2] = 0x03, 0x03
		out[3] = byte(len(body) >> 8)
		out[4] = byte(len(body))
		copy(out[5:], body)
		c.send(out)
		return
	}

	inner := len(body) + 1 + TagLen
	if maxRecord < inner {
		c.fail("tls13: outgoing record too large")
		return
	}

	// The additional data is the outer header exactly as it goes on
	// the wire, INCLUDING the length of the ciphertext and tag.
	var ad [5]byte
	ad[0] = recApplicationData
	ad[1], ad[2] = 0x03, 0x03
	ad[3] = byte(inner >> 8)
	ad[4] = byte(inner)

	plainWithType := make([]byte, len(body)+1)
	copy(plainWithType, body)
	plainWithType[len(body)] = recType // the real content type, inside

	nonce := Nonce(c.txIV, c.txSeq)
	ciphertext, tag := AEADSeal(c.txKey, nonce, ad[:], plainWithType)

	out := make([]byte, 0, 5+len(ciphertext)+TagLen)
	out = append(out, ad[:]...)
	out = append(out, ciphertext...)
	out = append(out, tag[:]...)

	c.txSeq++
	c.send(out)
}

func sendAlert(c *Conn, level, desc byte) {
	sendRecord(c, recAlert, []byte{level, desc})
}

// sendHandshake wraps body in its 4-byte handshake header, feeds the
// whole thing to the transcript, and sends it. Ported from
// send_handshake.
//
// The transcript covers handshake MESSAGES, not records: headers in,
// record framing out.
func sendHandshake(c *Conn, hsType byte, body []byte) {
	if maxHSMsg < len(body) {
		c.fail("tls13: handshake message too large")
		return
	}

	msg := make([]byte, 4+len(body))
	msg[0] = hsType
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)

	c.transcript.Write(msg)

	sendRecord(c, recHandshake, msg)
}

// Feed delivers ciphertext (or plaintext, before encryption starts)
// read from the transport. Ported from tls_feed: a streaming state
// machine over 5-byte record headers plus bodies, since records may
// arrive split across many calls.
func (c *Conn) Feed(data []byte) {
	for 0 < len(data) && c.state != stateError && c.state != stateClosed {

		if c.recWant == 0 {
			take := 5 - c.recHeaderLen
			if len(data) < take {
				take = len(data)
			}
			copy(c.recHeader[c.recHeaderLen:], data[:take])
			c.recHeaderLen += take
			data = data[take:]

			if c.recHeaderLen < 5 {
				return
			}

			body := int(c.recHeader[3])<<8 | int(c.recHeader[4])
			if maxRecord < body {
				c.fail("tls13: oversized record")
				return
			}
			c.recWant = body
			c.recHeaderLen = 0

			// A zero-length record is legal for some types and is
			// simply nothing to process.
			if c.recWant == 0 {
				recType := c.recHeader[0]
				c.processRecord(recType, nil)
				continue
			}

			continue
		}

		take := c.recWant - c.recBody.Len()
		if len(data) < take {
			take = len(data)
		}
		n, err := c.recBody.Write(data[:take])
		if err != nil {
			c.fail("tls13: oversized record")
			return
		}
		data = data[n:]

		if c.recBody.Len() == c.recWant {
			recType := c.recHeader[0]
			bodyLen := c.recWant
			body := make([]byte, bodyLen)
			copy(body, c.recBody.Bytes())
			c.recBody.Reset()
			c.recWant = 0
			c.processRecord(recType, body)
		}
	}
}

// processRecord handles one fully-reassembled record. Ported from
// tls.c's process_record.
func (c *Conn) processRecord(recType byte, body []byte) {

	if c.rxEncrypted && recType == recApplicationData {
		c.nRecords++

		if len(body) < TagLen+1 {
			c.fail("tls13: short encrypted record")
			return
		}
		plainLen := len(body) - TagLen

		var ad [5]byte
		ad[0] = recApplicationData
		ad[1], ad[2] = 0x03, 0x03
		ad[3] = byte(len(body) >> 8)
		ad[4] = byte(len(body))

		nonce := Nonce(c.rxIV, c.rxSeq)
		var tag [TagLen]byte
		copy(tag[:], body[plainLen:])

		plain, ok := AEADOpen(c.rxKey, nonce, ad[:], body[:plainLen], tag)
		if !ok {
			// Which record, how long, and under which keys. A tag
			// mismatch on the first record after a key change is a
			// different bug from one in the middle of a stream.
			c.fail(fmt.Sprintf(
				"tls13: record %d (%d bytes, seq %d) failed to decrypt",
				c.nRecords, len(body), c.rxSeq))
			return
		}
		c.rxSeq++

		// The real content type is the last non-zero byte;
		// everything after it is padding the server chose to add.
		n := len(plain)
		for 0 < n && plain[n-1] == 0 {
			n--
		}
		if n == 0 {
			c.fail("tls13: record with no content type")
			return
		}
		recType = plain[n-1]
		body = plain[:n-1]

	} else if recType == recChangeCipherSpec {
		// Middlebox compatibility noise. Legal at any point before
		// the handshake completes, means nothing, and must NOT
		// reach the transcript.
		return
	}

	switch recType {

	case recHandshake:
		c.nRecords++
		c.feedHandshake(body)

	case recApplicationData:
		// chainOk as well as established -- see the comment on
		// Write for why this is never collapsed into one flag.
		if c.state != stateEstablished || !c.chainOk {
			c.fail("tls13: early application data")
			return
		}
		if 0 < len(body) && c.data != nil {
			c.data(body)
		}

	case recAlert:
		if 2 <= len(body) {
			// close_notify is an orderly shutdown, not a failure --
			// and it must be ANSWERED with one of our own before
			// the state changes, or the peer sits waiting for it
			// (OpenSSL's unwrap() blocks until the client replies).
			if body[1] == 0 {
				if c.state == stateEstablished {
					sendAlert(c, 1, 0)
				}
				c.state = stateClosed
				return
			}
			c.fail(fmt.Sprintf("tls13: server sent alert %d", body[1]))
		} else {
			c.fail("tls13: malformed alert")
		}

	default:
		c.fail("tls13: unknown record type")
	}
}
