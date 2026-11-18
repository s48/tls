package tls13

import "errors"

// The largest record body, the longest handshake message reassembled
// in full, and the Certificate message's own (larger) buffer --
// ported from tls.h's TLS_MAX_RECORD / TLS_MAX_HS_MSG / TLS_MAX_CERT.
const (
	maxRecord = 16384 + 256
	maxHSMsg  = 2048
	maxCert   = 12288
)

// buffer is a bounded, append-only byte accumulator with a fixed
// capacity and no backing-array growth -- matching the C's
// no-allocation embedded discipline as a hard structural bound. It is
// used for record-body and handshake-message (including Certificate)
// reassembly across possibly-many Feed calls.
//
// Every place in this package that needs one of these buffers holds
// it as a `buffer`, never as the concrete type below, so a different
// implementation (e.g. one backed by a growable slice) could be
// substituted later without touching the handshake/record logic.
type buffer interface {
	Reset()
	Write(p []byte) (n int, err error)
	Bytes() []byte
	Len() int
	Cap() int
}

var errBufferFull = errors.New("tls13: buffer full")

// fixedBuf is the only implementation of buffer: a view over a
// fixed-size array supplied by its owner. ClientConn/ServerConn each
// embed one backing array per buffer they need (record body,
// handshake-message body; ClientConn alone also needs a certificate
// body) and wrap each in a fixedBuf once at construction -- the array
// itself never moves or grows for the connection's lifetime.
type fixedBuf struct {
	data []byte // fixed length for the life of this buffer
	n    int
}

func newFixedBuf(backing []byte) *fixedBuf {
	return &fixedBuf{data: backing}
}

func (b *fixedBuf) Reset() { b.n = 0 }

func (b *fixedBuf) Write(p []byte) (int, error) {
	if len(b.data) < b.n+len(p) {
		return 0, errBufferFull
	}
	copy(b.data[b.n:], p)
	b.n += len(p)
	return len(p), nil
}

func (b *fixedBuf) Bytes() []byte { return b.data[:b.n] }
func (b *fixedBuf) Len() int      { return b.n }
func (b *fixedBuf) Cap() int      { return len(b.data) }
