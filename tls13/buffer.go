package tls13

import "errors"

// The largest record body; the largest handshake message either side
// ever BUILDS (ClientHello, ServerHello, EncryptedExtensions,
// CertificateRequest, and our own small self-signed Certificate/
// CertificateVerify/Finished); and the largest incoming handshake
// message either side REASSEMBLES, which is what hsBodyArr is sized
// to -- a peer's real certificate chain routinely dwarfs every other
// message here. Ported from tls.h's TLS_MAX_RECORD / TLS_MAX_HS_MSG /
// TLS_MAX_CERT.
const (
	maxRecord = 16384 + 256
	maxHSMsg  = 2048
	maxCert   = 12288
)

// bufferT is a bounded, append-only byte accumulator with a fixed
// capacity and no backing-array growth -- matching the C's
// no-allocation embedded discipline as a hard structural bound. It is
// used for record-body and handshake-message reassembly (one buffer
// for every incoming handshake message type, Certificate included)
// across possibly-many Feed calls.
//
// Every place in this package that needs one of these buffers holds
// it as a `bufferT`, never as the concrete type below, so a different
// implementation (e.g. one backed by a growable slice) could be
// substituted later without touching the handshake/record logic.
type bufferT interface {
	Reset()
	Write(p []byte) (n int, err error)
	Bytes() []byte
	Len() int
	Cap() int
}

var errBufferFull = errors.New("tls13: buffer full")

// fixedBufT is the only implementation of bufferT: a view over a
// fixed-size array supplied by its owner. connCoreT embeds one
// backing array per buffer it needs (record body, handshake-message
// body) and wraps each in a fixedBufT once at construction -- the
// array itself never moves or grows for the connection's lifetime.
type fixedBufT struct {
	data []byte // fixed length for the life of this buffer
	n    int
}

func newFixedBuf(backing []byte) *fixedBufT {
	return &fixedBufT{data: backing}
}

func (b *fixedBufT) Reset() { b.n = 0 }

func (b *fixedBufT) Write(p []byte) (int, error) {
	if len(b.data) < b.n+len(p) {
		return 0, errBufferFull
	}
	copy(b.data[b.n:], p)
	b.n += len(p)
	return len(p), nil
}

func (b *fixedBufT) Bytes() []byte { return b.data[:b.n] }
func (b *fixedBufT) Len() int      { return b.n }
func (b *fixedBufT) Cap() int      { return len(b.data) }
