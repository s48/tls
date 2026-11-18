package tls13

// wireWriterT is a bounds-checked byte writer over a caller-supplied,
// fixed-size backing array -- ported from tls.c's wbuf_t. Overflow sets
// `over` rather than panicking or growing, mirroring the C's behavior
// of silently refusing writes past the buffer and letting the caller
// check `over` once at the end.
type wireWriterT struct {
	buf  []byte
	n    int
	over bool
}

func newWireWriter(backing []byte) *wireWriterT {
	return &wireWriterT{buf: backing}
}

func (w *wireWriterT) u8(v byte) {
	if len(w.buf) < w.n+1 {
		w.over = true
		return
	}
	w.buf[w.n] = v
	w.n++
}

func (w *wireWriterT) u16(v uint16) {
	w.u8(byte(v >> 8))
	w.u8(byte(v))
}

func (w *wireWriterT) bytes(p []byte) {
	if len(w.buf) < w.n+len(p) {
		w.over = true
		return
	}
	copy(w.buf[w.n:], p)
	w.n += len(p)
}

func (w *wireWriterT) string(s string) { w.bytes([]byte(s)) }

// len16 writes a placeholder 16-bit length and returns its offset, to
// be filled in later by patch16 once the body is known.
func (w *wireWriterT) len16() int {
	at := w.n
	w.u16(0)
	return at
}

func (w *wireWriterT) patch16(at int) {
	body := w.n - at - 2
	if len(w.buf) < at+2 {
		return
	}
	w.buf[at] = byte(body >> 8)
	w.buf[at+1] = byte(body)
}

func (w *wireWriterT) bytesWritten() []byte { return w.buf[:w.n] }

// wireReaderT is a bounds-checked byte reader -- ported from tls.c's
// rbuf_t. A read past the end sets `over` and returns a zero value
// rather than panicking.
type wireReaderT struct {
	buf  []byte
	at   int
	over bool
}

func newWireReader(b []byte) *wireReaderT {
	return &wireReaderT{buf: b}
}

func (r *wireReaderT) u8() byte {
	if len(r.buf) < r.at+1 {
		r.over = true
		return 0
	}
	v := r.buf[r.at]
	r.at++
	return v
}

func (r *wireReaderT) u16() uint16 {
	hi := r.u8()
	return uint16(hi)<<8 | uint16(r.u8())
}

func (r *wireReaderT) bytes(n int) []byte {
	if n < 0 || len(r.buf) < r.at+n {
		r.over = true
		return nil
	}
	p := r.buf[r.at : r.at+n]
	r.at += n
	return p
}

// -- shared wire constants (extensions, groups, suites) --------------

const (
	extServerName          = 0
	extSupportedGroups     = 10
	extSignatureAlgorithms = 13
	extALPN                = 16
	extSupportedVersions   = 43
	extKeyShare            = 51

	groupX25519   = 0x001d
	suiteChaCha20 = 0x1303
)

// constantTimeEqual reports whether a and b are equal, in time
// independent of where they first differ -- ported from Monocypher's
// crypto_verify32 (used here for comparing a Finished message's
// verify_data, not from crypto/subtle, since this package avoids
// stdlib crypto/* in production code).
func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
