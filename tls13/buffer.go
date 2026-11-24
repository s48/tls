package tls13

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

// writeBufferT is a bounds-checked byte accumulator over a caller-supplied,
// fixed-size backing array -- ported from tls.c's wbuf_t, and doing
// double duty as that C type and as tls.c's incoming-message
// reassembly buffer, which were two separate Go types here until they
// were merged. A write past the end sets `over` rather than panicking
// or growing, mirroring the C's behavior of silently refusing the
// write and letting the caller check `over` once at the end. Reset
// lets one buffer be reused across many messages -- needed for
// handshake-message reassembly (ConnT.hsBody), where the same buffer
// is reset and rewritten once per incoming message; every other use
// builds exactly one message per fresh instance.
type writeBufferT struct {
	data []byte
	n    int
	over bool
}

func newWriteBuffer(backing []byte) *writeBufferT {
	return &writeBufferT{data: backing}
}

func (b *writeBufferT) Reset() {
	b.n = 0
	b.over = false
}

func (b *writeBufferT) Write(p []byte) {
	if len(b.data) < b.n+len(p) {
		b.over = true
		return
	}
	copy(b.data[b.n:], p)
	b.n += len(p)
}

func (b *writeBufferT) u8(v byte) {
	if len(b.data) < b.n+1 {
		b.over = true
		return
	}
	b.data[b.n] = v
	b.n++
}

func (b *writeBufferT) u16(v uint16) {
	b.u8(byte(v >> 8))
	b.u8(byte(v))
}

func (b *writeBufferT) Bytes() []byte { return b.data[:b.n] }
func (b *writeBufferT) Len() int      { return b.n }
func (b *writeBufferT) Cap() int      { return len(b.data) }

// readBufferT is a bounds-checked byte reader -- ported from tls.c's
// rbuf_t. A read past the end sets `over`, discards whatever was left,
// and returns a zero value rather than panicking. The discarding is
// what makes `for 0 < r.len()` a safe loop: every read either advances
// or empties the buffer, so the loop always ends. `over` still has to
// be checked afterwards, and separately for each buffer returned by
// sub, whose overflows do not propagate to its parent.
type readBufferT struct {
	buf  []byte
	at   int
	over bool
}

func newReadBuffer(b []byte) *readBufferT {
	return &readBufferT{buf: b}
}

func (r *readBufferT) overflow() {
	r.over = true
	r.at = len(r.buf)
}

// len is the number of bytes not yet read.
func (r *readBufferT) len() int { return len(r.buf) - r.at }

// complete reports whether everything was read with no overflow.
func (r *readBufferT) complete() bool { return !r.over && r.len() == 0 }

func (r *readBufferT) u8() byte {
	if len(r.buf) < r.at+1 {
		r.overflow()
		return 0
	}
	v := r.buf[r.at]
	r.at++
	return v
}

func (r *readBufferT) u16() uint16 {
	hi := r.u8()
	return uint16(hi)<<8 | uint16(r.u8())
}

func (r *readBufferT) u24() int {
	hi := r.u8()
	return int(hi)<<16 | int(r.u16())
}

func (r *readBufferT) bytes(n int) []byte {
	if n < 0 || len(r.buf) < r.at+n {
		r.overflow()
		return nil
	}
	p := r.buf[r.at : r.at+n]
	r.at += n
	return p
}

// sub consumes the next n bytes and returns a reader confined to them.
// If fewer than n remain, r overflows and the result is empty.
func (r *readBufferT) sub(n int) *readBufferT {
	return newReadBuffer(r.bytes(n))
}
