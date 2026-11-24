package tls13

// The largest record body, the largest handshake message either side
// builds, and the largest incoming handshake message. The last is sized
// for a peer's certificate chain.
const (
	maxRecord = 16384 + 256
	maxHSMsg  = 2048
	maxCert   = 12288
)

// writeBufferT accumulates bytes in a fixed-size backing array. A write
// that does not fit is dropped and sets `over`, to be checked once at
// the end.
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

// readBufferT is a bounds-checked byte reader. A read past the end sets
// `over`, discards whatever was left, and returns a zero value. The
// discarding makes `for 0 < r.len()` a safe loop. `over` still has to
// be checked afterwards, and separately for each buffer returned by
// sub, as it does not propagate to the parent.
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
