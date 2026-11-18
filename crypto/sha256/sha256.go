// Package sha256 is a from-scratch SHA-256 (FIPS 180-4) implementation,
// ported from the Zeitlos project's zsha256.c.
package sha256

const (
	Size      = 32
	BlockSize = 64
)

var k = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

var initState = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

// DigestT is a plain value type: copying it by value (snapshot := *d, or
// snapshot := d for a value receiver) yields an independent, correct
// snapshot of the hash state at that point, since there are no pointers
// or slices aliasing shared backing storage. This is relied on by the
// TLS 1.3 handshake transcript, which must snapshot the running hash
// before hashing each new message.
type DigestT struct {
	state  [8]uint32
	count  uint64
	buf    [BlockSize]byte
	bufLen uint32
}

func New() *DigestT {
	d := &DigestT{state: initState}
	return d
}

// BlockSize and Size mirror the package-level BlockSize/Size
// constants, as methods, for callers that have a *DigestT rather than
// the package in hand.
func (d *DigestT) BlockSize() int { return BlockSize }
func (d *DigestT) Size() int      { return Size }

func rotr(x uint32, n uint32) uint32 { return (x >> n) | (x << (32 - n)) }

func compress(state *[8]uint32, block []byte) {
	var w [64]uint32
	for i := 0; i < 16; i++ {
		w[i] = uint32(block[4*i])<<24 | uint32(block[4*i+1])<<16 |
			uint32(block[4*i+2])<<8 | uint32(block[4*i+3])
	}
	for i := 16; i < 64; i++ {
		ssig1 := rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10)
		ssig0 := rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3)
		w[i] = ssig1 + w[i-7] + ssig0 + w[i-16]
	}

	a, b, c, d := state[0], state[1], state[2], state[3]
	e, f, g, h := state[4], state[5], state[6], state[7]

	for i := 0; i < 64; i++ {
		bsig1 := rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
		ch := (e & f) ^ (^e & g)
		t1 := h + bsig1 + ch + k[i] + w[i]
		bsig0 := rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
		maj := (a & b) ^ (a & c) ^ (b & c)
		t2 := bsig0 + maj
		h, g, f, e = g, f, e, d+t1
		d, c, b, a = c, b, a, t1+t2
	}

	state[0] += a
	state[1] += b
	state[2] += c
	state[3] += d
	state[4] += e
	state[5] += f
	state[6] += g
	state[7] += h
}

func (d *DigestT) Write(p []byte) (int, error) {
	total := len(p)
	d.count += uint64(len(p))

	if 0 < d.bufLen {
		n := BlockSize - d.bufLen
		if uint32(len(p)) < n {
			n = uint32(len(p))
		}
		copy(d.buf[d.bufLen:], p[:n])
		d.bufLen += n
		p = p[n:]
		if d.bufLen == BlockSize {
			compress(&d.state, d.buf[:])
			d.bufLen = 0
		}
	}

	for BlockSize <= len(p) {
		compress(&d.state, p[:BlockSize])
		p = p[BlockSize:]
	}

	if 0 < len(p) {
		copy(d.buf[:], p)
		d.bufLen = uint32(len(p))
	}

	return total, nil
}

// Sum appends the current digest to dst and returns the resulting slice.
// It does not modify d, so further Writes after Sum continue correctly
// (matching Go's hash.Hash contract, unlike the C's destructive _final).
func (d *DigestT) Sum(dst []byte) []byte {
	// Finish on a copy so d itself is left untouched.
	tmp := *d

	bits := tmp.count * 8
	var pad [BlockSize * 2]byte
	pad[0] = 0x80

	var padLen uint32
	if tmp.bufLen < 56 {
		padLen = 56 - tmp.bufLen
	} else {
		padLen = 120 - tmp.bufLen
	}
	for i := 0; i < 8; i++ {
		pad[padLen+uint32(i)] = byte(bits >> (56 - 8*uint(i)))
	}

	tmp.Write(pad[:padLen+8])

	var out [Size]byte
	for i := 0; i < 8; i++ {
		out[4*i] = byte(tmp.state[i] >> 24)
		out[4*i+1] = byte(tmp.state[i] >> 16)
		out[4*i+2] = byte(tmp.state[i] >> 8)
		out[4*i+3] = byte(tmp.state[i])
	}

	return append(dst, out[:]...)
}

// Sum256 is the one-shot convenience form.
func Sum256(data []byte) [Size]byte {
	d := New()
	d.Write(data)
	var out [Size]byte
	copy(out[:], d.Sum(nil))
	return out
}
