package chacha20poly1305

// poly1305Blocks ports monocypher.c's poly_blocks: the core (h+c)*r
// reduction-mod-(2^130-5) step, operating on whole 16-byte blocks of in.
// end is 1 for ordinary (full, unpadded) blocks and 0 for the final block
// when a padding "1" byte was appended short of a full 16 bytes, exactly as
// crypto_poly1305_update/_final use it.
func poly1305Blocks(h *[5]uint32, r [4]uint32, in []byte, end uint32) {
	r0, r1, r2, r3 := r[0], r[1], r[2], r[3]
	rr0 := (r0 >> 2) * 5
	rr1 := (r1 >> 2) + r1
	rr2 := (r2 >> 2) + r2
	rr3 := (r3 >> 2) + r3
	rr4 := r0 & 3
	h0, h1, h2, h3, h4 := h[0], h[1], h[2], h[3], h[4]

	nBlocks := len(in) / 16
	for i := 0; i < nBlocks; i++ {
		block := in[i*16 : i*16+16]

		s0 := uint64(h0) + uint64(loadLE32(block[0:4]))
		s1 := uint64(h1) + uint64(loadLE32(block[4:8]))
		s2 := uint64(h2) + uint64(loadLE32(block[8:12]))
		s3 := uint64(h3) + uint64(loadLE32(block[12:16]))
		s4 := uint64(h4) + uint64(end)

		x0 := s0*uint64(r0) + s1*uint64(rr3) + s2*uint64(rr2) + s3*uint64(rr1) + s4*uint64(rr0)
		x1 := s0*uint64(r1) + s1*uint64(r0) + s2*uint64(rr3) + s3*uint64(rr2) + s4*uint64(rr1)
		x2 := s0*uint64(r2) + s1*uint64(r1) + s2*uint64(r0) + s3*uint64(rr3) + s4*uint64(rr2)
		x3 := s0*uint64(r3) + s1*uint64(r2) + s2*uint64(r1) + s3*uint64(r0) + s4*uint64(rr3)
		x4 := s4 * uint64(rr4)

		u5 := uint32(x4) + uint32(x3>>32) // u5 <= 7ffffff5
		u0 := uint64(u5>>2)*5 + (x0 & 0xffffffff)
		u1 := (u0 >> 32) + (x1 & 0xffffffff) + (x0 >> 32)
		u2 := (u1 >> 32) + (x2 & 0xffffffff) + (x1 >> 32)
		u3 := (u2 >> 32) + (x3 & 0xffffffff) + (x2 >> 32)
		u4 := uint32(u3>>32) + (u5 & 3) // u4 <= 4

		h0 = uint32(u0)
		h1 = uint32(u1)
		h2 = uint32(u2)
		h3 = uint32(u3)
		h4 = u4
	}
	h[0], h[1], h[2], h[3], h[4] = h0, h1, h2, h3, h4
}

// Poly1305T ports monocypher.c's crypto_poly1305_ctx: Poly1305 fed
// incrementally, so a caller can Hash any number of times, in any chunking,
// before reading Result — chunking never changes the result, exactly as
// crypto_poly1305_update/_final buffer partial blocks across calls.
type Poly1305T struct {
	h      [5]uint32
	r      [4]uint32
	pad    [4]uint32
	buf    [16]byte
	buflen int
}

// NewPoly1305 clamps r and stashes pad exactly as crypto_poly1305_init does.
func NewPoly1305(key []byte) Poly1305T {
	var p Poly1305T
	for i := 0; i < 4; i++ {
		p.r[i] = loadLE32(key[i*4 : i*4+4])
		p.pad[i] = loadLE32(key[16+i*4 : 16+i*4+4])
	}
	p.r[0] &= 0x0fffffff
	for i := 1; i < 4; i++ {
		p.r[i] &= 0x0ffffffc
	}
	return p
}

// Hash absorbs msg, buffering any trailing partial block until a later
// Hash call completes it or Result pads it, per crypto_poly1305_update.
func (p *Poly1305T) Hash(msg []byte) {
	if p.buflen > 0 {
		n := copy(p.buf[p.buflen:], msg)
		p.buflen += n
		msg = msg[n:]
		if p.buflen < 16 {
			return
		}
		poly1305Blocks(&p.h, p.r, p.buf[:], 1)
		p.buflen = 0
	}

	full := len(msg) / 16
	if full > 0 {
		poly1305Blocks(&p.h, p.r, msg[:full*16], 1)
	}
	rem := msg[full*16:]
	if len(rem) != 0 {
		copy(p.buf[:], rem)
		p.buflen = len(rem)
	}
}

// Pad flushes any buffered partial block as a zero-padded, complete block,
// so the next Hash call starts at a fresh 16-byte boundary. Unlike Result's
// final-block handling, this is just alignment padding: a caller such as
// lockAuth uses it to mark the end of a field (ad, then cipherText) without
// hashing a zero slice itself. A no-op if already on a boundary.
func (p *Poly1305T) Pad() {
	if p.buflen == 0 {
		return
	}
	var last [16]byte
	copy(last[:], p.buf[:p.buflen])
	poly1305Blocks(&p.h, p.r, last[:], 1)
	p.buflen = 0
}

// Result pads and absorbs any buffered partial block, then finalizes the
// MAC over everything hashed so far, per crypto_poly1305_final.
func (p *Poly1305T) Result() [16]byte {
	if p.buflen != 0 {
		var last [16]byte
		copy(last[:], p.buf[:p.buflen])
		last[p.buflen] = 1
		poly1305Blocks(&p.h, p.r, last[:], 0)
	}

	// check if we should subtract 2^130-5, via the corresponding carry
	// propagation (ports crypto_poly1305_final verbatim).
	c := uint64(5)
	for i := 0; i < 4; i++ {
		c += uint64(p.h[i])
		c >>= 32
	}
	c += uint64(p.h[4])
	c = (c >> 2) * 5

	var mac [16]byte
	for i := 0; i < 4; i++ {
		c += uint64(p.h[i]) + uint64(p.pad[i])
		storeLE32(mac[i*4:i*4+4], uint32(c))
		c >>= 32
	}
	return mac
}
