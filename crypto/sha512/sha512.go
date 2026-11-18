// Package sha512 is a from-scratch port of the SHA-512 compression function
// used by Monocypher (sw/ext/monocypher/monocypher-ed25519.c,
// crypto_sha512_*), for use where Go's crypto/sha512 may not be used.
package sha512

import "encoding/binary"

const Size = 64
const BlockSize = 128

// DigestT is a plain value struct: copying it by value (snapshot := *d)
// yields an independent, correct hash state, which the TLS transcript code
// relies on.
type DigestT struct {
	h     [8]uint64
	buf   [BlockSize]byte
	nBuf  int
	lenHi uint64
	lenLo uint64 // 128-bit message length, in bits
}

// StdIV is the standard SHA-512 initial hash value.
var StdIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

func New() *DigestT { return NewWithState(StdIV) }

// NewWithState starts a DigestT from a custom initial hash-state vector
// instead of the standard SHA-512 IV, mirroring how the C sha384.c reuses
// crypto_sha512_ctx with a different IV.
func NewWithState(h [8]uint64) *DigestT {
	return &DigestT{h: h}
}

func (d *DigestT) addLength(bits uint64) {
	old := d.lenLo
	d.lenLo += bits
	if d.lenLo < old {
		d.lenHi++
	}
}

func (d *DigestT) Write(p []byte) (int, error) {
	total := len(p)
	d.addLength(uint64(total) * 8)
	if 0 < d.nBuf {
		n := copy(d.buf[d.nBuf:], p)
		d.nBuf += n
		p = p[n:]
		if d.nBuf < BlockSize {
			return total, nil
		}
		d.compress(d.buf[:])
		d.nBuf = 0
	}
	for BlockSize <= len(p) {
		d.compress(p[:BlockSize])
		p = p[BlockSize:]
	}
	if 0 < len(p) {
		d.nBuf = copy(d.buf[:], p)
	}
	return total, nil
}

// Sum appends the current hash to dst without modifying the receiver's
// state, so further Writes may follow (Go hash.Hash contract), unlike the
// C's destructive crypto_sha512_final.
func (d *DigestT) Sum(dst []byte) []byte {
	work := *d // by-value copy: finalize on the copy, leave d untouched

	tail := make([]byte, 0, BlockSize*2)
	tail = append(tail, work.buf[:work.nBuf]...)
	tail = append(tail, 0x80)
	for len(tail)%BlockSize != BlockSize-16 {
		tail = append(tail, 0)
	}
	var lenBytes [16]byte
	binary.BigEndian.PutUint64(lenBytes[0:8], work.lenHi)
	binary.BigEndian.PutUint64(lenBytes[8:16], work.lenLo)
	tail = append(tail, lenBytes[:]...)

	for 0 < len(tail) {
		work.compress(tail[:BlockSize])
		tail = tail[BlockSize:]
	}

	var out [Size]byte
	for i, hv := range work.h {
		binary.BigEndian.PutUint64(out[i*8:], hv)
	}
	return append(dst, out[:]...)
}

func Sum512(data []byte) [Size]byte {
	d := New()
	d.Write(data)
	var out [Size]byte
	copy(out[:], d.Sum(nil))
	return out
}

func rotr(x uint64, c uint) uint64 { return (x >> c) | (x << (64 - c)) }
func ch(x, y, z uint64) uint64     { return (x & y) ^ (^x & z) }
func maj(x, y, z uint64) uint64    { return (x & y) ^ (x & z) ^ (y & z) }
func bigSigma0(x uint64) uint64    { return rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39) }
func bigSigma1(x uint64) uint64    { return rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41) }
func litSigma0(x uint64) uint64    { return rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7) }
func litSigma1(x uint64) uint64    { return rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6) }

var k = [80]uint64{
	0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
	0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
	0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
	0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
	0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
	0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
	0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
	0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
	0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
	0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
	0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
	0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
	0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
	0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
	0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
	0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
	0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
	0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
	0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
	0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}

func (d *DigestT) compress(block []byte) {
	var w [80]uint64
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint64(block[i*8:])
	}
	for i := 16; i < 80; i++ {
		w[i] = litSigma1(w[i-2]) + w[i-7] + litSigma0(w[i-15]) + w[i-16]
	}

	a, b, c, dd, e, f, g, h := d.h[0], d.h[1], d.h[2], d.h[3], d.h[4], d.h[5], d.h[6], d.h[7]
	for i := 0; i < 80; i++ {
		t1 := bigSigma1(e) + ch(e, f, g) + h + k[i] + w[i]
		t2 := bigSigma0(a) + maj(a, b, c)
		h, g, f, e = g, f, e, dd+t1
		dd, c, b, a = c, b, a, t1+t2
	}

	d.h[0] += a
	d.h[1] += b
	d.h[2] += c
	d.h[3] += dd
	d.h[4] += e
	d.h[5] += f
	d.h[6] += g
	d.h[7] += h
}
