// Package chacha20poly1305 ports the ChaCha20 stream cipher, the Poly1305
// one-time authenticator, and the RFC 8439 ChaCha20-Poly1305 AEAD
// construction from Monocypher (monocypher.c), a public-domain/CC0 C
// reference implementation. The algorithms, limb representations and
// construction details are preserved as Monocypher implements them, not
// reimplemented independently from the RFCs.
package chacha20poly1305

import "encoding/binary"

// The 16-byte ASCII constant "expand 32-byte k", as four little-endian
// 32-bit words (monocypher.c's chacha20_constant, loaded via load32_le_buf).
const (
	constant0 = 0x61707865
	constant1 = 0x3320646e
	constant2 = 0x79622d32
	constant3 = 0x6b206574
)

func loadLE32(b []byte) uint32     { return binary.LittleEndian.Uint32(b) }
func storeLE32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }

func rotl32(x uint32, n uint) uint32 { return x<<n | x>>(32-n) }

// quarterRound ports monocypher.c's QUARTERROUND macro exactly (rotate
// amounts 16, 12, 8, 7).
func quarterRound(a, b, c, d *uint32) {
	*a += *b
	*d = rotl32(*d^*a, 16)
	*c += *d
	*b = rotl32(*b^*c, 12)
	*a += *b
	*d = rotl32(*d^*a, 8)
	*c += *d
	*b = rotl32(*b^*c, 7)
}

// chachaRounds ports monocypher.c's chacha20_rounds: 20 rounds as 10
// double-rounds (4 column quarter-rounds, then 4 diagonal quarter-rounds).
func chachaRounds(out, in *[16]uint32) {
	t := *in
	for i := 0; i < 10; i++ {
		quarterRound(&t[0], &t[4], &t[8], &t[12])
		quarterRound(&t[1], &t[5], &t[9], &t[13])
		quarterRound(&t[2], &t[6], &t[10], &t[14])
		quarterRound(&t[3], &t[7], &t[11], &t[15])
		quarterRound(&t[0], &t[5], &t[10], &t[15])
		quarterRound(&t[1], &t[6], &t[11], &t[12])
		quarterRound(&t[2], &t[7], &t[8], &t[13])
		quarterRound(&t[3], &t[4], &t[9], &t[14])
	}
	*out = t
}

// chacha20DJB ports monocypher.c's crypto_chacha20_djb: the "DJB" variant
// with an 8-byte nonce and a 64-bit block counter. len(dst) determines how
// many bytes of keystream are produced. If src is nil, dst receives the raw
// keystream (as if XORed with an all-zero plaintext); otherwise len(src)
// must equal len(dst) and dst receives src XOR keystream.
func chacha20DJB(dst, src []byte, key [32]byte, nonce [8]byte, ctr uint64) {
	var input [16]uint32
	input[0], input[1], input[2], input[3] = constant0, constant1, constant2, constant3
	for i := 0; i < 8; i++ {
		input[4+i] = loadLE32(key[i*4 : i*4+4])
	}
	input[12] = uint32(ctr)
	input[13] = uint32(ctr >> 32)
	input[14] = loadLE32(nonce[0:4])
	input[15] = loadLE32(nonce[4:8])

	n := len(dst)
	var pool [16]uint32
	full := n / 64
	for b := 0; b < full; b++ {
		chachaRounds(&pool, &input)
		for j := 0; j < 16; j++ {
			p := pool[j] + input[j]
			var s uint32
			if src != nil {
				s = loadLE32(src[b*64+j*4 : b*64+j*4+4])
			}
			storeLE32(dst[b*64+j*4:b*64+j*4+4], p^s)
		}
		input[12]++
		if input[12] == 0 {
			input[13]++
		}
	}

	rem := n - full*64
	if rem > 0 {
		chachaRounds(&pool, &input)
		var tmp [64]byte
		for i := 0; i < 16; i++ {
			storeLE32(tmp[i*4:i*4+4], pool[i]+input[i])
		}
		for i := 0; i < rem; i++ {
			var s byte
			if src != nil {
				s = src[full*64+i]
			}
			dst[full*64+i] = tmp[i] ^ s
		}
	}
}

// ChaCha20IETF ports monocypher.c's crypto_chacha20_ietf: the IETF variant
// with a 12-byte nonce and a 32-bit counter (RFC 8439). The first 4 bytes of
// nonce are folded into the high 32 bits of the 64-bit DJB counter, exactly
// as the C does, and the remaining 8 bytes become the DJB nonce.
//
// len(dst) determines the amount of keystream produced; if src is nil, dst
// receives the raw keystream, otherwise len(src) must equal len(dst).
func ChaCha20IETF(dst, src []byte, key [32]byte, nonce [12]byte, counter uint32) {
	var djbNonce [8]byte
	copy(djbNonce[:], nonce[4:12])
	bigCtr := uint64(counter) + uint64(loadLE32(nonce[0:4]))<<32
	chacha20DJB(dst, src, key, djbNonce, bigCtr)
}
