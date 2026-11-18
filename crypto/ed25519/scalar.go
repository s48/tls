package ed25519

// L is the order of the Ed25519 base point, as eight little-endian 32-bit
// words, transcribed verbatim from monocypher.c.
var scalarL = [8]uint32{
	0x5cf5d3ed, 0x5812631a, 0xa2f79cd6, 0x14def9de,
	0x00000000, 0x00000000, 0x00000000, 0x10000000,
}

// isAboveL reports whether x (eight little-endian 32-bit words) is >= L,
// using L's two's-complement encoding, exactly as monocypher.c's
// is_above_l does.
func isAboveL(x [8]uint32) bool {
	var carry uint64 = 1
	for i := 0; i < 8; i++ {
		carry += uint64(x[i]) + uint64(^scalarL[i])
		carry >>= 32
	}
	return carry != 0
}

// removeL performs a single conditional subtraction of L from x, valid
// when x < 2*L (the Barrett reduction below guarantees this), mirroring
// monocypher.c's remove_l.
func removeL(x [8]uint32) [8]uint32 {
	carry := uint64(0)
	if isAboveL(x) {
		carry = 1
	}
	mask := ^uint32(carry) + 1 // carry is 0 or 1
	var r [8]uint32
	for i := 0; i < 8; i++ {
		carry += uint64(x[i]) + uint64(^scalarL[i]&mask)
		r[i] = uint32(carry)
		carry >>= 32
	}
	return r
}

// modL performs full Barrett reduction of a 512-bit value (sixteen
// little-endian 32-bit words) modulo L, transcribed verbatim from
// monocypher.c's mod_l, and returns the 32-byte little-endian result.
func modL(x [16]uint32) [32]byte {
	// r = floor(2^512 / L), precomputed, as in the C source.
	r := [9]uint32{
		0x0a2c131b, 0xed9ce5a3, 0x086329a7, 0x2106215d,
		0xffffffeb, 0xffffffff, 0xffffffff, 0xffffffff, 0xf,
	}

	var xr [25]uint32
	for i := 0; i < 9; i++ {
		var carry uint64
		for j := 0; j < 16; j++ {
			carry += uint64(xr[i+j]) + uint64(r[i])*uint64(x[j])
			xr[i+j] = uint32(carry)
			carry >>= 32
		}
		xr[i+16] = uint32(carry)
	}

	for i := 0; i < 8; i++ {
		xr[i] = 0
	}
	for i := 0; i < 8; i++ {
		var carry uint64
		for j := 0; j < 8-i; j++ {
			carry += uint64(xr[i+j]) + uint64(xr[i+16])*uint64(scalarL[j])
			xr[i+j] = uint32(carry)
			carry >>= 32
		}
	}

	var diff [8]uint32
	carry := uint64(1)
	for i := 0; i < 8; i++ {
		carry += uint64(x[i]) + uint64(^xr[i])
		diff[i] = uint32(carry)
		carry >>= 32
	}

	diff = removeL(diff)

	var reduced [32]byte
	for i := 0; i < 8; i++ {
		store32le(reduced[i*4:], diff[i])
	}
	return reduced
}

// scalarBit returns bit i of s (0 for i<0, matching monocypher.c's
// handling of the sliding-window lookahead).
func scalarBit(s []byte, i int) int32 {
	if i < 0 {
		return 0
	}
	return int32((s[i>>3] >> uint(i&7)) & 1)
}

// slideCtxT implements Monocypher's incremental sliding-window scanner
// (Avanzi 2005), used to read off signed digits of a scalar from the top
// bit down for the combined double-and-add ladder in checkEquation.
type slideCtxT struct {
	nextIndex int16
	nextDigit int8
	nextCheck uint8
}

func slideInit(scalar []byte) slideCtxT {
	// scalar is guaranteed to be below L (checked by the caller, or
	// reduced mod L already); L is under 2^253, so bits 253-255 are
	// always zero. Bit 252 must still be checked (L is close to 2^252).
	i := 252
	for 0 < i && scalarBit(scalar, i) == 0 {
		i--
	}
	return slideCtxT{nextCheck: uint8(i + 1), nextIndex: -1, nextDigit: -1}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func slideStep(ctx *slideCtxT, width, i int, scalar []byte) int {
	if i == int(ctx.nextCheck) {
		if scalarBit(scalar, i) == scalarBit(scalar, i-1) {
			ctx.nextCheck--
		} else {
			w := minInt(width, i+1)
			v := -(int(scalarBit(scalar, i)) << (w - 1))
			for j := 0; j < w-1; j++ {
				v += int(scalarBit(scalar, i-(w-1)+j)) << j
			}
			v += int(scalarBit(scalar, i-w))
			lsb := v & (-v) // smallest set bit of v
			s := 0
			if lsb&0xAA != 0 {
				s |= 1
			}
			if lsb&0xCC != 0 {
				s |= 2
			}
			if lsb&0xF0 != 0 {
				s |= 4
			}
			ctx.nextIndex = int16(i - (w - 1) + s)
			ctx.nextDigit = int8(v >> uint(s))
			ctx.nextCheck -= uint8(w)
		}
	}
	if i == int(ctx.nextIndex) {
		return int(ctx.nextDigit)
	}
	return 0
}
