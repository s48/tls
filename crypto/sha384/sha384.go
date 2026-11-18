// Package sha384 implements SHA-384, which is SHA-512 with a different
// initial hash value, truncated to 48 bytes. Ported from
// sw/apps/web/sha384.c, which builds it the same way on top of Monocypher's
// SHA-512 compression function.
package sha384

import "tls13/crypto/sha512"

const Size = 48

// iv is the SHA-384 initial hash value (FIPS 180-4 section 5.3.4): the
// fractional parts of the square roots of the 9th through 16th primes.
// This is the only thing that differs from SHA-512 before truncation.
var iv = [8]uint64{
	0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
	0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
}

// DigestT wraps a sha512.DigestT started from the SHA-384 IV. Copying it by
// value yields an independent snapshot, same as sha512.DigestT.
type DigestT struct {
	d sha512.DigestT
}

func New() *DigestT {
	return &DigestT{d: *sha512.NewWithState(iv)}
}

func (d *DigestT) Write(p []byte) (int, error) {
	return d.d.Write(p)
}

// Sum appends the 48-byte SHA-384 digest to dst, truncated from the
// underlying 64-byte SHA-512-shaped output. Truncation is part of the
// definition, not an optimization: the remaining 16 bytes are discarded.
func (d *DigestT) Sum(dst []byte) []byte {
	full := d.d.Sum(nil)
	return append(dst, full[:Size]...)
}

func Sum384(data []byte) [Size]byte {
	d := New()
	d.Write(data)
	var out [Size]byte
	copy(out[:], d.Sum(nil))
	return out
}
