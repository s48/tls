// Package sha384 implements SHA-384: SHA-512 with a different initial
// value, truncated to 48 bytes.
package sha384

import "github.com/s48/tls/crypto/sha512"

const Size = 48

// iv is the SHA-384 initial hash value (FIPS 180-4 section 5.3.4).
var iv = [8]uint64{
	0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
	0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
}

// DigestT is a sha512.DigestT that starts from the SHA-384 value.
type DigestT struct {
	d sha512.DigestT
}

func New() *DigestT {
	return &DigestT{d: *sha512.NewWithState(iv)}
}

func (d *DigestT) Write(p []byte) (int, error) {
	return d.d.Write(p)
}

// Sum returns the 48-byte digest.
func (d *DigestT) Sum() []byte {
	full := d.d.Sum()
	return full[:Size]
}

func Sum384(data []byte) [Size]byte {
	d := New()
	d.Write(data)
	return ([Size]byte)(d.Sum())
}
