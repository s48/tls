package tls13

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func hb(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// RFC 5869 Appendix A.1-A.3 (SHA-256) test vectors. The hex strings
// below were computed independently with Python's hmac/hashlib
// (not hand-transcribed from the RFC text) and cross-checked against
// the well-known published values before being pasted in here.
func TestRFC5869Vectors(t *testing.T) {
	cases := []struct {
		name   string
		ikm    []byte
		salt   []byte
		info   []byte
		length int
		prk    string
		okm    string
	}{
		{
			name:   "case1_basic",
			ikm:    hb("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
			salt:   hb("000102030405060708090a0b0c"),
			info:   hb("f0f1f2f3f4f5f6f7f8f9"),
			length: 42,
			prk:    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
			okm:    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
		},
		{
			name:   "case2_longer",
			ikm:    hb("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"),
			salt:   hb("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"),
			info:   hb("b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
			length: 82,
			prk:    "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
			okm:    "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
		},
		{
			name:   "case3_zero_salt_and_info",
			ikm:    hb("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
			salt:   nil,
			info:   nil,
			length: 42,
			prk:    "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
			okm:    "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			prk := hkdfExtract(c.salt, c.ikm)
			wantPRK := hb(c.prk)
			if !bytes.Equal(prk[:], wantPRK) {
				t.Fatalf("hkdfExtract: got %x, want %x", prk, wantPRK)
			}

			okm, err := hkdfExpand(prk, c.info, c.length)
			if err != nil {
				t.Fatalf("hkdfExpand: unexpected error: %v", err)
			}
			wantOKM := hb(c.okm)
			if !bytes.Equal(okm, wantOKM) {
				t.Fatalf("hkdfExpand: got %x, want %x", okm, wantOKM)
			}
		})
	}
}

// Independent re-implementation of the Extract/Expand algorithm using
// crypto/hmac + crypto/sha256 directly, run against random inputs, to
// cross-check the production code from a second angle beyond the
// three fixed RFC vectors above.
func stdlibExtract(salt, ikm []byte) [32]byte {
	if len(salt) == 0 {
		salt = make([]byte, 32)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func stdlibExpand(prk [32]byte, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var t []byte
	counter := byte(1)
	for len(out) < length {
		mac := hmac.New(sha256.New, prk[:])
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
		counter++
	}
	return out[:length]
}

func TestCrossCheckAgainstIndependentImpl(t *testing.T) {
	type tc struct {
		ikm, salt, info []byte
		length          int
	}
	tests := []tc{
		{ikm: hb("deadbeef"), salt: hb("00"), info: hb("f0f0f0"), length: 1},
		{ikm: hb("0102030405"), salt: nil, info: nil, length: 32},
		{ikm: bytes.Repeat([]byte{0x42}, 100), salt: bytes.Repeat([]byte{0x24}, 50), info: bytes.Repeat([]byte{0x7f}, 17), length: 97},
		{ikm: hb("aa"), salt: hb("bb"), info: hb("cc"), length: 255},
		{ikm: hb("aa"), salt: hb("bb"), info: nil, length: 8160}, // max = 255*HashLen
	}

	for i, tt := range tests {
		gotPRK := hkdfExtract(tt.salt, tt.ikm)
		wantPRK := stdlibExtract(tt.salt, tt.ikm)
		if gotPRK != wantPRK {
			t.Fatalf("case %d: hkdfExtract mismatch: got %x, want %x", i, gotPRK, wantPRK)
		}

		gotOKM, err := hkdfExpand(gotPRK, tt.info, tt.length)
		if err != nil {
			t.Fatalf("case %d: hkdfExpand: unexpected error: %v", i, err)
		}
		wantOKM := stdlibExpand(wantPRK, tt.info, tt.length)
		if !bytes.Equal(gotOKM, wantOKM) {
			t.Fatalf("case %d: hkdfExpand mismatch: got %x, want %x", i, gotOKM, wantOKM)
		}
	}
}

func TestExpandMaxLengthBound(t *testing.T) {
	var prk [32]byte
	if _, err := hkdfExpand(prk, nil, maxExpand); err != nil {
		t.Fatalf("hkdfExpand at exactly maxExpand (%d) should succeed, got error: %v", maxExpand, err)
	}
	if _, err := hkdfExpand(prk, nil, maxExpand+1); err == nil {
		t.Fatalf("hkdfExpand at maxExpand+1 should fail, got no error")
	}
	if _, err := hkdfExpand(prk, nil, -1); err == nil {
		t.Fatalf("hkdfExpand with negative length should fail, got no error")
	}
}

func TestExtractEmptySaltDefaultsToZeros(t *testing.T) {
	ikm := hb("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	withNil := hkdfExtract(nil, ikm)
	withExplicitZeros := hkdfExtract(make([]byte, HashLen), ikm)
	if withNil != withExplicitZeros {
		t.Fatalf("hkdfExtract(nil, ikm) = %x, want same as hkdfExtract(32 zero bytes, ikm) = %x", withNil, withExplicitZeros)
	}
}
