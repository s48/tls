package hmac

import (
	"bytes"
	crypto_hmac "crypto/hmac"
	crypto_sha256 "crypto/sha256"
	"encoding/hex"
	"math/rand"
	"testing"
)

func hb(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// RFC 4231 HMAC-SHA256 test vectors.
var rfc4231Cases = []struct {
	name string
	key  []byte
	data []byte
	mac  []byte
}{
	{
		"case1",
		hb("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
		[]byte("Hi There"),
		hb("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
	},
	{
		"case2",
		[]byte("Jefe"),
		[]byte("what do ya want for nothing?"),
		hb("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
	},
	{
		"case3",
		hb("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		hb("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"),
		hb("ebb08af3c341bf3f70c518e4d514935d7d4d983a12af6bf87174d5b27d3af446"),
	},
	{
		"case4",
		hb("0102030405060708090a0b0c0d0e0f10111213141516171819"),
		hb("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"),
		hb("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
	},
	{
		// key longer than block size (64 bytes for SHA-256): gets pre-hashed.
		"case6-key-longer-than-blocksize",
		hb("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		[]byte("Test Using Larger Than Block-Size Key - Hash Key First"),
		hb("ae7784e245977b78cd7a9414f496ddbba31ea448bdd61e91c37f002c72f52442"),
	},
	{
		// key AND data both larger than block size.
		"case7-key-and-data-larger-than-blocksize",
		hb("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		[]byte("This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."),
		hb("a1f8b542a612995da0a0ad30ded2ab3a16aa614a135cd4f492516f1ce7d84e05"),
	},
}

func TestRFC4231(t *testing.T) {
	for _, c := range rfc4231Cases {
		t.Run(c.name, func(t *testing.T) {
			got := HmacSha256(c.key, c.data)
			if !bytes.Equal(got[:], c.mac) {
				t.Fatalf("got %x, want %x", got, c.mac)
			}
		})
	}
}

func TestCrossCheckStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(42))
	for i := 0; i < 50; i++ {
		keyLen := r.Intn(200)
		dataLen := r.Intn(500)
		key := make([]byte, keyLen)
		data := make([]byte, dataLen)
		r.Read(key)
		r.Read(data)

		got := HmacSha256(key, data)

		mac := crypto_hmac.New(crypto_sha256.New, key)
		mac.Write(data)
		want := mac.Sum(nil)

		if !bytes.Equal(got[:], want) {
			t.Fatalf("case %d: keyLen=%d dataLen=%d got %x want %x", i, keyLen, dataLen, got, want)
		}
	}
}
