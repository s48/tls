package chacha20poly1305

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func hb(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// RFC 8439 section 2.3.2 test vector.
func TestChaCha20Block(t *testing.T) {
	var key [32]byte
	copy(key[:], hb(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
	var nonce [12]byte
	copy(nonce[:], hb(t, "000000090000004a00000000"))

	want := hb(t, "10f1e7e4d13b5915500fdd1fa32071c4"+
		"c7d1f4c733c068030422aa9ac3d46c4e"+
		"d2826446079faa0914c2d705d98b02a2"+
		"b5129cd1de164eb9cbd083e8a2503c4e")

	got := make([]byte, 64)
	ChaCha20IETF(got, nil, key, nonce, 1)
	if !bytes.Equal(got, want) {
		t.Errorf("block mismatch:\n got %x\nwant %x", got, want)
	}
}

// RFC 8439 section 2.5.2 test vector.
func TestPoly1305MAC(t *testing.T) {
	var key [32]byte
	copy(key[:], hb(t, "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"))
	msg := []byte("Cryptographic Forum Research Group")
	want := hb(t, "a8061dc1305136c6c22b8baf0c0127a9")

	got := Poly1305(key, msg)
	if !bytes.Equal(got[:], want) {
		t.Errorf("mac mismatch:\n got %x\nwant %x", got, want)
	}
}

// RFC 8439 section 2.8.2 full AEAD test vector.
func TestAEAD_RFC8439(t *testing.T) {
	var key [32]byte
	copy(key[:], hb(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"))
	var nonce [12]byte
	copy(nonce[:], hb(t, "070000004041424344454647"))
	ad := hb(t, "50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: " +
		"If I could offer you only one tip for the future, " +
		"sunscreen would be it.")

	wantCiphertext := hb(t, "d31a8d34648e60db7b86afbc53ef7ec2"+
		"a4aded51296e08fea9e2b5a736ee62d6"+
		"3dbea45e8ca9671282fafb69da92728b"+
		"1a71de0a9e060b2905d6a5b67ecd3b36"+
		"92ddbd7f2d778b8c9803aee328091b58"+
		"fab324e4fad675945585808b4831d7bc"+
		"3ff4def08e4b7a9de576d26586cec64b"+
		"6116")
	wantTag := hb(t, "1ae10b594f09e26a7e902ecbd0600691")

	ciphertext, tag := Seal(key, nonce, ad, plaintext)
	if !bytes.Equal(ciphertext, wantCiphertext) {
		t.Errorf("ciphertext mismatch:\n got %x\nwant %x", ciphertext, wantCiphertext)
	}
	if !bytes.Equal(tag[:], wantTag) {
		t.Errorf("tag mismatch:\n got %x\nwant %x", tag, wantTag)
	}

	got, ok := Open(key, nonce, ad, ciphertext, tag)
	if !ok {
		t.Fatal("Open failed to verify a genuine tag")
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("decrypted plaintext mismatch:\n got %q\nwant %q", got, plaintext)
	}
}

func TestOpenRejectsTamperedCiphertextAndAD(t *testing.T) {
	var key [32]byte
	copy(key[:], hb(t, "0101010101010101010101010101010101010101010101010101010101010101"))
	var nonce [12]byte
	copy(nonce[:], hb(t, "020202020202020202020202"))
	ad := []byte("associated data")
	plaintext := []byte("some plaintext to protect")

	ciphertext, tag := Seal(key, nonce, ad, plaintext)

	if _, ok := Open(key, nonce, ad, ciphertext, tag); !ok {
		t.Fatal("Open rejected a genuine tag")
	}

	tampered := append([]byte{}, ciphertext...)
	tampered[0] ^= 0x01
	if _, ok := Open(key, nonce, ad, tampered, tag); ok {
		t.Error("Open accepted tampered ciphertext")
	}

	tamperedAD := append([]byte{}, ad...)
	tamperedAD[0] ^= 0x01
	if _, ok := Open(key, nonce, tamperedAD, ciphertext, tag); ok {
		t.Error("Open accepted tampered associated data")
	}

	var wrongTag [16]byte
	copy(wrongTag[:], tag[:])
	wrongTag[0] ^= 0x01
	if _, ok := Open(key, nonce, ad, ciphertext, wrongTag); ok {
		t.Error("Open accepted a corrupted tag")
	}
}

func TestSealOpenEmptyAndOddLengths(t *testing.T) {
	var key [32]byte
	copy(key[:], hb(t, "0303030303030303030303030303030303030303030303030303030303030303"[:64]))
	var nonce [12]byte
	copy(nonce[:], hb(t, "040404040404040404040404"))

	for _, n := range []int{0, 1, 15, 16, 17, 63, 64, 65, 200} {
		plaintext := make([]byte, n)
		for i := range plaintext {
			plaintext[i] = byte(i)
		}
		ad := []byte("ad")
		ciphertext, tag := Seal(key, nonce, ad, plaintext)
		got, ok := Open(key, nonce, ad, ciphertext, tag)
		if !ok {
			t.Fatalf("len=%d: Open failed", n)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("len=%d: roundtrip mismatch", n)
		}
	}

	// Empty associated data must also work.
	ciphertext, tag := Seal(key, nonce, nil, []byte("hello"))
	got, ok := Open(key, nonce, nil, ciphertext, tag)
	if !ok || !bytes.Equal(got, []byte("hello")) {
		t.Fatal("empty-AD roundtrip failed")
	}
}
