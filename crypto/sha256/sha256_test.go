package sha256

import (
	"bytes"
	cryptosha256 "crypto/sha256"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestVectors(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", []byte(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"[:64]},
		{"abc", []byte("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"[:64]},
		{"56byte", []byte("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
			"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"[:64]},
		{"112byte", []byte("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
			"cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"[:64]},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Sum256(c.in)
			want := mustHex(c.want[:64])
			if !bytes.Equal(got[:], want) {
				t.Errorf("got %x want %x", got, want)
			}
		})
	}
}

func TestMillionA(t *testing.T) {
	data := bytes.Repeat([]byte("a"), 1000000)
	got := Sum256(data)
	want := mustHex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")[:32]
	if !bytes.Equal(got[:], want) {
		t.Errorf("got %x want %x", got, want)
	}
}

func TestStreaming(t *testing.T) {
	data := []byte(strings.Repeat("The quick brown fox jumps over the lazy dog. ", 100))
	want := Sum256(data)

	d := New()
	for i := 0; i < len(data); i++ {
		d.Write(data[i : i+1])
	}
	var got [Size]byte
	copy(got[:], d.Sum(nil))
	if got != want {
		t.Errorf("streaming byte-at-a-time mismatch: got %x want %x", got, want)
	}
}

func TestSumNonDestructive(t *testing.T) {
	d := New()
	d.Write([]byte("hello"))
	sum1 := d.Sum(nil)
	sum2 := d.Sum(nil)
	if !bytes.Equal(sum1, sum2) {
		t.Fatalf("Sum not idempotent: %x vs %x", sum1, sum2)
	}
	d.Write([]byte(" world"))
	sum3 := d.Sum(nil)
	want := Sum256([]byte("hello world"))
	if !bytes.Equal(sum3, want[:]) {
		t.Fatalf("Write after Sum broken: got %x want %x", sum3, want)
	}
}

// TestSnapshot verifies the by-value-copy property the TLS transcript
// trick depends on: a copy of a *DigestT's value, taken mid-stream, must
// be unaffected by further Writes to the original, and must itself
// still produce the correct digest for the data it had seen at copy time.
func TestSnapshot(t *testing.T) {
	d := New()
	d.Write([]byte("first part "))

	snapshot := *d // value copy

	d.Write([]byte("second part"))

	gotOriginal := d.Sum(nil)
	wantOriginal := Sum256([]byte("first part second part"))
	if !bytes.Equal(gotOriginal, wantOriginal[:]) {
		t.Fatalf("original mismatch: got %x want %x", gotOriginal, wantOriginal)
	}

	gotSnapshot := snapshot.Sum(nil)
	wantSnapshot := Sum256([]byte("first part "))
	if !bytes.Equal(gotSnapshot, wantSnapshot[:]) {
		t.Fatalf("snapshot mismatch: got %x want %x", gotSnapshot, wantSnapshot)
	}

	// snapshot must also remain independently writable without affecting d.
	snapshot.Write([]byte("diverged"))
	gotSnapshot2 := snapshot.Sum(nil)
	wantSnapshot2 := Sum256([]byte("first part diverged"))
	if !bytes.Equal(gotSnapshot2, wantSnapshot2[:]) {
		t.Fatalf("snapshot divergence mismatch: got %x want %x", gotSnapshot2, wantSnapshot2)
	}
}

// TestAgainstStdlib cross-checks against crypto/sha256 in test code only.
func TestAgainstStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(42))
	for i := 0; i < 200; i++ {
		n := r.Intn(2000)
		data := make([]byte, n)
		r.Read(data)
		got := Sum256(data)
		want := cryptosha256.Sum256(data)
		if got != want {
			t.Fatalf("mismatch at len=%d: got %x want %x", n, got, want)
		}
	}
}
