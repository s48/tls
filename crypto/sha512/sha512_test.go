package sha512

import (
	"bytes"
	cryptosha512 "crypto/sha512"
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
		msg  []byte
		want string
	}{
		{
			"empty",
			[]byte{},
			"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
		},
		{
			"abc",
			[]byte("abc"),
			"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
		},
		{
			"two-block 112 bytes",
			[]byte("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
			"8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Sum512(c.msg)
			if hex.EncodeToString(got[:]) != c.want {
				t.Errorf("got %x, want %s", got, c.want)
			}
		})
	}
}

func TestMillionA(t *testing.T) {
	want := "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
	d := New()
	buf := bytes.Repeat([]byte("a"), 1000)
	for i := 0; i < 1000; i++ {
		d.Write(buf)
	}
	got := d.Sum(nil)
	if hex.EncodeToString(got) != want {
		t.Errorf("got %x, want %s", got, want)
	}
}

func TestSnapshotByValueCopyIsIndependent(t *testing.T) {
	d := New()
	d.Write([]byte("hello "))
	snapshotSum := Sum512([]byte("hello world"))

	snap := *d // by-value copy
	d.Write([]byte("EXTRA DATA THAT MUST NOT AFFECT THE SNAPSHOT"))

	snap.Write([]byte("world"))
	got := snap.Sum(nil)
	if !bytes.Equal(got, snapshotSum[:]) {
		t.Errorf("snapshot diverged: got %x want %x", got, snapshotSum)
	}

	// original must still be independently correct for its own data
	want := Sum512([]byte("hello EXTRA DATA THAT MUST NOT AFFECT THE SNAPSHOT"))
	got2 := d.Sum(nil)
	if !bytes.Equal(got2, want[:]) {
		t.Errorf("original diverged: got %x want %x", got2, want)
	}
}

func TestCrossCheckStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(12345))
	for i := 0; i < 200; i++ {
		n := r.Intn(2000)
		data := make([]byte, n)
		r.Read(data)
		got := Sum512(data)
		want := cryptosha512.Sum512(data)
		if got != want {
			t.Fatalf("len %d: got %x want %x", n, got, want)
		}

		// also exercise incremental Write in multiple chunks
		d := New()
		chunk := 1 + r.Intn(97)
		for off := 0; off < len(data); off += chunk {
			end := off + chunk
			if len(data) < end {
				end = len(data)
			}
			d.Write(data[off:end])
		}
		gotInc := d.Sum(nil)
		if !bytes.Equal(gotInc, want[:]) {
			t.Fatalf("incremental len %d chunk %d: got %x want %x", n, chunk, gotInc, want)
		}
	}
}

func TestNewWithState(t *testing.T) {
	// NewWithState(StdIV) must behave identically to New().
	d1 := New()
	d2 := NewWithState(StdIV)
	msg := []byte(strings.Repeat("x", 300))
	d1.Write(msg)
	d2.Write(msg)
	if !bytes.Equal(d1.Sum(nil), d2.Sum(nil)) {
		t.Fatal("NewWithState(StdIV) does not match New()")
	}
}
