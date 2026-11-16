package sha384

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"math/rand"
	"testing"
)

func TestVectors(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{
			"empty",
			[]byte(""),
			"38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
		},
		{
			"abc",
			[]byte("abc"),
			"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
		},
		{
			"two-block",
			[]byte("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
			"09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Sum384(c.data)
			if hex.EncodeToString(got[:]) != c.want {
				t.Fatalf("got %x want %s", got, c.want)
			}
		})
	}
}

func TestMillionA(t *testing.T) {
	data := bytes.Repeat([]byte("a"), 1000000)
	got := Sum384(data)
	want := "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("got %x want %s", got, want)
	}
}

func TestCrossCheckStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		n := r.Intn(600)
		data := make([]byte, n)
		r.Read(data)
		got := Sum384(data)
		want := sha512.Sum384(data)
		if got != want {
			t.Fatalf("len %d: got %x want %x", n, got, want)
		}
	}
}

func TestStreaming(t *testing.T) {
	data := bytes.Repeat([]byte("xyz"), 500)
	d := New()
	for i := 0; i < len(data); i++ {
		d.Write(data[i : i+1])
	}
	got := d.Sum(nil)
	want := Sum384(data)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("streaming mismatch: got %x want %x", got, want)
	}
}
