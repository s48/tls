package x509

import (
	"bytes"
	"testing"
)

func TestValidTLVs(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		tag  byte
		body []byte
	}{
		{"boolean", []byte{0x01, 0x01, 0xFF}, 0x01, []byte{0xFF}},
		{"integer", []byte{0x02, 0x01, 0x05}, 0x02, []byte{0x05}},
		{"integer-padded", []byte{0x02, 0x02, 0x00, 0x80}, 0x02, []byte{0x00, 0x80}},
		{"octet-string", []byte{0x04, 0x03, 'a', 'b', 'c'}, 0x04, []byte{'a', 'b', 'c'}},
		{"sequence", []byte{0x30, 0x03, 0x02, 0x01, 0x05}, 0x30, []byte{0x02, 0x01, 0x05}},
		{"bit-string", []byte{0x03, 0x02, 0x00, 0xFF}, 0x03, []byte{0x00, 0xFF}},
		{"long-form-len-129", append([]byte{0x04, 0x81, 0x81}, make([]byte, 129)...), 0x04, make([]byte, 129)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := c.in
			var tag byte
			var body []byte
			if !Next(&in, &tag, &body) {
				t.Fatalf("Next refused valid input")
			}
			if tag != c.tag {
				t.Errorf("tag = %#x, want %#x", tag, c.tag)
			}
			if !bytes.Equal(body, c.body) {
				t.Errorf("body = %x, want %x", body, c.body)
			}
			if !Done(in) {
				t.Errorf("leftover input after consuming the one TLV: %x", in)
			}
		})
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
	}{
		{"too-short", []byte{0x01}},
		{"empty", []byte{}},
		{"high-tag-number", []byte{0x1F, 0x01, 0x00}},
		{"indefinite-length", []byte{0x30, 0x80, 0x00, 0x00}},
		{"reserved-0xFF-length", []byte{0x04, 0xFF, 0x00}},
		{"length-of-length-too-long", append([]byte{0x04, 0x84}, make([]byte, 4+16)...)},
		{"leading-zero-length-octet", []byte{0x04, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5}},
		{"non-minimal-short-form", []byte{0x04, 0x81, 0x05, 1, 2, 3, 4, 5}},
		{"length-exceeds-view", []byte{0x04, 0x05, 1, 2}},
		{"length-of-length-exceeds-view", []byte{0x04, 0x82, 0x01}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := c.in
			save := make([]byte, len(in))
			copy(save, in)
			var tag byte
			var body []byte
			if Next(&in, &tag, &body) {
				t.Fatalf("Next accepted malformed input %x", c.in)
			}
			if !bytes.Equal(in, save) {
				t.Errorf("Next modified *in on refusal: got %x, want %x", in, save)
			}
		})
	}
}

func TestExpect(t *testing.T) {
	in := []byte{0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
	var body []byte
	if !Expect(&in, 0x02, &body) {
		t.Fatalf("Expect refused matching tag")
	}
	if !bytes.Equal(body, []byte{0x05}) {
		t.Errorf("body = %x", body)
	}

	// Mismatched tag must leave *in unmodified.
	save := make([]byte, len(in))
	copy(save, in)
	if Expect(&in, 0x99, &body) {
		t.Fatalf("Expect accepted a mismatched tag")
	}
	if !bytes.Equal(in, save) {
		t.Errorf("Expect modified *in on tag mismatch: got %x, want %x", in, save)
	}
}

func TestExpectRaw(t *testing.T) {
	in := []byte{0x30, 0x03, 0x02, 0x01, 0x05, 0xAA}
	var body, whole []byte
	if !ExpectRaw(&in, 0x30, &body, &whole) {
		t.Fatalf("ExpectRaw refused valid input")
	}
	if !bytes.Equal(whole, []byte{0x30, 0x03, 0x02, 0x01, 0x05}) {
		t.Errorf("whole = %x", whole)
	}
	if !bytes.Equal(body, []byte{0x02, 0x01, 0x05}) {
		t.Errorf("body = %x", body)
	}
	if !bytes.Equal(in, []byte{0xAA}) {
		t.Errorf("remaining in = %x", in)
	}
}

func TestSkip(t *testing.T) {
	in := []byte{0x02, 0x01, 0x05, 0x01, 0x01, 0xFF}
	if !Skip(&in) {
		t.Fatalf("Skip refused valid input")
	}
	if !bytes.Equal(in, []byte{0x01, 0x01, 0xFF}) {
		t.Errorf("in after Skip = %x", in)
	}
	if !Skip(&in) {
		t.Fatalf("Skip refused second valid input")
	}
	if !Done(in) {
		t.Errorf("expected Done after skipping both elements, got %x", in)
	}
}

func TestUint(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want uint32
		ok   bool
	}{
		{"zero", []byte{0x00}, 0, true},
		{"small", []byte{0x05}, 5, true},
		{"padded-positive", []byte{0x00, 0x80}, 0x80, true},
		{"max-uint32", []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF}, 0xFFFFFFFF, true},
		{"negative-if-unpadded", []byte{0xFF, 0xFF, 0xFF, 0xFF}, 0, false},
		{"empty", []byte{}, 0, false},
		{"negative-sign-bit", []byte{0x80}, 0, false},
		{"non-minimal-double-zero", []byte{0x00, 0x00, 0x80}, 0, false},
		{"too-large", []byte{0x01, 0x02, 0x03, 0x04, 0x05}, 0, false},
		{"padded-but-not-needed", []byte{0x00, 0x05}, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Uint(c.in)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if ok && got != c.want {
				t.Errorf("got = %d, want %d", got, c.want)
			}
		})
	}
}

func TestOIDIs(t *testing.T) {
	oid := []byte{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B}
	if !OIDIs(oid, oid) {
		t.Errorf("identical OID bytes did not compare equal")
	}
	if OIDIs(oid, oid[:len(oid)-1]) {
		t.Errorf("truncated OID compared equal")
	}
}

func TestBitString(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want []byte
		ok   bool
	}{
		{"valid", []byte{0x00, 0xFF, 0x80}, []byte{0xFF, 0x80}, true},
		{"empty", []byte{}, nil, false},
		{"only-unused-octet", []byte{0x00}, nil, false},
		{"nonzero-unused-bits", []byte{0x03, 0xF8}, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := BitString(c.in)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if ok && !bytes.Equal(got, c.want) {
				t.Errorf("got = %x, want %x", got, c.want)
			}
		})
	}
}

// FuzzNext asserts the parser never panics and always makes progress
// (shrinks *in) on success, over arbitrary attacker-chosen bytes.
func FuzzNext(f *testing.F) {
	seeds := [][]byte{
		{0x01, 0x01, 0xFF},
		{0x02, 0x01, 0x05},
		{0x30, 0x03, 0x02, 0x01, 0x05},
		{0x30, 0x80, 0x00, 0x00},
		{0x04, 0xFF, 0x00},
		{0x1F, 0x01, 0x00},
		{0x04, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5},
		{0x03, 0x02, 0x00, 0xFF},
		{},
		{0x00},
		{0x04, 0x05, 1, 2},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		in := data
		for !Done(in) {
			before := len(in)
			var tag byte
			var body []byte
			if !Next(&in, &tag, &body) {
				break
			}
			if before <= len(in) {
				t.Fatalf("Next did not shrink *in: before=%d after=%d", before, len(in))
			}
		}
	})
}
