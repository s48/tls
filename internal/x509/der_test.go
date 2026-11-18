package x509

import (
	"bytes"
	"testing"
)

func TestParseTLVs(t *testing.T) {
	// SEQUENCE's contents: INTEGER 5, OCTET STRING "ab", BOOLEAN TRUE.
	body := []byte{
		0x02, 0x01, 0x05,
		0x04, 0x02, 'a', 'b',
		0x01, 0x01, 0xFF,
	}
	tlvs, err := ParseTLVs(body)
	if err != nil {
		t.Fatalf("ParseTLVs: unexpected error: %v", err)
	}
	if !Tags(tlvs, TagInteger, TagOctetString, TagBoolean) {
		t.Fatalf("Tags mismatch: got %v", tagsOf(tlvs))
	}
	if !bytes.Equal(tlvs[0].Body, []byte{0x05}) {
		t.Errorf("tlvs[0].Body = %x, want 05", tlvs[0].Body)
	}
	if !bytes.Equal(tlvs[0].Whole, []byte{0x02, 0x01, 0x05}) {
		t.Errorf("tlvs[0].Whole = %x, want 02 01 05", tlvs[0].Whole)
	}
	if !bytes.Equal(tlvs[1].Body, []byte{'a', 'b'}) {
		t.Errorf("tlvs[1].Body = %x, want 6162", tlvs[1].Body)
	}
}

func tagsOf(tlvs []TLVT) []byte {
	out := make([]byte, len(tlvs))
	for i, t := range tlvs {
		out[i] = t.Tag
	}
	return out
}

func TestParseTLVsEmpty(t *testing.T) {
	tlvs, err := ParseTLVs(nil)
	if err != nil {
		t.Fatalf("ParseTLVs(nil): unexpected error: %v", err)
	}
	if len(tlvs) != 0 {
		t.Fatalf("ParseTLVs(nil) = %v, want empty", tlvs)
	}
}

func TestParseTLVsMalformedElement(t *testing.T) {
	// A well-formed INTEGER followed by a truncated header (a lone
	// tag byte with nothing after it).
	body := []byte{0x02, 0x01, 0x05, 0x04}
	_, err := ParseTLVs(body)
	if err == nil {
		t.Fatal("ParseTLVs accepted a body ending in a truncated element")
	}
}

func TestParseTLVsTrailingGarbageIsMalformed(t *testing.T) {
	// A well-formed INTEGER followed by bytes that don't form a
	// second whole element (a length claiming more bytes than
	// remain) -- this is the "trailing data" case that a caller
	// used to check separately with Done; here it's just another
	// way for an element to fail to parse.
	body := []byte{0x02, 0x01, 0x05, 0x04, 0x05, 'a', 'b'}
	_, err := ParseTLVs(body)
	if err == nil {
		t.Fatal("ParseTLVs accepted a body with a malformed trailing element")
	}
}

// TestParseTLVsWithExpectedTags confirms the combined form -- tags
// given directly to ParseTLVs -- accepts a matching shape and
// refuses a mismatched one, without a separate Tags call.
func TestParseTLVsWithExpectedTags(t *testing.T) {
	body := []byte{
		0x02, 0x01, 0x05, // INTEGER 5
		0x04, 0x02, 'a', 'b', // OCTET STRING "ab"
	}

	tlvs, err := ParseTLVs(body, TagInteger, TagOctetString)
	if err != nil {
		t.Fatalf("ParseTLVs with matching tags: unexpected error: %v", err)
	}
	if !bytes.Equal(tlvs[0].Body, []byte{0x05}) {
		t.Errorf("tlvs[0].Body = %x, want 05", tlvs[0].Body)
	}

	_, err = ParseTLVs(body, TagOctetString, TagInteger)
	if err == nil {
		t.Error("ParseTLVs accepted out-of-order expected tags")
	}
	_, err = ParseTLVs(body, TagInteger)
	if err == nil {
		t.Error("ParseTLVs accepted a short expected-tag list")
	}
	_, err = ParseTLVs(body, TagInteger, TagOctetString, TagBoolean)
	if err == nil {
		t.Error("ParseTLVs accepted a long expected-tag list")
	}

	// No tags given at all: the old, unchecked form still works.
	_, err = ParseTLVs(body)
	if err != nil {
		t.Errorf("ParseTLVs with no expected tags: unexpected error: %v", err)
	}
}

func TestTags(t *testing.T) {
	tlvs := []TLVT{{Tag: TagInteger}, {Tag: TagOID}}
	if !Tags(tlvs, TagInteger, TagOID) {
		t.Error("Tags should match an exact, in-order tag list")
	}
	if Tags(tlvs, TagOID, TagInteger) {
		t.Error("Tags matched out-of-order tags")
	}
	if Tags(tlvs, TagInteger) {
		t.Error("Tags matched a short tag list")
	}
	if Tags(tlvs, TagInteger, TagOID, TagBoolean) {
		t.Error("Tags matched a long tag list")
	}
	if !Tags(nil) {
		t.Error("Tags(nil) with no expected tags should match")
	}

	// Testing repetitions.
	tlvs = []TLVT{{Tag: TagInteger}}
	if !Tags(tlvs, TagInteger, TagOID, TagRepeat) {
		t.Error("Tags should match no repetitions")
	}
	tlvs = []TLVT{{Tag: TagInteger}, {Tag: TagOID}}
	if !Tags(tlvs, TagInteger, TagOID, TagRepeat) {
		t.Error("Tags should match one repetition")
	}
	tlvs = []TLVT{{Tag: TagInteger}, {Tag: TagOID}, {Tag: TagOID}}
	if !Tags(tlvs, TagInteger, TagOID, TagRepeat) {
		t.Error("Tags should match two repetitions")
	}
	tlvs = []TLVT{{Tag: TagInteger}, {Tag: TagOID}, {Tag: TagInteger}}
	if Tags(tlvs, TagInteger, TagOID, TagRepeat) {
		t.Error("Tags should no match mixed repetitions")
	}

	// Testing stop.
	tlvs = []TLVT{{Tag: TagInteger}}
	if !Tags(tlvs, TagInteger, TagStop) {
		t.Error("Tags should match no extras")
	}
	tlvs = []TLVT{{Tag: TagInteger}, {Tag: TagOID}}
	if !Tags(tlvs, TagInteger, TagStop) {
		t.Error("Tags should match one extra")
	}
	tlvs = []TLVT{{Tag: TagInteger}}
	if Tags(tlvs, TagInteger, TagOID, TagStop) {
		t.Error("Tags should not match short TLVs")
	}
}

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
