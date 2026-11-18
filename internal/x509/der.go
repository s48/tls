// This file is a strict DER/X.690 TLV reader, a direct port of
// zeitlos's der.c/der.h. The rules below are stricter than the
// specification requires; each one closes a historical class of TLS
// certificate-parsing bug:
//
//   - No allocation: every view is a slice into the caller's buffer.
//   - No recursion: nesting is walked with explicit cursors by the caller.
//   - Indefinite lengths are refused (BER, not DER).
//   - Non-minimal lengths, and leading zero bytes in a length, are refused.
//   - High-tag-number form (tags above 30) is refused; X.509 uses none.
package x509

import (
	"bytes"
	"errors"
	"fmt"
)

// Universal tags used by X.509.
const (
	TagBoolean     = 0x01
	TagInteger     = 0x02
	TagBitString   = 0x03
	TagOctetString = 0x04
	TagNull        = 0x05
	TagOID         = 0x06
	TagUTF8String  = 0x0C
	TagSequence    = 0x30
	TagSet         = 0x31
	TagPrintable   = 0x13
	TagT61String   = 0x14
	TagIA5String   = 0x16
	TagUTCTime     = 0x17
	TagGenTime     = 0x18
	TagStop        = 0xFE // When matching, stop and allow any remaining TLVs.
	TagRepeat      = 0xFF // When matching, repeat the previous tag.
)

// Ctx returns the tag for context-specific, constructed [n], as X.509 uses
// it (e.g. extensions, SPKI algorithm parameters).
func Ctx(n byte) byte { return 0xA0 | n }

// CtxPrimitive returns the tag for context-specific, primitive [n]; SAN
// entries (dNSName, etc.) are these.
func CtxPrimitive(n byte) byte { return 0x80 | n }

// MaxLen is the largest single value accepted, and therefore the largest
// certificate: 2^24 rather than 2^32 so every length computation here is
// provably free of overflow, and because a 16MB certificate is not one.
const MaxLen = 1 << 24

// readHeader reads the identifier and length from the front of in, without
// modifying in. hdr is the header size in bytes; bodyLen is the content
// length. ok is false on any malformation.
func readHeader(in []byte) (tag byte, hdr int, bodyLen int, ok bool) {
	if len(in) < 2 {
		return 0, 0, 0, false
	}

	i := 0
	tag = in[i]
	i++

	// The high-tag-number form (low five bits all set) means the tag
	// continues into following octets. X.509 uses no such tag, so this is
	// refused rather than parsed.
	if tag&0x1F == 0x1F {
		return 0, 0, 0, false
	}

	l := in[i]
	i++

	var length int
	switch {
	case l < 0x80:
		length = int(l)

	case l == 0x80:
		// Indefinite length: BER, not DER.
		return 0, 0, 0, false

	case l == 0xFF:
		// Reserved by X.690.
		return 0, 0, 0, false

	default:
		n := int(l & 0x7F)

		// A length needing more than three octets would exceed MaxLen
		// anyway, and refusing here means the accumulation below cannot
		// overflow rather than being checked afterwards.
		if 3 < n {
			return 0, 0, 0, false
		}
		if len(in) < i+n {
			return 0, 0, 0, false
		}
		// A leading zero octet is a non-minimal encoding.
		if in[i] == 0 {
			return 0, 0, 0, false
		}

		for ; 0 < n; n-- {
			length = (length << 8) | int(in[i])
			i++
		}

		// DER requires the shortest form: anything under 128 must have
		// used the single-octet form.
		if length < 0x80 {
			return 0, 0, 0, false
		}
	}

	if MaxLen < length {
		return 0, 0, 0, false
	}

	// Checked against the enclosing view.
	if len(in)-i < length {
		return 0, 0, 0, false
	}

	return tag, i, length, true
}

// Next reads one TLV from the front of *in, advancing it past the whole
// element. tag receives the identifier octet; body a view of the contents
// only. Returns false on any malformation, at which point *in is left
// unmodified so a caller can report where it stopped.
func Next(in *[]byte, tag *byte, body *[]byte) bool {
	t, hdr, length, ok := readHeader(*in)
	if !ok {
		return false
	}
	*tag = t
	*body = (*in)[hdr : hdr+length]
	*in = (*in)[hdr+length:]
	return true
}

// Expect reads one TLV and requires it to have exactly tag.
func Expect(in *[]byte, tag byte, body *[]byte) bool {
	save := *in
	var got byte
	if !Next(in, &got, body) {
		return false
	}
	if got != tag {
		*in = save
		return false
	}
	return true
}

// ExpectRaw is like Expect, but also returns a view of the entire element,
// header included.
//
// X.509 needs this in two places that both matter: the signature covers the
// encoded tbsCertificate byte for byte, and a DN is compared between issuer
// and subject as encoded bytes. Re-encoding either from a parse is how a
// chain stops linking up.
func ExpectRaw(in *[]byte, tag byte, body, whole *[]byte) bool {
	got, hdr, length, ok := readHeader(*in)
	if !ok {
		return false
	}
	if got != tag {
		return false
	}
	*whole = (*in)[:hdr+length]
	*body = (*in)[hdr : hdr+length]
	*in = (*in)[hdr+length:]
	return true
}

// Skip steps over the next element without looking at it.
func Skip(in *[]byte) bool {
	var tag byte
	var body []byte
	return Next(in, &tag, &body)
}

// Done is true when nothing is left.
func Done(v []byte) bool { return len(v) == 0 }

// TLVT is one parsed DER element: Whole is the entire element as
// encoded (tag, length, and contents); Body is the contents alone.
type TLVT struct {
	Tag   byte
	Body  []byte
	Whole []byte
}

// ParseTLVs parses body -- the contents of a SEQUENCE or SET -- into
// its sibling elements, one TLV per element, in order. It refuses a
// malformed element exactly as Next does, and since it stops only
// once nothing is left, there is no separate "trailing data" check
// to remember alongside it: anything in body that didn't fit
// together as whole elements is caught here.
//
// If any tags are given, the result must have exactly these tags, in
// this order (see Tags), or ParseTLVs itself returns an error --
// folding the shape check into the parse for the common case of a
// SEQUENCE whose fields are fixed, so a caller with a fixed shape in
// mind needs only one call and one error check instead of a
// ParseTLVs/Tags pair.
//
// Parsing a whole SEQUENCE up front like this, rather than reading
// one element at a time with Next/Expect as its fields are needed,
// turns a fixed-shape SEQUENCE's field check into this single call
// and a direct index, instead of a chain of Expect calls each
// carrying its own save-and-restore for a field that might be
// missing.
func ParseTLVs(body []byte, tags ...byte) ([]TLVT, error) {
	var out []TLVT
	rest := body
	for !Done(rest) {
		tag, hdr, length, ok := readHeader(rest)
		if !ok {
			return nil, errors.New("der: malformed element")
		}
		out = append(out, TLVT{
			Tag:   tag,
			Body:  rest[hdr : hdr+length],
			Whole: rest[:hdr+length],
		})
		rest = rest[hdr+length:]
	}
	if 0 < len(tags) && !Tags(out, tags...) {
		return nil, errors.New("der: unexpected element shape")
	}
	return out, nil
}

// Tags reports whether tlvs has exactly these tags, in this order.
// Most callers get this check for free from ParseTLVs; Tags itself
// is for the rest -- a sub-slice of an already-parsed result, as
// tbsCertificate's six required fields are checked here.
func Tags(tlvs []TLVT, tags ...byte) bool {
	tagsLen := len(tags)
	if tagsLen == 0 {
		return len(tlvs) == 0
	}
	limit := tagsLen
	switch tags[tagsLen-1] {
	case TagRepeat:
		if tagsLen < 2 {
			return false // invalid tags
		}
		limit = tagsLen - 2
		if len(tlvs) < limit {
			fmt.Printf("have %d tlvs, want %d+\n", len(tlvs), limit)
			return false
		}
	case TagStop:
		if len(tlvs) < tagsLen-1 { // stop doesn't need to match
			return false
		}
	default:
		if len(tlvs) != tagsLen {
			fmt.Printf("have %d tlvs, want %d\n", len(tlvs), tagsLen)
			return false
		}
	}
	for i, tlv := range tlvs {
		tag := tags[min(i, limit)]
		if tag == TagStop {
			break
		}
		if tlv.Tag != tag {
			fmt.Printf("lost at tag %d: have %d want %d\n", i, tlvs[i].Tag, tag)
			return false
		}
	}
	return true
}

// Uint decodes a non-negative INTEGER that fits in 32 bits. It refuses
// negatives, the non-minimal encodings DER forbids, and anything too large.
func Uint(v []byte) (uint32, bool) {
	if len(v) == 0 {
		return 0, false
	}

	// The top bit of the first octet is the sign. Negative integers exist
	// in DER and have no meaning in any field this reads.
	if v[0]&0x80 != 0 {
		return 0, false
	}

	i := 0

	// A single leading zero is the padding that keeps a large positive
	// value from looking negative; two is non-minimal.
	if 1 < len(v) && v[0] == 0 && v[1]&0x80 == 0 {
		return 0, false
	}
	if v[0] == 0 {
		i = 1
	}

	if 4 < len(v)-i {
		return 0, false
	}

	var val uint32
	for ; i < len(v); i++ {
		val = (val << 8) | uint32(v[i])
	}
	return val, true
}

// OIDIs compares an OID's contents against a literal.
func OIDIs(v, oid []byte) bool {
	return bytes.Equal(v, oid)
}

// BitString returns a BIT STRING's payload, with the unused-bits octet
// removed. It refuses a non-zero unused-bit count and an empty bit string:
// every bit string in a certificate this reads is a whole number of bytes,
// and an empty one is either malformed or a zero-length "signature" that
// must never be handed to a verifier as if it were real.
func BitString(v []byte) ([]byte, bool) {
	if len(v) < 2 {
		return nil, false
	}
	if v[0] != 0 {
		return nil, false
	}
	return v[1:], true
}
