// A strict DER reader. Views are slices of the caller's buffer, and
// nesting is walked by the caller rather than by recursion. Refused:
//
//  - indefinite lengths (BER, not DER)
//  - non-minimal lengths, and leading zero bytes in a length
//  - the high-tag-number form, which X.509 does not use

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

// Ctx returns the tag for context-specific, constructed [n].
func Ctx(n byte) byte { return 0xA0 | n }

// CtxPrimitive returns the tag for context-specific, primitive [n].
func CtxPrimitive(n byte) byte { return 0x80 | n }

// MaxLen is the largest value accepted. It keeps length computations
// free of overflow.
const MaxLen = 1 << 24

// readHeader reads the tag and length at the front of in. hdr is the
// size of the header and bodyLen that of the contents.
func readHeader(in []byte) (tag byte, hdr int, bodyLen int, ok bool) {
	if len(in) < 2 {
		return 0, 0, 0, false
	}

	i := 0
	tag = in[i]
	i++

	// High-tag-number form.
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

		// Would exceed MaxLen. Refused here so that the accumulation below
		// cannot overflow.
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

		// DER requires the shortest form.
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

// Next reads one TLV from the front of *in and advances past it. If it
// is malformed, Next returns false and leaves *in unmodified.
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

// ExpectRaw is like Expect, but also returns the entire element, header
// included, for things that are signed or compared as encoded.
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

// TLVT is one DER element: Whole is all of it, and Body just the
// contents.
type TLVT struct {
	Tag   byte
	Body  []byte
	Whole []byte
}

// ParseTLVs parses body, the contents of a SEQUENCE or SET, into its
// elements. It returns an error if any is malformed, or, when tags are
// given, if they do not match (see Tags).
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
// TagRepeat and TagStop are special; see their definitions.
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

// Uint decodes a non-negative INTEGER that fits in 32 bits.
func Uint(v []byte) (uint32, bool) {
	if len(v) == 0 {
		return 0, false
	}

	// The top bit of the first octet is the sign.
	if v[0]&0x80 != 0 {
		return 0, false
	}

	i := 0

	// One leading zero may be needed to keep the value positive; otherwise
	// it is non-minimal.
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

// BitString returns a BIT STRING's payload. It refuses an empty one and
// one that is not a whole number of bytes.
func BitString(v []byte) ([]byte, bool) {
	if len(v) < 2 {
		return nil, false
	}
	if v[0] != 0 {
		return nil, false
	}
	return v[1:], true
}
