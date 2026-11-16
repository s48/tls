package x509

import (
	"bytes"
	"os"
	"testing"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("reading testdata/%s: %v", name, err)
	}
	return data
}

func TestPlainLeaf(t *testing.T) {
	c, err := Parse(loadFixture(t, "plain.der"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if c.Version != 3 {
		t.Errorf("Version = %d, want 3", c.Version)
	}
	if c.KeyAlg != KeyRSA {
		t.Errorf("KeyAlg = %v, want KeyRSA", c.KeyAlg)
	}
	if len(c.RSAModulus) != 256 {
		t.Errorf("len(RSAModulus) = %d, want 256 (2048-bit, sign padding removed)", len(c.RSAModulus))
	}
	if n := len(c.RSAExponent); n < 1 || n > 4 {
		t.Errorf("len(RSAExponent) = %d, want 1..4", n)
	}
	if c.SigAlg != SigRSAPKCS1SHA256 {
		t.Errorf("SigAlg = %v, want SigRSAPKCS1SHA256", c.SigAlg)
	}
	if len(c.Signature) != 256 {
		t.Errorf("len(Signature) = %d, want 256 (one modulus wide)", len(c.Signature))
	}
	if !c.HasSAN {
		t.Error("HasSAN = false, want true")
	}
	if c.IsCA {
		t.Error("IsCA = true, want false (leaf)")
	}
	if len(c.TBS) == 0 || c.TBS[0] != 0x30 {
		t.Error("TBS is not the encoded SEQUENCE")
	}
	if c.NotAfter <= c.NotBefore {
		t.Error("validity is not ordered")
	}

	cases := []struct {
		host string
		want bool
		desc string
	}{
		{"example.com", true, "matches its SAN"},
		{"www.example.com", true, "matches its second SAN"},
		{"EXAMPLE.COM", true, "matching is case-insensitive"},
		{"evil.com", false, "does not match another host"},
		{"example.com.evil.com", false, "no suffix confusion"},
		{"xample.com", false, "no prefix confusion"},
		{"", false, "empty host matches nothing"},
	}
	for _, tc := range cases {
		if got := c.MatchesHost(tc.host); got != tc.want {
			t.Errorf("MatchesHost(%q) = %v, want %v (%s)", tc.host, got, tc.want, tc.desc)
		}
	}
}

func TestWildcardLeaf(t *testing.T) {
	c, err := Parse(loadFixture(t, "wildcard.der"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	cases := []struct {
		host string
		want bool
		desc string
	}{
		{"a.example.com", true, "wildcard matches one label"},
		{"www.example.com", true, "wildcard matches another"},
		{"a.b.example.com", false, "wildcard does not span a dot"},
		{"example.com", false, "wildcard does not match the bare domain"},
	}
	for _, tc := range cases {
		if got := c.MatchesHost(tc.host); got != tc.want {
			t.Errorf("MatchesHost(%q) = %v, want %v (%s)", tc.host, got, tc.want, tc.desc)
		}
	}
}

func TestECLeaf(t *testing.T) {
	c, err := Parse(loadFixture(t, "ecdsa.der"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.KeyAlg != KeyECP256 {
		t.Errorf("KeyAlg = %v, want KeyECP256", c.KeyAlg)
	}
	if len(c.ECPoint) != 65 || c.ECPoint[0] != 0x04 {
		t.Errorf("ECPoint = %d bytes, prefix %#x, want 65 bytes prefix 0x04", len(c.ECPoint), c.ECPoint[0])
	}
	if !c.MatchesHost("ec.example.com") {
		t.Error("EC cert does not match its SAN")
	}
}

func TestCACert(t *testing.T) {
	c, err := Parse(loadFixture(t, "ca.der"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !c.HasBasicConstraints || !c.IsCA {
		t.Error("CA does not have basicConstraints CA:TRUE")
	}
	if !c.HasPathLen || c.PathLen != 1 {
		t.Errorf("PathLen: has=%v len=%d, want has=true len=1", c.HasPathLen, c.PathLen)
	}
	if !c.HasKeyUsage || c.KeyUsage&KeyUsageKeyCertSign == 0 {
		t.Error("CA does not have keyCertSign")
	}
	if !IssuedBy(c, c) {
		t.Error("self-signed: issuer should equal subject")
	}
}

func TestExpired(t *testing.T) {
	c, err := Parse(loadFixture(t, "expired.der"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// It PARSES. Expiry is a decision the caller makes with a clock,
	// not a parse error.
	if c.ValidAt(1893456000) {
		t.Error("expired cert should not be valid in 2030")
	}
	if !c.ValidAt(1577923200) {
		t.Error("expired cert should have been valid in 2020")
	}
}

func TestCNOnly(t *testing.T) {
	c, err := Parse(loadFixture(t, "cnonly.der"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.HasSAN {
		t.Error("HasSAN = true, want false")
	}
	// The CN fallback is not implemented, on purpose.
	if c.MatchesHost("cn.example.com") {
		t.Error("a CN-only certificate should match nothing")
	}
	if c.DisplayName != "cn.example.com" {
		t.Errorf("DisplayName = %q, want %q (still extracted for display)", c.DisplayName, "cn.example.com")
	}
}

func TestChainLinkage(t *testing.T) {
	leaf, err := Parse(loadFixture(t, "plain.der"))
	if err != nil {
		t.Fatalf("Parse(plain.der): %v", err)
	}
	ca, err := Parse(loadFixture(t, "ca.der"))
	if err != nil {
		t.Fatalf("Parse(ca.der): %v", err)
	}
	if !IssuedBy(leaf, ca) {
		t.Error("leaf should name the CA as its issuer")
	}
	if IssuedBy(ca, leaf) {
		t.Error("and not the other way round")
	}
}

// TestKeyUsageBitOrder constructs a keyUsage extension by hand and
// confirms bit 5 (keyCertSign) is read from mask 0x04 of byte 0, not
// 0x20 — DER numbers keyUsage bits from 0 with bit 0 in the MOST
// significant position, the opposite of a little-endian bitmask
// read. Getting this backwards is a real bug the C project recorded.
func TestKeyUsageBitOrder(t *testing.T) {
	// Extension SEQUENCE { OID keyUsage, OCTET STRING { BIT STRING
	// { unused=3, 0x04 } } } -- 0x04 has only bit 2 (0x80>>2) set,
	// which is X.509 keyUsage bit 5 (keyCertSign).
	ext := []byte{
		0x30, 0x0B, // SEQUENCE, len 11
		0x06, 0x03, 0x55, 0x1D, 0x0F, // OID 2.5.29.15 (keyUsage)
		0x04, 0x04, // OCTET STRING, len 4
		0x03, 0x02, 0x03, 0x04, // BIT STRING, len 2, unused=3, bits=0x04
	}

	c := &Certificate{}
	if err := parseExtensions(c, ext); err != nil {
		t.Fatalf("parseExtensions: %v", err)
	}
	if !c.HasKeyUsage {
		t.Fatal("HasKeyUsage = false, want true")
	}
	if c.KeyUsage&KeyUsageKeyCertSign == 0 {
		t.Errorf("KeyUsage = %#04x, want bit 5 (keyCertSign, mask %#04x) set",
			c.KeyUsage, KeyUsageKeyCertSign)
	}
	// And confirm no OTHER bit got set by a wrong shift direction.
	if c.KeyUsage != KeyUsageKeyCertSign {
		t.Errorf("KeyUsage = %#04x, want exactly %#04x", c.KeyUsage, KeyUsageKeyCertSign)
	}
}

// TestUnknownCriticalExtensionRefused confirms an extension this code
// doesn't understand, marked critical, causes refusal rather than
// being silently skipped.
func TestUnknownCriticalExtensionRefused(t *testing.T) {
	// SEQUENCE { OID 1.2.3.4 (unrecognized), BOOLEAN critical=TRUE,
	// OCTET STRING {} }
	ext := []byte{
		0x30, 0x0A, // SEQUENCE, len 10
		0x06, 0x03, 0x2A, 0x03, 0x04, // OID 1.2.3.4
		0x01, 0x01, 0xFF, // BOOLEAN TRUE
		0x04, 0x00, // OCTET STRING, empty
	}
	c := &Certificate{}
	if err := parseExtensions(c, ext); err == nil {
		t.Error("expected refusal of an unrecognized critical extension, got nil error")
	}
}

// TestUnknownNonCriticalExtensionSkipped confirms the same extension,
// not marked critical, is skipped without error.
func TestUnknownNonCriticalExtensionSkipped(t *testing.T) {
	ext := []byte{
		0x30, 0x07, // SEQUENCE, len 7
		0x06, 0x03, 0x2A, 0x03, 0x04, // OID 1.2.3.4
		0x04, 0x00, // OCTET STRING, empty (no critical BOOLEAN -> default false)
	}
	c := &Certificate{}
	if err := parseExtensions(c, ext); err != nil {
		t.Errorf("expected a non-critical unknown extension to be skipped, got: %v", err)
	}
}

// TestInnerOuterSigAlgMismatch flips the outer signatureAlgorithm's
// OID (RSA-PKCS1-SHA256 -> RSA-PKCS1-SHA384, a single-byte change at
// the end of the OID, so the DER length is unaffected) and confirms
// Parse refuses the certificate, closing the signature-downgrade
// bypass RFC 5280 4.1.1.2 warns about.
func TestInnerOuterSigAlgMismatch(t *testing.T) {
	orig := loadFixture(t, "plain.der")

	// oid_rsa_pkcs1_sha256's encoded TLV: 06 09 2A 86 48 86 F7 0D 01 01 0B.
	// It appears twice in a plain RSA-SHA256 certificate: once as the
	// inner (tbsCertificate) signature algorithm, once as the outer
	// one. The outer occurrence is the last one in the byte stream.
	needle := []byte{0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B}
	last := bytes.LastIndex(orig, needle)
	if last < 0 {
		t.Fatal("could not find the outer RSA-PKCS1-SHA256 OID in plain.der")
	}

	mutated := append([]byte(nil), orig...)
	mutated[last+len(needle)-1] = 0x0C // -> rsaWithSha384, still a recognized OID

	if _, err := Parse(mutated); err == nil {
		t.Error("expected refusal on inner/outer signature algorithm mismatch, got nil error")
	}

	// Sanity: the unmodified certificate must still parse.
	if _, err := Parse(orig); err != nil {
		t.Fatalf("unmodified plain.der failed to parse: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"plain.der", "wildcard.der", "ecdsa.der", "ca.der", "expired.der", "cnonly.der"} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatalf("reading testdata/%s: %v", name, err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic, and any error path is fine.
		_, _ = Parse(data)
	})
}
