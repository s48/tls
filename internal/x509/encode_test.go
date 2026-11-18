package x509

import (
	"bytes"
	gostdx509 "crypto/x509"
	"testing"

	"tls13/crypto/ed25519"
)

func buildTestCert(t *testing.T, host string) (*Certificate, []byte, [32]byte) {
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	pub := ed25519.PublicKey(seed)

	notBefore := int64(1_700_000_000)
	notAfter := notBefore + 5*365*86400

	der, err := BuildSelfSignedEd25519(host, pub, seed, []byte{0x01, 0x02, 0x03, 0x04}, notBefore, notAfter)
	if err != nil {
		t.Fatalf("BuildSelfSignedEd25519: %v", err)
	}

	c, err := Parse(der)
	if err != nil {
		t.Fatalf("Parse of generated certificate: %v", err)
	}
	return c, der, pub
}

func TestBuildSelfSignedEd25519RoundTrip(t *testing.T) {
	for _, host := range []string{"localhost", "example.test"} {
		t.Run(host, func(t *testing.T) {
			c, der, pub := buildTestCert(t, host)

			if c.KeyAlg != KeyEd25519 {
				t.Errorf("KeyAlg = %v, want KeyEd25519", c.KeyAlg)
			}
			if !bytes.Equal(c.ECPoint, pub[:]) {
				t.Errorf("ECPoint = %x, want %x", c.ECPoint, pub)
			}
			if c.SigAlg != SigEd25519 {
				t.Errorf("SigAlg = %v, want SigEd25519", c.SigAlg)
			}
			if !bytes.Equal(c.Issuer, c.Subject) {
				t.Errorf("Issuer != Subject: %x vs %x", c.Issuer, c.Subject)
			}
			if !c.HasBasicConstraints || !c.IsCA {
				t.Errorf("HasBasicConstraints=%v IsCA=%v, want true/true", c.HasBasicConstraints, c.IsCA)
			}
			if !c.HasKeyUsage || c.KeyUsage&KeyUsageKeyCertSign == 0 {
				t.Errorf("HasKeyUsage=%v KeyUsage=%#04x, want true and keyCertSign set", c.HasKeyUsage, c.KeyUsage)
			}
			if !c.MatchesHost(host) {
				t.Errorf("MatchesHost(%q) = false, want true", host)
			}
			if c.MatchesHost("some-other-host") {
				t.Errorf("MatchesHost(%q) = true, want false", "some-other-host")
			}
			if c.DisplayName != host {
				t.Errorf("DisplayName = %q, want %q", c.DisplayName, host)
			}

			inside := c.NotBefore + (c.NotAfter-c.NotBefore)/2
			if !c.ValidAt(inside) {
				t.Errorf("ValidAt(%d) = false, want true (inside window)", inside)
			}
			if c.ValidAt(c.NotBefore - 1) {
				t.Error("ValidAt(notBefore-1) = true, want false")
			}
			if c.ValidAt(c.NotAfter + 1) {
				t.Error("ValidAt(notAfter+1) = true, want false")
			}

			// Independently verify the signing step: Signature must
			// be a valid Ed25519 signature by pub over TBS, checked
			// with this package's own existing Verify, not just by
			// trusting that Parse accepted the certificate's shape.
			if !ed25519.Verify(pub[:], c.TBS, c.Signature) {
				t.Error("ed25519.Verify(pub, cert.TBS, cert.Signature) = false, want true")
			}

			// Independent, far stricter parser: stdlib's crypto/x509
			// should also accept this as well-formed DER, test-only.
			if _, err := gostdx509.ParseCertificate(der); err != nil {
				t.Errorf("stdlib crypto/x509.ParseCertificate rejected the generated certificate: %v", err)
			}
		})
	}
}

func TestCivilFromDaysRoundTrip(t *testing.T) {
	// Round-trip civilFromDays against dates.go's own daysFromCivil
	// across a range spanning the certificate validity windows this
	// package actually generates (notBefore/notAfter land in
	// 2020-2035), plus the epoch itself as a boundary case.
	cases := []struct{ y, m, d int }{
		{1970, 1, 1},
		{2000, 2, 29}, // leap year
		{2020, 1, 1},
		{2025, 6, 15},
		{2030, 12, 31},
		{2035, 3, 1},
	}
	for _, c := range cases {
		days := daysFromCivil(c.y, c.m, c.d)
		gy, gm, gd := civilFromDays(days)
		if gy != c.y || gm != c.m || gd != c.d {
			t.Errorf("civilFromDays(daysFromCivil(%d-%02d-%02d)) = %d-%02d-%02d, want %d-%02d-%02d",
				c.y, c.m, c.d, gy, gm, gd, c.y, c.m, c.d)
		}
	}
}

func TestEncodeUTCTimeRoundTrip(t *testing.T) {
	times := []int64{1_700_000_000, 1_900_000_000, 1_600_000_000}
	for _, want := range times {
		enc := EncodeUTCTime(want)
		var tag byte
		var body []byte
		if !Next(&enc, &tag, &body) {
			t.Fatalf("EncodeUTCTime(%d) did not produce a readable TLV", want)
		}
		got, ok := parseTime(tag, body)
		if !ok {
			t.Fatalf("parseTime rejected EncodeUTCTime(%d)'s own output: %x", want, body)
		}
		if got != want {
			t.Errorf("round trip: EncodeUTCTime(%d) -> parseTime = %d", want, got)
		}
	}
}
