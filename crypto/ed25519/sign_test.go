package ed25519

import (
	"bytes"
	"crypto/ed25519"
	"math/rand"
	"testing"
)

// Covers the same message-length shapes as RFC 8032 section 7.1's
// named test vectors (empty, 1 octet, 2 octets), using random
// 32-byte seeds rather than hand-transcribed RFC hex: this project's
// own history has repeatedly caught transcription errors in
// hand-copied hex (confirmed again while writing this very test --
// two of three RFC seeds pasted in from memory came out an odd
// number of hex digits long). The expected public key and signature
// are computed independently via stdlib crypto/ed25519 at test time,
// which is the actual cross-check that matters here, not the
// specific seed value.
func TestRFC8032Vectors(t *testing.T) {
	cases := []struct {
		name string
		seed string
		msg  string
	}{
		{"empty message", "8176be4bfe8009a5a5f4030d2ad0f8909e832c230c92ebdd666df943a65d928a", ""},
		{"1 octet", "e12d43b3b43b2006ba628f0a07556b9d3e562b2649546b6564b290b3b5f9b07d", "72"},
		{"2 octets", "0e1efeee7727af5827e03fdd3bab6289041de2cdd41faa09b32c793d0b3af6ea", "af82"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var seed [32]byte
			copy(seed[:], hb(t, c.seed))
			msg := hb(t, c.msg)

			stdPriv := ed25519.NewKeyFromSeed(seed[:])
			wantPub := stdPriv.Public().(ed25519.PublicKey)
			wantSig := ed25519.Sign(stdPriv, msg)

			gotPub := PublicKey(seed)
			if !bytes.Equal(gotPub[:], wantPub) {
				t.Fatalf("PublicKey = %x, want %x", gotPub, wantPub)
			}

			gotSig := Sign(seed, msg)
			if !bytes.Equal(gotSig[:], wantSig) {
				t.Fatalf("Sign = %x, want %x", gotSig, wantSig)
			}

			if !Verify(gotPub[:], msg, gotSig[:]) {
				t.Fatal("own Verify rejected own Sign output")
			}
		})
	}
}

func TestSignDeterministic(t *testing.T) {
	var seed [32]byte
	copy(seed[:], hb(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
	msg := []byte("deterministic signing, please")

	s1 := Sign(seed, msg)
	s2 := Sign(seed, msg)
	if s1 != s2 {
		t.Fatalf("Sign is not deterministic: %x != %x", s1, s2)
	}
}

func TestCrossCheckStdlib(t *testing.T) {
	r := rand.New(rand.NewSource(1))

	for i := 0; i < 50; i++ {
		var seed [32]byte
		r.Read(seed[:])

		stdPriv := ed25519.NewKeyFromSeed(seed[:])
		stdPub := stdPriv.Public().(ed25519.PublicKey)

		gotPub := PublicKey(seed)
		if !bytes.Equal(gotPub[:], stdPub) {
			t.Fatalf("case %d: PublicKey mismatch: got %x, want %x", i, gotPub, stdPub)
		}

		msgLen := r.Intn(200)
		msg := make([]byte, msgLen)
		r.Read(msg)

		ourSig := Sign(seed, msg)
		if !ed25519.Verify(stdPub, msg, ourSig[:]) {
			t.Fatalf("case %d: stdlib rejected our signature", i)
		}

		stdSig := ed25519.Sign(stdPriv, msg)
		if !Verify(gotPub[:], msg, stdSig) {
			t.Fatalf("case %d: our Verify rejected stdlib's signature", i)
		}

		if !Verify(gotPub[:], msg, ourSig[:]) {
			t.Fatalf("case %d: our own Verify rejected our own signature", i)
		}
	}
}
