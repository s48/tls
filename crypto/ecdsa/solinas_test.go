package ecdsa

import "testing"

// Targeted unit tests of the Solinas reduction functions alone (schoolbook
// product in, expected reduced value out), independent of full signature
// verification. The original C project's equivalent test
// (tests/test_solinas.c) caught a transcription error in the P-384 table
// derived from FIPS 186-4 D.2.4 (hand-typing it passed only 3 of 30 cases),
// which is exactly the kind of error this test is meant to catch here too.
func TestFeReduceP256(t *testing.T) {
	nl := 8
	for k := 0; k < p256Cases; k++ {
		c := p256_prod[k*2*nl : k*2*nl+2*nl]
		want := p256_red[k*nl : k*nl+nl]
		got := feReduceP256(c, p256P)
		for i := 0; i < nl; i++ {
			if got[i] != want[i] {
				t.Fatalf("case %d: limb %d = %#x, want %#x (got=%v want=%v)", k, i, got[i], want[i], got, want)
			}
		}
	}
}

func TestFeReduceP384(t *testing.T) {
	nl := 12
	for k := 0; k < p384Cases; k++ {
		c := p384_prod[k*2*nl : k*2*nl+2*nl]
		want := p384_red[k*nl : k*nl+nl]
		got := feReduceP384(c, p384P)
		for i := 0; i < nl; i++ {
			if got[i] != want[i] {
				t.Fatalf("case %d: limb %d = %#x, want %#x (got=%v want=%v)", k, i, got[i], want[i], got, want)
			}
		}
	}
}
