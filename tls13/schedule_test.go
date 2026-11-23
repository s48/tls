package tls13

import (
	"bytes"
	"encoding/hex"
	"testing"

	"tls13/crypto/sha256"
)

func hexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func hexArray32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := hexBytes(t, s)
	if len(b) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(b))
	}
	return ([32]byte)(b)
}

// Synthetic, fixed inputs matching
// /tmp/.../scratchpad/tlsschedule_proto.py exactly: a Python
// reimplementation of RFC 8446's key schedule, written independently
// from the spec text rather than by reading this Go package, used to
// generate every expected value below. Matching at each intermediate
// step (not just the final secret) means a bug that happens to cancel
// out at the end can't hide.
func syntheticInputs(t *testing.T) (transcriptSH, transcriptSF, ecdhe [32]byte) {
	t.Helper()
	transcriptSH = sha256.Sum256([]byte("synthetic-transcript-through-serverhello"))
	transcriptSF = sha256.Sum256([]byte("synthetic-transcript-through-serverfinished"))
	ecdhe = sha256.Sum256([]byte("synthetic-x25519-shared-secret"))
	return
}

func TestFullScheduleAgainstIndependentPrototype(t *testing.T) {
	transcriptSH, transcriptSF, ecdhe := syntheticInputs(t)

	early := EarlySecret()
	wantEarly := hexArray32(t, "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
	if early != wantEarly {
		t.Fatalf("EarlySecret = %x, want %x", early, wantEarly)
	}

	gotDerivedEarly := derived(early)
	wantDerivedEarly := hexArray32(t, "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
	if gotDerivedEarly != wantDerivedEarly {
		t.Fatalf("derived(early) = %x, want %x", gotDerivedEarly, wantDerivedEarly)
	}

	hs := HandshakeSecret(early, ecdhe)
	wantHS := hexArray32(t, "1f747d576963ef771142ba2b77537843cbbaebe77e50912d10a4f1750b0284ce")
	if hs != wantHS {
		t.Fatalf("HandshakeSecret = %x, want %x", hs, wantHS)
	}

	chts := DeriveSecret(hs, "c hs traffic", transcriptSH)
	wantCHTS := hexArray32(t, "fecb654b3dcd8c2a90971572f166b16b88634786aee589536f6c9820fdf6f21a")
	if chts != wantCHTS {
		t.Fatalf("client_hs_traffic = %x, want %x", chts, wantCHTS)
	}

	shts := DeriveSecret(hs, "s hs traffic", transcriptSH)
	wantSHTS := hexArray32(t, "3568478385336decfca22041f6c51cb4af0a4af6bf13c1a3e02d44c66b3c99fc")
	if shts != wantSHTS {
		t.Fatalf("server_hs_traffic = %x, want %x", shts, wantSHTS)
	}

	var ckeys trafficKeysT
	TrafficKeys(chts, &ckeys)
	wantKey := hexBytes(t, "4f4ee96fd41491809a81ba871a6b494546e6b24f62564d65a00098634472fbc3")
	wantIV := hexBytes(t, "27e36ce868726e2699515091")
	if !bytes.Equal(ckeys.key[:], wantKey) {
		t.Fatalf("client_hs_key = %x, want %x", ckeys.key, wantKey)
	}
	if !bytes.Equal(ckeys.iv[:], wantIV) {
		t.Fatalf("client_hs_iv = %x, want %x", ckeys.iv, wantIV)
	}

	cfin := Finished(chts, transcriptSH)
	wantFin := hexArray32(t, "4ed348e93470e446a0128d738b608567ac522235563dbc69d193917f522c77ce")
	if cfin != wantFin {
		t.Fatalf("client_hs_finished = %x, want %x", cfin, wantFin)
	}

	ms := MasterSecret(hs)
	wantMS := hexArray32(t, "adac2f3db6724f4fd829393fe30e994c14115e2a03ef01124df23febb917a990")
	if ms != wantMS {
		t.Fatalf("MasterSecret = %x, want %x", ms, wantMS)
	}

	clientAP := DeriveSecret(ms, "c ap traffic", transcriptSF)
	wantCAP := hexArray32(t, "640dc45d42b3ae767b8111af3625c31c78193345c6266980b25328f7fa20ca7b")
	if clientAP != wantCAP {
		t.Fatalf("client_ap_traffic = %x, want %x", clientAP, wantCAP)
	}

	serverAP := DeriveSecret(ms, "s ap traffic", transcriptSF)
	wantSAP := hexArray32(t, "f705b25bf36636f277445cc593ce380c2dd920d64718b75c6aa30df63f65a44a")
	if serverAP != wantSAP {
		t.Fatalf("server_ap_traffic = %x, want %x", serverAP, wantSAP)
	}

	capUpdated := clientAP
	UpdateTrafficSecret(&capUpdated)
	wantUpd := hexArray32(t, "8d1fe44ac1b15b97eb91e9f5c88ef69c9a4b000158c3a13c493e1eb2264cfafe")
	if capUpdated != wantUpd {
		t.Fatalf("client_ap_traffic updated = %x, want %x", capUpdated, wantUpd)
	}
}

// TestDerivedStepIsPresent confirms the Derived() empty-transcript-hash
// step between early secret and handshake secret is actually being
// applied: a naive HKDF-Extract(early, ecdhe) with no Derived() step
// in between gives a different, wrong answer. If this package
// accidentally skipped (or double-applied) that step, HandshakeSecret
// would equal — or at least not provably differ by this mechanism
// from — the naive computation; this test pins the real bug class
// down directly rather than only via the end-to-end vector above.
func TestDerivedStepIsPresent(t *testing.T) {
	_, _, ecdhe := syntheticInputs(t)
	early := EarlySecret()

	hs := HandshakeSecret(early, ecdhe)

	// The independent prototype's "WRONG (no derived) hs" value: a
	// plain HKDF-Extract(early, ecdhe) with no Derived() step at all.
	wrongHS := hexArray32(t, "5fdcc0e72e501ef84edaecc80b8e83d8907fdc3a44759d8182cb4b864e6cd639")
	if hs == wrongHS {
		t.Fatalf("HandshakeSecret matches the no-Derived()-step computation — the Derived() step is missing")
	}

	d := derived(early)
	if d == early {
		t.Fatalf("derived(early) == early verbatim — Derived() is a no-op")
	}
	if d == emptyHash {
		t.Fatalf("derived(early) == emptyHash — Derived() dropped the secret entirely")
	}
}

func TestExpandLabelLengthLimits(t *testing.T) {
	var secret [32]byte
	longLabel := make([]byte, 250)
	for i := range longLabel {
		longLabel[i] = 'a'
	}
	_, err := ExpandLabel(secret, string(longLabel), nil, 32)
	if err == nil {
		t.Fatalf("expected error for label+prefix > 255 bytes")
	}

	longContext := make([]byte, 256)
	_, err = ExpandLabel(secret, "x", longContext, 32)
	if err == nil {
		t.Fatalf("expected error for context > 255 bytes")
	}

	_, err = ExpandLabel(secret, "x", nil, 0x10000)
	if err == nil {
		t.Fatalf("expected error for length > 0xFFFF")
	}
}

func TestNonceConstruction(t *testing.T) {
	iv := [IVLen]byte{0x4a, 0x4a, 0x4a, 0x4a, 0x4a, 0x4a, 0x4a, 0x4a, 0x4a, 0x4a, 0x4a, 0x4a}

	// seq = 0: nonce must equal the IV unchanged.
	n0 := Nonce(iv, 0)
	if n0 != iv {
		t.Fatalf("Nonce(iv, 0) = %x, want iv unchanged %x", n0, iv)
	}

	// seq = 1: only the last byte should flip, by XOR with 0x01.
	n1 := Nonce(iv, 1)
	want1 := iv
	want1[11] ^= 0x01
	if n1 != want1 {
		t.Fatalf("Nonce(iv, 1) = %x, want %x", n1, want1)
	}

	// A non-trivial sequence number: hand-computed big-endian XOR into
	// the low 8 bytes.
	seq := uint64(0x0102030405060708)
	n := Nonce(iv, seq)
	want := iv
	seqBytes := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	for i := 0; i < 8; i++ {
		want[4+i] ^= seqBytes[i]
	}
	if n != want {
		t.Fatalf("Nonce(iv, %#x) = %x, want %x", seq, n, want)
	}
}

func TestAEADRoundTrip(t *testing.T) {
	var key [KeyLen]byte
	for i := range key {
		key[i] = byte(i)
	}
	var nonce [IVLen]byte
	for i := range nonce {
		nonce[i] = byte(0x80 + i)
	}
	ad := []byte{0x17, 0x03, 0x03, 0x00, 0x20}
	plaintext := []byte("TLS 1.3 record protection round-trip test payload")

	ciphertext, tag := AEADSeal(key, nonce, ad, plaintext)
	if len(ciphertext) != len(plaintext) {
		t.Fatalf("ciphertext length %d, want %d", len(ciphertext), len(plaintext))
	}

	got, ok := AEADOpen(key, nonce, ad, ciphertext, tag)
	if !ok {
		t.Fatalf("AEADOpen failed on an untampered seal")
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("AEADOpen returned %q, want %q", got, plaintext)
	}

	// Tamper the ciphertext: must fail closed, no partial plaintext.
	tamperedCT := append([]byte{}, ciphertext...)
	tamperedCT[0] ^= 0x01
	out, ok := AEADOpen(key, nonce, ad, tamperedCT, tag)
	if ok || out != nil {
		t.Fatalf("AEADOpen accepted tampered ciphertext, or returned non-nil plaintext on failure: ok=%v out=%v", ok, out)
	}

	// Tamper the AD: must also fail closed.
	tamperedAD := append([]byte{}, ad...)
	tamperedAD[0] ^= 0x01
	out, ok = AEADOpen(key, nonce, tamperedAD, ciphertext, tag)
	if ok || out != nil {
		t.Fatalf("AEADOpen accepted tampered AD, or returned non-nil plaintext on failure: ok=%v out=%v", ok, out)
	}

	// Tamper the tag: must also fail closed.
	tamperedTag := tag
	tamperedTag[0] ^= 0x01
	out, ok = AEADOpen(key, nonce, ad, ciphertext, tamperedTag)
	if ok || out != nil {
		t.Fatalf("AEADOpen accepted tampered tag, or returned non-nil plaintext on failure: ok=%v out=%v", ok, out)
	}
}
