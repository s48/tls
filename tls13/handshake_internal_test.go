package tls13

import (
	"crypto/rand"
	"testing"

	"tls13/crypto/sha256"
)

// TestHandleServerFinishedRequiresCertificateVerify is a regression
// test for an asymmetry the server role already guarded against
// (clientCertVerified, now peerCertVerified) but the client role did
// not: a server that sends Certificate and then jumps straight to
// Finished, skipping CertificateVerify entirely, used to authenticate
// as if the chain had been proven -- handleServerFinished only ever
// checked havePeerLeaf. Drives handleServerFinished directly (a
// package-internal test, so it can reach into a client-role ConnT's
// state) with a genuine, correctly-computed Finished MAC, so this is
// checking the real certificate-completeness gate, not a stand-in
// for it.
func TestHandleServerFinishedRequiresCertificateVerify(t *testing.T) {
	c := New("host")

	c.transcript = *sha256.New()
	c.transcript.Write([]byte("some handshake transcript"))
	c.thPreMsg = c.transcript

	var serverHSSecret [32]byte
	if _, err := rand.Read(serverHSSecret[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	c.serverHSSecret = serverHSSecret

	snapshot := c.thPreMsg
	var thBefore [32]byte
	copy(thBefore[:], snapshot.Sum(nil))
	validFinished := Finished(serverHSSecret, thBefore)

	// Certificate arrived and parsed, but CertificateVerify never
	// did -- peerCertVerified is left at its zero value.
	c.havePeerLeaf = true

	c.handleServerFinished(validFinished[:])

	const want = "tls13: server never sent a certificate"
	if !c.Failed() || c.Err() == nil || c.Err().Error() != want {
		t.Fatalf("handleServerFinished: got Failed()=%v err=%v, want failure %q", c.Failed(), c.Err(), want)
	}
}
