package tls13

import (
	"crypto/rand"
	"testing"

	"github.com/s48/tls/crypto/sha256"
)

// TestHandleServerFinishedRequiresCertificateVerify checks that a valid
// Finished is not enough without a CertificateVerify.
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
	thBefore := ([32]byte)(snapshot.Sum())
	validFinished := Finished(serverHSSecret, thBefore)

	// Certificate arrived but CertificateVerify did not.
	c.havePeerLeaf = true

	c.handleServerFinished(validFinished[:])

	const want = "tls13: server never sent a certificate"
	if !c.Failed() || c.Err() == nil || c.Err().Error() != want {
		t.Fatalf("handleServerFinished: got Failed()=%v err=%v, want failure %q", c.Failed(), c.Err(), want)
	}
}
