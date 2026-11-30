package ed25519

import (
	"sync"
	"testing"
)

// TestConcurrent signs and verifies in several goroutines at once. Each
// operation has its own workspace, so the results must match the ones
// made one at a time; go test -race checks that nothing writable is
// shared.
func TestConcurrent(t *testing.T) {
	const n = 4
	var seeds [n][32]byte
	var wantSigs [n][64]byte
	var wantPubs [n][32]byte
	message := []byte("concurrent")
	for i := range n {
		for j := range 32 {
			seeds[i][j] = byte(i*29 + j*13 + 7)
		}
		wantPubs[i] = PublicKey(seeds[i])
		wantSigs[i] = Sign(seeds[i], message)
	}
	var gotSigs [n][64]byte
	var gotPubs [n][32]byte
	var verified [n]bool
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gotPubs[i] = PublicKey(seeds[i])
			gotSigs[i] = Sign(seeds[i], message)
			verified[i] = Verify(wantPubs[i][:], message, wantSigs[i][:])
		}()
	}
	wg.Wait()
	if gotPubs != wantPubs || gotSigs != wantSigs {
		t.Fatal("concurrent results differ from sequential ones")
	}
	for i := range n {
		if !verified[i] {
			t.Fatalf("signature %d did not verify concurrently", i)
		}
	}
}
