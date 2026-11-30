package curve25519

import (
	"sync"
	"testing"
)

// TestConcurrent runs X25519 in several goroutines at once. Each has its
// own workspace, so the results must match the ones made one at a time;
// go test -race checks that nothing writable is shared.
func TestConcurrent(t *testing.T) {
	const n = 8
	var secrets [n][32]byte
	var want [n][32]byte
	for i := range n {
		for j := range 32 {
			secrets[i][j] = byte(i*37 + j*11 + 1)
		}
		want[i] = X25519PublicKey(secrets[i])
	}
	var got [n][32]byte
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i] = X25519PublicKey(secrets[i])
		}()
	}
	wg.Wait()
	if got != want {
		t.Fatal("concurrent X25519 results differ from sequential ones")
	}
}
