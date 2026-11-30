package ecdsa

import (
	"sync"
	"testing"
)

// TestConcurrent verifies the named vectors in several goroutines at
// once, valid and with a changed hash. Each Verify has its own
// workspace; go test -race checks that nothing writable is shared.
func TestConcurrent(t *testing.T) {
	type resultT struct{ good, bad bool }
	results := make([]resultT, len(namedVectors))
	var wg sync.WaitGroup
	for i, v := range namedVectors {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bad := append([]byte{}, v.h...)
			bad[0] ^= 1
			results[i] = resultT{
				good: Verify(v.curve, v.pub, v.r, v.s, v.h),
				bad:  Verify(v.curve, v.pub, v.r, v.s, bad),
			}
		}()
	}
	wg.Wait()
	for i, r := range results {
		if !r.good || r.bad {
			t.Errorf("%s: concurrent Verify gave %v for the valid signature and %v for a changed hash",
				namedVectors[i].name, r.good, r.bad)
		}
	}
}
