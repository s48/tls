package rootstore

import (
	"testing"

	"tls13/tls13"
)

// Compile-time check that StoreT.Find satisfies tls13.RootFinderT.
var _ tls13.RootFinderT = (*StoreT)(nil).Find

func TestLoadEmbedded(t *testing.T) {
	s, err := Load(cacertPEM)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Most of a real-world CA bundle is still RSA-keyed, which this
	// build does not parse at all, so Failed() is expected to be the
	// majority of the bundle, not an anomaly.
	if s.Count() < 30 {
		t.Fatalf("only %d roots parsed (failed=%d), expected > 30", s.Count(), s.Failed())
	}
	t.Logf("loaded %d roots, %d failed to parse (mostly RSA, which this build does not support)", s.Count(), s.Failed())
}

func TestFindSelfConsistent(t *testing.T) {
	s, err := Load(cacertPEM)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	n := 5
	if len(s.certs) < n {
		n = len(s.certs)
	}
	for i := 0; i < n; i++ {
		want := s.certs[i]
		got, ok := s.Find(want.Subject)
		if !ok {
			t.Errorf("Find(root %d's Subject) = not found", i)
			continue
		}
		if got != want && string(got.Subject) != string(want.Subject) {
			t.Errorf("Find(root %d's Subject) returned a different certificate", i)
		}
	}
}

func TestFindMiss(t *testing.T) {
	s, err := Load(cacertPEM)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	_, ok := s.Find([]byte("this is not a real DN"))
	if ok {
		t.Fatal("Find unexpectedly matched a bogus DN")
	}
}

func TestDefault(t *testing.T) {
	s := Default()
	if s.Count() < 30 {
		t.Fatalf("Default() loaded only %d roots", s.Count())
	}
}
