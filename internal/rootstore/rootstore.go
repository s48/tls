// Package rootstore holds trusted roots loaded from an embedded PEM
// bundle.
package rootstore

import (
	"bytes"
	_ "embed"
	"encoding/pem"
	"fmt"
	"sync"

	"github.com/s48/tls/internal/x509"
)

//go:embed cacert.pem
var cacertPEM []byte

// StoreT is a set of trusted root certificates.
type StoreT struct {
	certs  []*x509.CertificateT
	failed int
}

// Load parses a PEM bundle. Blocks that fail to parse are counted and
// skipped.
func Load(pemData []byte) (*StoreT, error) {
	s := &StoreT{}
	rest := pemData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.Parse(block.Bytes)
		if err != nil {
			s.failed++
			continue
		}
		s.certs = append(s.certs, cert)
	}
	if len(s.certs) == 0 {
		return nil, fmt.Errorf("rootstore: no certificates parsed (%d failed)", s.failed)
	}
	return s, nil
}

// Count returns the number of roots successfully loaded.
func (s *StoreT) Count() int { return len(s.certs) }

// Failed returns the number of PEM blocks that failed to parse.
func (s *StoreT) Failed() int { return s.failed }

// Find returns the root whose encoded Subject equals issuerDN. It is a
// tls13.RootFinderT.
func (s *StoreT) Find(issuerDN []byte) (*x509.CertificateT, bool) {
	for _, c := range s.certs {
		if bytes.Equal(c.Subject, issuerDN) {
			return c, true
		}
	}
	return nil, false
}

var (
	defaultOnce  sync.Once
	defaultStore *StoreT
	defaultErr   error
)

// Default returns the store for the embedded bundle, loading it on
// first use. It panics if the bundle fails to parse.
func Default() *StoreT {
	defaultOnce.Do(func() {
		defaultStore, defaultErr = Load(cacertPEM)
	})
	if defaultErr != nil {
		panic(defaultErr)
	}
	return defaultStore
}
