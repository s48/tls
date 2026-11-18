// Package rootstore holds a trusted-root certificate store loaded
// from an embedded PEM bundle. It is fresh code (not a port of any
// zeitlos-main C file): the original project's indexed roots.der
// format exists to avoid parsing ~150 certificates off an SD card
// over SPI on every handshake, which buys nothing for an in-memory
// Go slice, so Find here is a plain linear scan instead.
package rootstore

import (
	"bytes"
	_ "embed"
	"encoding/pem"
	"fmt"
	"sync"

	"tls13/internal/x509"
)

//go:embed cacert.pem
var cacertPEM []byte

// StoreT is a set of trusted root certificates.
type StoreT struct {
	certs  []*x509.CertificateT
	failed int
}

// Load parses a PEM bundle of CERTIFICATE blocks into a StoreT. A
// block that fails to parse is skipped (and counted) rather than
// aborting the whole store.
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

// Find does a linear scan for a root whose Subject equals issuerDN,
// byte for byte. Its signature satisfies chainverify.RootFinderT.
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

// Default lazily loads and returns the store built from the embedded
// cacert.pem. It panics if that embedded bundle fails to parse at
// all, since that indicates a build-time problem, not a runtime one.
func Default() *StoreT {
	defaultOnce.Do(func() {
		defaultStore, defaultErr = Load(cacertPEM)
	})
	if defaultErr != nil {
		panic(defaultErr)
	}
	return defaultStore
}
