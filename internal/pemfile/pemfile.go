// Package pemfile reads and writes the small set of file formats
// cmd/gencerts, cmd/tlsclient, and cmd/tlsserver use to pass
// certificates and private keys between processes: a certificate as
// a PEM CERTIFICATE block (so e.g. `openssl x509 -text` can read one
// directly), and an Ed25519 private key as its raw 32-byte seed with
// no wrapping at all -- there is no standard container this project
// wants to implement a PKCS8 encoder for, and 32 bytes needs none.
package pemfile

import (
	"encoding/pem"
	"errors"
	"os"
)

// LoadCert reads a PEM file containing one CERTIFICATE block and
// returns its DER bytes.
func LoadCert(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("pemfile: " + path + " is not a PEM CERTIFICATE")
	}
	return block.Bytes, nil
}

// SaveCert writes der to path as a PEM CERTIFICATE block.
func SaveCert(path string, der []byte) error {
	block := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0644)
}

// LoadKey reads a file holding exactly 32 raw bytes: an Ed25519 seed.
func LoadKey(path string) ([32]byte, error) {
	var seed [32]byte
	data, err := os.ReadFile(path)
	if err != nil {
		return seed, err
	}
	if len(data) != 32 {
		return seed, errors.New("pemfile: " + path + " is not a 32-byte key")
	}
	copy(seed[:], data)
	return seed, nil
}

// SaveKey writes seed to path as a raw 32-byte file.
func SaveKey(path string, seed [32]byte) error {
	return os.WriteFile(path, seed[:], 0600)
}
