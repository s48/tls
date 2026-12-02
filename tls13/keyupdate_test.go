package tls13

// These are internal tests so that they can check the keys themselves:
// two peers that derive the same wrong key can still talk. This package
// never originates a KeyUpdate, so the test does that part by hand.

import (
	"bytes"
	"testing"
	"time"

	"github.com/s48/tls/internal/selfsigned"
	"github.com/s48/tls/internal/x509"
)

func newKeyUpdateIdentity(t *testing.T) (certDER [][]byte, seed [32]byte, leaf *x509.CertificateT) {
	t.Helper()
	id, err := selfsigned.Generate("localhost", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	leaf, err = x509.Parse(id.CertDER)
	if err != nil {
		t.Fatalf("x509.Parse: %v", err)
	}
	return [][]byte{id.CertDER}, id.Seed, leaf
}

func trustLeaf(leaf *x509.CertificateT) RootFinderT {
	return func(issuerDN []byte) (*x509.CertificateT, bool) {
		if bytes.Equal(issuerDN, leaf.Subject) {
			return leaf, true
		}
		return nil, false
	}
}

// runHandshake drives c and s directly against each other.
func runHandshake(t *testing.T, c, s *ConnT) {
	t.Helper()

	clientOut, err := c.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	for i := 0; i < 10 && (!c.Established() || !s.Established()); i++ {
		var serverOut []byte
		if 0 < len(clientOut) {
			serverOut, _, _, err = s.ProcessIncoming(clientOut)
			if err != nil {
				t.Fatalf("server ProcessIncoming: %v", err)
			}
		}
		clientOut = nil
		if 0 < len(serverOut) {
			clientOut, _, _, err = c.ProcessIncoming(serverOut)
			if err != nil {
				t.Fatalf("client ProcessIncoming: %v", err)
			}
		}
		if len(serverOut) == 0 && len(clientOut) == 0 {
			break
		}
	}

	if s.Failed() {
		t.Fatalf("server handshake failed: %v", s.Err())
	}
	if c.Failed() {
		t.Fatalf("client handshake failed: %v", c.Err())
	}
	if !c.Established() || !s.Established() {
		t.Fatalf("handshake did not establish: client=%v server=%v", c.Established(), s.Established())
	}
}

// TestKeyUpdate has the server send a KeyUpdate with request_update
// set, and checks the keys on both sides after the client's reply.
func TestKeyUpdate(t *testing.T) {
	serverCertDER, serverSeed, serverLeaf := newKeyUpdateIdentity(t)
	clientCertDER, clientSeed, clientLeaf := newKeyUpdateIdentity(t)

	c := New("localhost")
	c.SetVerify(time.Now().Unix(), trustLeaf(serverLeaf))
	c.SetClientCert(clientCertDER, clientSeed)

	s := NewServer(serverCertDER, serverSeed)
	s.SetClientVerify(time.Now().Unix(), trustLeaf(clientLeaf))

	runHandshake(t, c, s)

	if c.serverAPSecret != s.serverAPSecret || c.clientAPSecret != s.clientAPSecret {
		t.Fatalf("client and server disagree on the established AP secrets")
	}
	preServerAP := s.serverAPSecret
	preClientAP := c.clientAPSecret

	// A KeyUpdate goes out under the old key, and only then does the sender
	// switch (RFC 8446 section 4.6.3).
	s.sendHandshake(hsKeyUpdate, []byte{1})
	if s.Failed() {
		t.Fatalf("sendHandshake(hsKeyUpdate): %v", s.Err())
	}
	toClient := s.drainOut()
	UpdateTrafficSecret(&s.serverAPSecret)
	TrafficKeys(s.serverAPSecret, &s.tx)

	toServer, _, _, err := c.ProcessIncoming(toClient)
	if err != nil {
		t.Fatalf("client ProcessIncoming(KeyUpdate): %v", err)
	}
	if c.Failed() {
		t.Fatalf("client failed processing KeyUpdate: %v", c.Err())
	}

	_, _, _, err = s.ProcessIncoming(toServer)
	if err != nil {
		t.Fatalf("server ProcessIncoming(client's KeyUpdate reply): %v", err)
	}
	if s.Failed() {
		t.Fatalf("server failed processing the client's KeyUpdate reply: %v", s.Err())
	}

	wantServerAP := preServerAP
	UpdateTrafficSecret(&wantServerAP)
	var wantRx trafficKeysT
	TrafficKeys(wantServerAP, &wantRx)
	if c.rx.key != wantRx.key || c.rx.iv != wantRx.iv {
		t.Fatalf("client rx key/iv after KeyUpdate does not match the ratchet of the real server AP secret")
	}

	wantClientAP := preClientAP
	UpdateTrafficSecret(&wantClientAP)
	var wantTx trafficKeysT
	TrafficKeys(wantClientAP, &wantTx)
	if c.tx.key != wantTx.key || c.tx.iv != wantTx.iv {
		t.Fatalf("client tx key/iv after responding to KeyUpdate does not match the ratchet of the real client AP secret")
	}
	if s.rx.key != wantTx.key || s.rx.iv != wantTx.iv {
		t.Fatalf("server rx key/iv after the client's KeyUpdate reply does not match the client's new tx key/iv")
	}

	// Functional round trip under the new keys, both directions.
	clientMsg := []byte("post-keyupdate ping")
	out, err := c.Send(clientMsg)
	if err != nil {
		t.Fatalf("client Send after KeyUpdate: %v", err)
	}
	_, appData, _, err := s.ProcessIncoming(out)
	if err != nil {
		t.Fatalf("server ProcessIncoming after KeyUpdate: %v", err)
	}
	if !bytes.Equal(appData, clientMsg) {
		t.Fatalf("server got %q after KeyUpdate, want %q", appData, clientMsg)
	}

	serverMsg := []byte("post-keyupdate pong")
	out, err = s.Send(serverMsg)
	if err != nil {
		t.Fatalf("server Send after KeyUpdate: %v", err)
	}
	_, appData, _, err = c.ProcessIncoming(out)
	if err != nil {
		t.Fatalf("client ProcessIncoming after KeyUpdate: %v", err)
	}
	if !bytes.Equal(appData, serverMsg) {
		t.Fatalf("client got %q after KeyUpdate, want %q", appData, serverMsg)
	}
}
