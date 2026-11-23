package tls13

// In-package (not tls13_test) so these tests can read rx/tx and the
// AP secrets directly off ConnT: that's the only way to verify a
// KeyUpdate ratchets the real, previously-established secret rather
// than some other value, which a purely black-box "did decryption
// still work" test would not catch -- two peers that both derive from
// the same WRONG value still decrypt each other just fine. This
// implementation never originates a KeyUpdate itself (see this
// package's own doc comment: it only reacts to one a long-lived
// connection's peer sends), so there is no production code path that
// sends one; the test plays the originating peer's part directly,
// including ratcheting that side's own sending secret the way any
// compliant peer must right after sending a KeyUpdate -- a step this
// package's own sendHandshake does not do for you, by design.

import (
	"bytes"
	"testing"
	"time"

	"tls13/internal/selfsigned"
	"tls13/internal/x509"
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

// runHandshake drives c and s (already configured) directly against
// each other, with no transport in between, until both are
// established or the exchange stalls.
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

// TestKeyUpdate exercises processHandshakeMsg's shared KeyUpdate
// handler (conn.go) both ways: the server originates one with
// request_update=1, which must ratchet the client's rx AND (because
// it was asked to) the client's tx, and the client's reply must in
// turn ratchet the server's rx. Every resulting key is checked
// against an independent recomputation from the real, captured
// pre-update AP secret -- not just "decryption still succeeds",
// which the zero-secret bug this test was written against would
// have passed too.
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

	// The server originates a KeyUpdate, requesting the client also
	// rekey. RFC 8446 4.6.3: the KeyUpdate message itself goes out
	// under the OLD sending key; only AFTER sending does a compliant
	// peer switch to the new one. This package's sendHandshake
	// doesn't do that ratchet for you (it's generic, and this
	// package never originates a KeyUpdate on its own), so the test
	// does it here, standing in for the peer rather than for the
	// code under test -- in the right order.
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
