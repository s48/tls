package tls13

import (
	"strings"
	"testing"
	"time"
)

// connectedPair is a client and a server that have not started yet,
// each trusting the other.
func connectedPair(t *testing.T) (c, s *ConnT) {
	t.Helper()
	server, client := newIdentity(t), newIdentity(t)
	now := time.Now().Unix()
	c = New("localhost")
	c.SetVerify(now, rootStore(server.CertDER))
	c.SetClientCert([][]byte{client.CertDER}, client.Seed)
	s = NewServer([][]byte{server.CertDER}, server.Seed)
	s.SetClientVerify(now, rootStore(client.CertDER))
	return c, s
}

// wantAlert delivers out, the output of a failed ConnT, to its peer,
// which must be able to decrypt the alert in it.
func wantAlert(t *testing.T, peer *ConnT, out []byte, want string) {
	t.Helper()
	reply, _, _, err := peer.ProcessIncoming(out)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("peer got %v; want %q", err, want)
	}
	if len(reply) != 0 {
		t.Fatalf("peer answered an alert with %d bytes", len(reply))
	}
}

func TestAlertPlaintextFromServer(t *testing.T) {
	c, s := connectedPair(t)
	hello, _ := c.Start()
	hello[len(hello)-6-32-2-1] ^= 0xff // not x25519 any more
	out, _, _, err := s.ProcessIncoming(hello)
	if err == nil {
		t.Fatal("server accepted a corrupted ClientHello")
	}
	wantAlert(t, c, out, "peer sent alert 40")
}

// The client fails on the server's encrypted flight; its alert is
// under its handshake keys.
func TestAlertFromClientDuringHandshake(t *testing.T) {
	c, s := connectedPair(t)
	hello, _ := c.Start()
	flight, _, _, err := s.ProcessIncoming(hello)
	if err != nil {
		t.Fatal(err)
	}
	flight[len(flight)-1] ^= 1 // the server Finished's tag
	out, _, _, err := c.ProcessIncoming(flight)
	if err == nil {
		t.Fatal("client accepted a corrupted record")
	}
	wantAlert(t, s, out, "peer sent alert 20")
}

// An untrusted server chain is only acted on after the client's own
// flight, so the alert is under application keys.
func TestAlertFromClientUntrustedServer(t *testing.T) {
	c, s := connectedPair(t)
	c.SetVerify(time.Now().Unix(), noRoots)
	hello, _ := c.Start()
	flight, _, _, err := s.ProcessIncoming(hello)
	if err != nil {
		t.Fatal(err)
	}
	out, _, _, err := c.ProcessIncoming(flight)
	if err == nil {
		t.Fatal("client accepted an untrusted chain")
	}
	wantAlert(t, s, out, "peer sent alert 42")
}

func TestAlertFromServerUntrustedClient(t *testing.T) {
	c, s := connectedPair(t)
	s.SetClientVerify(time.Now().Unix(), noRoots)
	hello, _ := c.Start()
	flight, _, _, err := s.ProcessIncoming(hello)
	if err != nil {
		t.Fatal(err)
	}
	out, _, _, err := c.ProcessIncoming(flight)
	if err != nil {
		t.Fatal(err)
	}
	out, _, _, err = s.ProcessIncoming(out)
	if err == nil {
		t.Fatal("server accepted an untrusted chain")
	}
	wantAlert(t, c, out, "peer sent alert 42")
}

func TestAlertAfterHandshake(t *testing.T) {
	c, s := connectedPair(t)
	runHandshake(t, c, s)
	out, _, _, err := s.ProcessIncoming([]byte{recAlert, 3, 3, 0, 2, 1, 0})
	if err == nil {
		t.Fatal("server accepted a plaintext record")
	}
	wantAlert(t, c, out, "peer sent alert 10")
}

func TestKeyUpdateBadBody(t *testing.T) {
	for _, body := range [][]byte{nil, {2}, {0, 0}, {1, 0}} {
		c, s := connectedPair(t)
		runHandshake(t, c, s)
		rx := c.rx
		s.sendHandshake(hsKeyUpdate, body)
		_, _, _, err := c.ProcessIncoming(s.drainOut())
		if err == nil || err.Error() != "tls13: bad KeyUpdate" {
			t.Fatalf("body %v: got %v", body, err)
		}
		if c.rx.key != rx.key {
			t.Fatalf("body %v: keys were updated", body)
		}
	}
}

func TestCertificateRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  []byte
		want string // "" if acceptable
	}{
		{"ours", certificateRequestMsg, ""},
		{"unknown extension", withExts([]byte{0}, 0xaa, 0xaa, 0, 0, 0, 13, 0, 4, 0, 2, 8, 7), ""},
		{"empty", nil, "tls13: bad CertificateRequest"},
		{"trailing byte", append(append([]byte{}, certificateRequestMsg...), 0), "tls13: bad CertificateRequest"},
		{"context", withExts([]byte{1, 9}, 0, 13, 0, 4, 0, 2, 8, 7), "tls13: bad CertificateRequest context"},
		{"duplicate", withExts([]byte{0}, 0, 13, 0, 4, 0, 2, 8, 7, 0, 13, 0, 4, 0, 2, 8, 7),
			"tls13: bad CertificateRequest extensions"},
		{"malformed algorithms", withExts([]byte{0}, 0, 13, 0, 3, 0, 1, 8), "tls13: bad signature_algorithms extension"},
		{"no algorithms", withExts([]byte{0}), "tls13: CertificateRequest has no signature_algorithms"},
		{"no ed25519", withExts([]byte{0}, 0, 13, 0, 4, 0, 2, 4, 3), "tls13: server does not accept ed25519 signatures"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := &ConnT{state: stateWaitCertRequest}
			core.handleCertificateRequest(tc.msg)
			if tc.want != "" {
				wantErr(t, core, tc.want)
				return
			}
			if core.Failed() || core.state != stateWaitCert {
				t.Fatalf("rejected: %v", core.Err())
			}
		})
	}
}

func TestParseCertificateList(t *testing.T) {
	entry := []byte{0, 0, 2, 7, 8, 0, 1, 9} // a 2-byte certificate, 1 byte of extensions
	for _, tc := range []struct {
		name string
		msg  []byte
		n    int
		want string // "" if acceptable
	}{
		{"one", append([]byte{0, 0, 0, 8}, entry...), 1, ""},
		{"empty list", []byte{0, 0, 0, 0}, 0, ""},
		{"no body", nil, 0, "malformed Certificate"},
		{"trailing byte", []byte{0, 0, 0, 0, 0}, 0, "malformed Certificate"},
		{"list overrun", append([]byte{0, 0, 0, 9}, entry...), 0, "malformed Certificate"},
		{"context", []byte{1, 5, 0, 0, 0}, 0, "bad Certificate context"},
		{"partial entry", []byte{0, 0, 0, 2, 0, 0}, 0, "malformed certificate entry"},
		{"certificate overrun", []byte{0, 0, 0, 5, 0, 0, 9, 1, 2}, 0, "malformed certificate entry"},
		{"no extensions", []byte{0, 0, 0, 5, 0, 0, 2, 1, 2}, 0, "malformed certificate entry"},
		{"extensions overrun", []byte{0, 0, 0, 7, 0, 0, 2, 1, 2, 0, 9}, 0, "malformed certificate entry"},
		{"empty certificate", []byte{0, 0, 0, 5, 0, 0, 0, 0, 0}, 0, "empty certificate entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := parseCertificateList(tc.msg)
			if tc.want != "" {
				if err == nil || err.Error() != tc.want {
					t.Fatalf("got %v; want %q", err, tc.want)
				}
				return
			}
			if err != nil || len(chain) != tc.n {
				t.Fatalf("got %d certificates, %v", len(chain), err)
			}
		})
	}
}
