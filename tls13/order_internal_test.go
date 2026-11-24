package tls13

import (
	"fmt"
	"testing"
	"time"

	"tls13/crypto/ed25519"
	"tls13/crypto/sha256"
	"tls13/internal/selfsigned"
)

func newIdentity(t *testing.T) *selfsigned.IdentityT {
	t.Helper()
	id, err := selfsigned.Generate("localhost", time.Now().Unix())
	if err != nil {
		t.Fatalf("selfsigned.Generate: %v", err)
	}
	return id
}

// feedMsg delivers one handshake message, as if already decrypted.
func feedMsg(core *ConnT, hsType byte, body []byte) {
	msg := []byte{hsType, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	core.feedHandshake(append(msg, body...))
}

func feedCertificate(t *testing.T, core *ConnT, certDER []byte) {
	t.Helper()
	body, err := buildCertificateMsg([][]byte{certDER})
	if err != nil {
		t.Fatalf("buildCertificateMsg: %v", err)
	}
	feedMsg(core, hsCertificate, body)
}

func feedCertificateVerify(core *ConnT, seed [32]byte, context string) {
	preamble := certificateVerifyPreamble(core.thPeerCerts, context)
	feedMsg(core, hsCertificateVerify, buildCertificateVerifyMsg(ed25519.Sign(seed, preamble)))
}

func feedFinished(core *ConnT, secret [32]byte) {
	snapshot := core.transcript
	verify := Finished(secret, ([32]byte)(snapshot.Sum()))
	feedMsg(core, hsFinished, verify[:])
}

func wantErr(t *testing.T, core *ConnT, want string) {
	t.Helper()
	if core.Established() {
		t.Fatal("connection established")
	}
	err := core.Err()
	if err == nil || err.Error() != want {
		t.Fatalf("got %v; want %q", err, want)
	}
}

// clientAfterServerHello is a client waiting on EncryptedExtensions
// that trusts only trusted.
func clientAfterServerHello(t *testing.T, trusted *selfsigned.IdentityT) *ConnT {
	own := newIdentity(t)
	c := New("localhost")
	c.SetVerify(time.Now().Unix(), rootStore(trusted.CertDER))
	c.SetClientCert([][]byte{own.CertDER}, own.Seed)
	c.transcript = *sha256.New()
	c.state = stateWaitEE
	return c
}

// A man in the middle proves possession of its own key, then swaps in
// the real server's (public) certificate. This used to establish.
func TestClientRejectsCertificateSwap(t *testing.T) {
	real, evil := newIdentity(t), newIdentity(t)
	for _, swap := range []bool{false, true} {
		c := clientAfterServerHello(t, real)
		feedMsg(c, hsEncryptedExtensions, []byte{0, 0})
		feedMsg(c, hsCertificateRequest, certificateRequestMsg)
		feedCertificate(t, c, evil.CertDER)
		feedCertificateVerify(c, evil.Seed, certVerifyContextServer)
		if swap {
			feedCertificate(t, c, real.CertDER)
			wantErr(t, c, "tls13: unexpected handshake message 11")
		}
		feedFinished(c, c.serverHSSecret)
		if !c.Failed() || c.Established() {
			t.Fatalf("swap=%v: not rejected", swap)
		}
	}

	// The same sequence, honestly, has to work for the above to mean
	// anything.
	c := clientAfterServerHello(t, real)
	feedMsg(c, hsEncryptedExtensions, []byte{0, 0})
	feedMsg(c, hsCertificateRequest, certificateRequestMsg)
	feedCertificate(t, c, real.CertDER)
	feedCertificateVerify(c, real.Seed, certVerifyContextServer)
	feedFinished(c, c.serverHSSecret)
	if !c.Established() {
		t.Fatalf("honest handshake failed: %v", c.Err())
	}
	feedMsg(c, hsNewSessionTicket, []byte{0})
	if c.Failed() {
		t.Fatalf("NewSessionTicket rejected: %v", c.Err())
	}
}

// The server-role counterpart: a second Certificate is rejected for
// arriving at all, before its chain is considered.
func TestServerRejectsCertificateSwap(t *testing.T) {
	a, b, own := newIdentity(t), newIdentity(t), newIdentity(t)
	for _, swap := range []bool{false, true} {
		s := NewServer([][]byte{own.CertDER}, own.Seed)
		s.SetClientVerify(time.Now().Unix(), rootStore(a.CertDER))
		s.transcript = *sha256.New()
		s.state = stateWaitCert
		feedCertificate(t, s, a.CertDER)
		feedCertificateVerify(s, a.Seed, certVerifyContextClient)
		if swap {
			feedCertificate(t, s, b.CertDER)
			wantErr(t, s, "tls13: unexpected handshake message 11")
			continue
		}
		feedFinished(s, s.clientHSSecret)
		if !s.Established() {
			t.Fatalf("honest handshake failed: %v", s.Err())
		}
	}
}

// Every state accepts only its own message; everything else, known or
// not, is rejected before its body is even looked at.
func TestUnexpectedHandshakeMessages(t *testing.T) {
	type keyT struct {
		server bool
		state  connStateT
	}
	expected := map[keyT]byte{
		{false, stateWaitSH}:          hsServerHello,
		{false, stateWaitEE}:          hsEncryptedExtensions,
		{false, stateWaitCertRequest}: hsCertificateRequest,
		{false, stateWaitCert}:        hsCertificate,
		{false, stateWaitCertVerify}:  hsCertificateVerify,
		{false, stateWaitFinished}:    hsFinished,
		{false, stateEstablished}:     hsNewSessionTicket,
		{true, stateWaitCH}:           hsClientHello,
		{true, stateWaitCert}:         hsCertificate,
		{true, stateWaitCertVerify}:   hsCertificateVerify,
		{true, stateWaitFinished}:     hsFinished,
		{true, stateEstablished}:      hsKeyUpdate, // handled before dispatch
	}
	for key, want := range expected {
		for i := 0; i < 256; i++ {
			hsType := byte(i)
			if hsType == want || hsType == hsKeyUpdate {
				continue
			}
			core := &ConnT{amServer: key.server, state: key.state, hsType: hsType}
			core.processHandshakeMsg([]byte{0}, 0)
			msg := fmt.Sprintf("tls13: unexpected handshake message %d", hsType)
			if !key.server && key.state == stateWaitCertRequest && hsType == hsCertificate {
				msg = "tls13: server did not request a client certificate (mTLS is mandatory)"
			}
			wantErr(t, core, msg)
		}
	}
}

func TestHandshakeDataSpanningKeyChange(t *testing.T) {
	for _, hsType := range []byte{hsClientHello, hsServerHello, hsFinished, hsKeyUpdate} {
		c := New("localhost")
		c.transcript = *sha256.New()
		c.state = stateEstablished
		c.feedHandshake([]byte{hsType, 0, 0, 1, 0, hsEncryptedExtensions})
		wantErr(t, c, "tls13: handshake data spans a key change")
	}
}

// Forged plaintext records after encryption starts; a plaintext
// close_notify used to close an established connection cleanly.
func TestPlaintextAfterEncryption(t *testing.T) {
	const unexpected = "tls13: unexpected plaintext record"
	for _, tc := range []struct {
		name    string
		status  TlsStatusT
		seq     uint64
		recType byte
		body    []byte
		want    string // "" if ignored
	}{
		{"close_notify", StatusEstablished, 0, recAlert, []byte{1, 0}, unexpected},
		{"handshake", StatusEstablished, 0, recHandshake, []byte{hsKeyUpdate, 0, 0, 1, 0}, unexpected},
		{"handshake early", StatusHandshaking, 0, recHandshake, []byte{hsFinished, 0, 0, 0}, unexpected},
		{"CCS", StatusEstablished, 0, recChangeCipherSpec, []byte{1}, unexpected},
		{"CCS early", StatusHandshaking, 1, recChangeCipherSpec, []byte{1}, ""},
		{"CCS malformed", StatusHandshaking, 0, recChangeCipherSpec, []byte{2}, unexpected},
		{"unknown type", StatusHandshaking, 0, 99, nil, unexpected},
		{"alert before keys", StatusHandshaking, 0, recAlert, []byte{2, 47}, "tls13: peer sent plaintext alert 47"},
		{"close_notify before keys", StatusHandshaking, 0, recAlert, []byte{1, 0}, "tls13: peer sent plaintext alert 0"},
		{"alert after keys", StatusHandshaking, 1, recAlert, []byte{2, 47}, unexpected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New("localhost")
			c.status = tc.status
			c.rxEncrypted = true
			c.rx.seq = tc.seq
			c.processRecord(tc.recType, tc.body)
			if tc.want != "" {
				wantErr(t, c, tc.want)
				return
			}
			if c.Failed() || c.Closed() {
				t.Fatalf("not ignored: %v", c.Err())
			}
		})
	}
}
