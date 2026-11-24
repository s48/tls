package tls13

import (
	"testing"
	"time"
)

// runHello runs handle on its own goroutine, so that a parser that
// never terminates fails the test rather than hanging it, and checks
// the resulting error.
func runHello(t *testing.T, core *ConnT, handle func([]byte), msg []byte, want string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		handle(msg)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("parser did not terminate")
	}
	err := core.Err()
	if err == nil {
		t.Fatalf("accepted; want %q", want)
	}
	if err.Error() != want {
		t.Fatalf("got %q; want %q", err, want)
	}
}

// withExts appends a correctly sized extension block to prefix.
func withExts(prefix []byte, exts ...byte) []byte {
	out := append([]byte{}, prefix...)
	out = append(out, byte(len(exts)>>8), byte(len(exts)))
	return append(out, exts...)
}

// Length fields inside a ClientHello that disagree with the data
// around them. The overrunning lists used to loop forever.
func TestClientHelloBadLengths(t *testing.T) {
	head := make([]byte, 2+32+1) // version, random, empty session id
	prefix := append(append([]byte{}, head...), 0, 2, 0x13, 0x03, 1, 0)

	const badHello = "tls13: malformed ClientHello"
	const badExts = "tls13: bad ClientHello extensions"
	const badVersions = "tls13: bad supported_versions extension"
	const badShare = "tls13: bad key_share extension"

	for _, tc := range []struct {
		name string
		msg  []byte
		want string
	}{
		{"empty", nil, badHello},
		{"suites overrun", append(append([]byte{}, head...), 0xff, 0xff, 0x13, 0x03), badHello},
		{"suites odd length", append(append([]byte{}, head...), 0, 3, 0x13, 0x03, 0, 1, 0), badHello},
		{"no extensions", prefix, badExts},
		{"extensions overrun", append(append([]byte{}, prefix...), 0, 9, 0), badExts},
		{"trailing bytes", append(withExts(prefix), 0), badExts},
		{"partial extension header", withExts(prefix, 0, 43, 0), badExts},
		{"extension overrun", withExts(prefix, 0xaa, 0xaa, 0, 9, 0), badExts},
		{"versions overrun", withExts(prefix, 0, 43, 0, 3, 255, 3, 4), badVersions},
		{"versions overrun into next extension",
			withExts(prefix, 0, 43, 0, 1, 6, 0xaa, 0xaa, 0, 2, 3, 4), badVersions},
		{"versions odd length", withExts(prefix, 0, 43, 0, 4, 3, 3, 4, 3), badVersions},
		{"versions trailing byte", withExts(prefix, 0, 43, 0, 4, 2, 3, 4, 0), badVersions},
		{"key share list overrun", withExts(prefix, 0, 51, 0, 6, 255, 255, 0, 0x1d, 0, 0), badShare},
		{"key share entry overrun", withExts(prefix, 0, 51, 0, 6, 0, 4, 0, 0x1d, 0, 32), badShare},
		// A valid, unknown extension is skipped; parsing gets as far
		// as noticing that supported_versions is absent.
		{"unknown extension", withExts(prefix, 0xaa, 0xaa, 0, 1, 7),
			"tls13: client did not offer TLS 1.3"},
		{"unknown extension then versions",
			withExts(prefix, 0xaa, 0xaa, 0, 1, 7, 0, 43, 0, 3, 2, 3, 4),
			"tls13: client sent no x25519 key share"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := &ConnT{peerFindRootSet: true}
			runHello(t, core, core.handleClientHello, tc.msg, tc.want)
		})
	}
}

// serverHelloPrefix is a ServerHello up to its extensions, echoing a
// zero ConnT's all-zero session id.
func serverHelloPrefix(compression byte) []byte {
	out := append(make([]byte, 2+32), 32)
	out = append(out, make([]byte, 32)...)
	return append(out, 0x13, 0x03, compression)
}

func TestServerHelloBadLengths(t *testing.T) {
	prefix := serverHelloPrefix(0)

	const badExts = "tls13: bad ServerHello extensions"
	const badVersions = "tls13: bad supported_versions extension"
	const badShare = "tls13: bad key_share extension"

	for _, tc := range []struct {
		name string
		msg  []byte
		want string
	}{
		{"no extensions", prefix, badExts},
		{"trailing bytes", append(withExts(prefix), 0), badExts},
		{"partial extension header", withExts(prefix, 0, 43, 0), badExts},
		{"extension overrun", withExts(prefix, 0, 43, 0, 9, 3, 4), badExts},
		{"version truncated", withExts(prefix, 0, 43, 0, 1, 3), badVersions},
		{"version trailing byte", withExts(prefix, 0, 43, 0, 3, 3, 4, 0), badVersions},
		{"key share overrun", withExts(prefix, 0, 51, 0, 4, 0, 0x1d, 0, 32), badShare},
		{"key share wrong size", withExts(prefix, 0, 51, 0, 5, 0, 0x1d, 0, 1, 9),
			"tls13: server key share is not x25519"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := &ConnT{}
			runHello(t, core, core.handleServerHello, tc.msg, tc.want)
		})
	}
}

// Well-formed ClientHellos that break a protocol rule.
func TestClientHelloProtocolChecks(t *testing.T) {
	head := make([]byte, 2+32)
	hello := func(sessionID, compression []byte, exts ...byte) []byte {
		out := append([]byte{}, head...)
		out = append(out, byte(len(sessionID)))
		out = append(out, sessionID...)
		out = append(out, 0, 2, 0x13, 0x03)
		out = append(out, byte(len(compression)))
		out = append(out, compression...)
		return withExts(out, exts...)
	}
	null := []byte{0}
	versions := []byte{0, 43, 0, 3, 2, 3, 4}
	share := append([]byte{0, 51, 0, 38, 0, 36, 0, 0x1d, 0, 32}, make([]byte, 32)...)
	join := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}

	for _, tc := range []struct {
		name string
		msg  []byte
		want string
	}{
		{"session id too long", hello(make([]byte, 33), null), "tls13: ClientHello session id too long"},
		{"no compression methods", hello(nil, nil), "tls13: bad ClientHello compression methods"},
		{"nonzero compression", hello(nil, []byte{1}), "tls13: bad ClientHello compression methods"},
		{"extra compression", hello(nil, []byte{0, 1}), "tls13: bad ClientHello compression methods"},
		{"duplicate extension", hello(nil, null, join(versions, versions)...),
			"tls13: bad ClientHello extensions"},
		{"duplicate unknown extension", hello(nil, null, 0xaa, 0xaa, 0, 0, 0xaa, 0xaa, 0, 0),
			"tls13: bad ClientHello extensions"},
		{"no signature_algorithms", hello(nil, null, join(versions, share)...),
			"tls13: client sent no signature_algorithms"},
		{"no ed25519", hello(nil, null, join(versions, share, []byte{0, 13, 0, 4, 0, 2, 4, 3})...),
			"tls13: client does not accept ed25519 signatures"},
		{"bad signature_algorithms", hello(nil, null, 0, 13, 0, 4, 0, 9, 8, 7),
			"tls13: bad signature_algorithms extension"},
		// The all-zero key share is the next thing to be rejected.
		{"all checks pass", hello(make([]byte, 32), null,
			join(versions, share, []byte{0, 13, 0, 6, 0, 4, 4, 3, 8, 7})...),
			"tls13: bad client key share"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := &ConnT{peerFindRootSet: true}
			runHello(t, core, core.handleClientHello, tc.msg, tc.want)
		})
	}
}

func TestServerHelloProtocolChecks(t *testing.T) {
	prefix := serverHelloPrefix(0)
	for _, tc := range []struct {
		name string
		msg  []byte
		want string
	}{
		{"session id not echoed", withExts(append(make([]byte, 2+32+1), 0x13, 0x03, 0)),
			"tls13: server did not echo our session id"},
		{"nonzero compression", withExts(serverHelloPrefix(1)), "tls13: bad ServerHello compression method"},
		{"unrequested", withExts(prefix, 0, 41, 0, 2, 0, 0), "tls13: unexpected ServerHello extension"},
		{"wrong message", withExts(prefix, 0, 10, 0, 0), "tls13: unexpected ServerHello extension"},
		{"duplicate", withExts(prefix, 0, 43, 0, 2, 3, 4, 0, 43, 0, 2, 3, 4),
			"tls13: bad ServerHello extensions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := &ConnT{}
			runHello(t, core, core.handleServerHello, tc.msg, tc.want)
		})
	}
}

func TestEncryptedExtensions(t *testing.T) {
	const bad = "tls13: bad EncryptedExtensions"
	const unexpected = "tls13: unexpected extension in EncryptedExtensions"

	for _, tc := range []struct {
		name string
		msg  []byte
		want string // "" if acceptable
	}{
		{"empty list", withExts(nil), ""},
		{"supported_groups", withExts(nil, 0, 10, 0, 4, 0, 2, 0, 0x1d), ""},
		{"no body", nil, bad},
		{"overrun", []byte{0, 9, 0}, bad},
		{"trailing byte", append(withExts(nil), 0), bad},
		{"duplicate", withExts(nil, 0, 10, 0, 0, 0, 10, 0, 0), bad},
		{"ALPN", withExts(nil, 0, 16, 0, 0), unexpected},
		{"key_share", withExts(nil, 0, 51, 0, 0), unexpected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := &ConnT{}
			if tc.want != "" {
				runHello(t, core, core.handleEncryptedExtensions, tc.msg, tc.want)
				return
			}
			core.handleEncryptedExtensions(tc.msg)
			if core.Failed() {
				t.Fatalf("rejected: %v", core.Err())
			}
		})
	}
}
