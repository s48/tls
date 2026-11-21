// This file declares the operational contract ClientConnT and
// ServerConnT both satisfy once configured (New/SetVerify/... or
// NewServer/SetClientVerify/...): drive a connection purely by
// handing it incoming bytes and application data and getting back
// bytes to write, with no send/data callback and no transport of its
// own. Configuration itself -- Start, SetVerify, SetClientCert,
// SetClientVerify -- is role-specific and stays off this interface.
//
// TlsStatusT itself is declared in connCore.go, alongside the status
// field it IS (see that field's own comment) rather than here next
// to the interface that merely exposes it.
package tls13

// TlsConnT is the common contract both ClientConnT and ServerConnT
// satisfy: neither ever touches a transport or calls back into
// caller-supplied send/data functions -- every method instead
// returns the bytes the caller needs to write, directly.
type TlsConnT interface {
	// ProcessIncoming processes ciphertext (or, before the handshake
	// completes, plaintext) just read from the transport. It returns
	// bytes to write back to the transport (nil if none), any
	// decrypted application data that arrived (nil if none), and an
	// error if the connection failed while processing incoming --
	// outgoing and appData may both be non-empty even when err is
	// not nil, if they were produced before the failure.
	ProcessIncoming(incoming []byte) (outgoing []byte, appData []byte, err error)

	// Status reports the connection's coarse lifecycle state.
	Status() TlsStatusT

	// Send encrypts appData and returns the bytes to write to the
	// transport. It fails before the connection is established and
	// the peer authenticated.
	Send(appData []byte) ([]byte, error)

	// Close sends close_notify and returns the bytes to write to the
	// transport.
	Close() ([]byte, error)
}

var _ TlsConnT = (*ClientConnT)(nil)
var _ TlsConnT = (*ServerConnT)(nil)
