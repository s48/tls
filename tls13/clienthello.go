package tls13

// clientHelloSuffix is every byte of the ClientHello body that never
// varies between connections: cipher_suites (TLS_CHACHA20_POLY1305_SHA256
// only), legacy_compression_methods (null), and the extensions
// supported_versions (TLS 1.3 only), supported_groups (x25519 only),
// signature_algorithms (in the exact order the certificate verifier,
// handleCertificateVerify, actually implements them, plus
// rsa_pkcs1_sha256 -- needed for certificate-chain signatures, but
// refused if the server uses it HERE, RFC 8446 section 4.4.3), and
// key_share up to but not including the 32-byte public key itself
// (which varies, but is always exactly 32 bytes, so the lengths
// around it -- including the 2-byte extensions block length, 0x0049
// -- are still constant). No server_name (the server doesn't use
// SNI to pick a certificate) and no ALPN (this client never speaks
// HTTP) are sent.
var clientHelloSuffix = []byte{
	0x00, 0x02, 0x13, 0x03, // cipher_suites: length 2, TLS_CHACHA20_POLY1305_SHA256
	0x01, 0x00, // legacy_compression_methods: length 1, null

	0x00, 0x49, // extensions: length 73

	0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
	0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d, // supported_groups: x25519
	0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, // signature_algorithms: length 12, list length 10
	0x04, 0x03, // ecdsa_secp256r1_sha256
	0x08, 0x04, // rsa_pss_rsae_sha256
	0x05, 0x03, // ecdsa_secp384r1_sha384
	0x08, 0x07, // ed25519
	0x04, 0x01, // rsa_pkcs1_sha256
	0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, // key_share: x25519, key length 32
}

// buildClientHello writes the ClientHello body (everything after the
// 4-byte handshake header) into w. Ported from tls.c's
// build_client_hello.
func buildClientHello(core *ConnT, w *wireWriterT) {

	w.u16(0x0303) // legacy_version, always TLS 1.2 here
	w.bytes(core.clientRandom[:])

	// A 32-byte legacy_session_id, plus the dummy ChangeCipherSpec
	// sent after this (see Start), is "middlebox compatibility mode"
	// (RFC 8446 appendix D.4): both exist so the connection looks
	// like a TLS 1.2 resumption to middleboxes that would otherwise
	// drop it.
	w.u8(32)
	w.bytes(core.sessionID[:])

	w.bytes(clientHelloSuffix)
	w.bytes(core.pub[:]) // key_share's public key, the last bytes of the message
}
