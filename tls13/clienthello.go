package tls13

// clientHelloSuffix is the part of the ClientHello that never varies,
// from cipher_suites up to the public key in key_share.
// signature_algorithms lists what verifyCertificateVerify implements.
// There is no server_name or ALPN.
var clientHelloSuffix = []byte{
	0x00, 0x02, 0x13, 0x03, // cipher_suites: length 2, TLS_CHACHA20_POLY1305_SHA256
	0x01, 0x00, // legacy_compression_methods: length 1, null

	0x00, 0x45, // extensions: length 69

	0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
	0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d, // supported_groups: x25519
	0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, // signature_algorithms: length 8, list length 6
	0x04, 0x03, // ecdsa_secp256r1_sha256
	0x05, 0x03, // ecdsa_secp384r1_sha384
	0x08, 0x07, // ed25519
	0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, // key_share: x25519, key length 32
}

// buildClientHello writes the ClientHello body into w.
func buildClientHello(core *ConnT, w *writeBufferT) {

	w.u16(0x0303) // legacy_version, always TLS 1.2 here
	w.Write(core.clientRandom[:])

	// A 32-byte legacy_session_id, with the dummy ChangeCipherSpec sent in
	// Start, is middlebox compatibility mode (RFC 8446 appendix D.4).
	w.u8(32)
	w.Write(core.sessionID[:])

	w.Write(clientHelloSuffix)
	w.Write(core.pub[:]) // key_share's public key, the last bytes of the message
}
