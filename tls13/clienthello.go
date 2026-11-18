package tls13

// buildClientHello writes the ClientHello body (everything after the
// 4-byte handshake header) into w. Ported from tls.c's
// build_client_hello.
func buildClientHello(c *ClientConnT, w *wireWriterT) {

	w.u16(0x0303) // legacy_version, always TLS 1.2 here
	w.bytes(c.clientRandom[:])

	// A 32-byte legacy_session_id, plus the dummy ChangeCipherSpec
	// sent after this (see Start), is "middlebox compatibility mode"
	// (RFC 8446 appendix D.4): both exist so the connection looks
	// like a TLS 1.2 resumption to middleboxes that would otherwise
	// drop it.
	w.u8(32)
	w.bytes(c.sessionID[:])

	at := w.len16() // cipher_suites
	w.u16(suiteChaCha20)
	w.patch16(at)

	w.u8(1)
	w.u8(0) // legacy_compression_methods: null

	extAt := w.len16()

	// server_name. Sent even though nothing verifies it yet: without
	// SNI a shared-hosting server has no way to know which
	// certificate to present.
	{
		w.u16(extServerName)
		at := w.len16()
		list := w.len16()
		w.u8(0) // host_name
		nm := w.len16()
		w.string(c.host)
		w.patch16(nm)
		w.patch16(list)
		w.patch16(at)
	}

	// supported_versions. This, not legacy_version, is what actually
	// selects TLS 1.3.
	w.u16(extSupportedVersions)
	at = w.len16()
	w.u8(2)
	w.u16(0x0304)
	w.patch16(at)

	w.u16(extSupportedGroups)
	at = w.len16()
	{
		l := w.len16()
		w.u16(groupX25519)
		w.patch16(l)
	}
	w.patch16(at)

	// signature_algorithms, in the exact order the certificate
	// verifier (handleCertificateVerify) actually implements them,
	// plus rsa_pkcs1_sha256 -- needed for certificate-chain
	// signatures, but refused if the server uses it HERE (RFC 8446
	// section 4.4.3).
	w.u16(extSignatureAlgorithms)
	at = w.len16()
	{
		l := w.len16()
		w.u16(0x0403) // ecdsa_secp256r1_sha256
		w.u16(0x0804) // rsa_pss_rsae_sha256
		w.u16(0x0503) // ecdsa_secp384r1_sha384
		w.u16(0x0807) // ed25519
		w.u16(0x0401) // rsa_pkcs1_sha256
		w.patch16(l)
	}
	w.patch16(at)

	// ALPN, naming HTTP/1.1 explicitly -- but not in pin mode, which
	// is for protocols like Gemini that define no ALPN value; a
	// strict Gemini server answers no_application_protocol to an
	// HTTP one.
	if c.pinFunc == nil {
		w.u16(extALPN)
		at = w.len16()
		{
			l := w.len16()
			w.u8(8)
			w.string("http/1.1")
			w.patch16(l)
		}
		w.patch16(at)
	}

	w.u16(extKeyShare)
	at = w.len16()
	{
		l := w.len16()
		w.u16(groupX25519)
		k := w.len16()
		w.bytes(c.pub[:])
		w.patch16(k)
		w.patch16(l)
	}
	w.patch16(at)

	w.patch16(extAt)
}
