package x509

func lc(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c - 'A' + 'a'
	}
	return c
}

// nameMatches is a case-insensitive comparison of a SAN dNSName entry
// against host, where the entry may begin with a whole-label
// wildcard. Ported from zeitlos's x509.c name_matches.
func nameMatches(pat []byte, host string) bool {
	// An embedded NUL is the classic certificate-confusion attack:
	// "www.bank.com\0.attacker.com" is one string to a parser that
	// respects the length and another to anything using C string
	// functions. Refused outright rather than truncated.
	for _, b := range pat {
		if b == 0 {
			return false
		}
	}

	if len(pat) == 0 {
		return false
	}

	if pat[0] == '*' {
		// Only a whole leftmost label, and only with a '.' right
		// after it. "www*.a.com" and "*.com" are both refused.
		if len(pat) < 2 || pat[1] != '.' {
			return false
		}

		dotIdx := -1
		for i := 0; i < len(host); i++ {
			if host[i] == '.' {
				dotIdx = i
				break
			}
		}
		if dotIdx < 0 {
			return false
		}
		dot := host[dotIdx:]

		// The wildcard covers exactly one label, so what follows the
		// host's first dot must equal what follows the pattern's.
		suffix := pat[1:] // includes the leading dot
		if len(dot) != len(suffix) {
			return false
		}
		for i := 0; i < len(suffix); i++ {
			if lc(dot[i]) != lc(suffix[i]) {
				return false
			}
		}

		// "*.com" must not match "anything.com". Requiring at least
		// two dots in the remainder means the wildcard sits under a
		// registrable name rather than under a public suffix. A
		// heuristic that errs toward refusing.
		dots := 0
		for i := 0; i < len(suffix); i++ {
			if suffix[i] == '.' {
				dots++
			}
		}
		if dots < 2 {
			return false
		}

		// A wildcard must not match the bare domain itself:
		// "*.a.com" does not cover "a.com".
		if dotIdx == 0 {
			return false
		}

		return true
	}

	if len(pat) != len(host) {
		return false
	}
	for i := 0; i < len(pat); i++ {
		if lc(pat[i]) != lc(host[i]) {
			return false
		}
	}
	return true
}

// MatchesHost does RFC 6125 hostname matching against the
// subjectAltName dNSName entries only. A certificate with no SAN
// matches nothing, whatever its Common Name says.
func (c *Certificate) MatchesHost(host string) bool {
	if !c.HasSAN || host == "" {
		return false
	}

	san := c.SAN
	for !Done(san) {
		var tag byte
		var entry []byte
		if !Next(&san, &tag, &entry) {
			return false
		}
		// [2] dNSName, primitive. Other GeneralName forms (rfc822,
		// URI, IP, directoryName) are skipped rather than interpreted.
		if tag != CtxPrimitive(2) {
			continue
		}
		if nameMatches(entry, host) {
			return true
		}
	}

	return false
}
