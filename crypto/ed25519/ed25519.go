package ed25519

import "tls13/crypto/sha512"

const (
	pWindowWidth = 3 // P_W_WIDTH
	bWindowWidth = 5 // B_W_WIDTH
	pWindowSize  = 1 << (pWindowWidth - 2)
)

// hashReduce computes SHA-512(a||b||c) reduced modulo L, exactly as
// monocypher-ed25519.c's hash_reduce(h, a,a_size, b,b_size, c,c_size, 0,0)
// (the fourth input is always empty for crypto_ed25519_check, so it's
// dropped here).
func hashReduce(a, b, c []byte) [32]byte {
	d := sha512.New()
	d.Write(a)
	d.Write(b)
	d.Write(c)
	sum := d.Sum(nil)
	var x [16]uint32
	for i := 0; i < 16; i++ {
		x[i] = load32le(sum[i*4:])
	}
	return modL(x)
}

// bytesToWords8 loads 32 bytes as eight little-endian 32-bit words.
func bytesToWords8(b []byte) [8]uint32 {
	var w [8]uint32
	for i := 0; i < 8; i++ {
		w[i] = load32le(b[i*4:])
	}
	return w
}

// checkEquation ports monocypher.c's crypto_eddsa_check_equation: given
// the already-reduced per-message scalar h, verify
//
//	[8]([s]B - [h]A - R) == identity
//
// (the cofactored verification equation; multiplying by the cofactor 8
// eliminates any low-order component and is what Monocypher's own
// verification function does, so it's preserved here rather than
// switched to the stricter uncofactored check).
func checkEquation(signature, publicKey []byte, h [32]byte) bool {
	s := signature[32:64]

	sWords := bytesToWords8(s)
	if isAboveL(sWords) {
		return false
	}

	var minusA, minusR geT
	if !geFromBytesNegVartime(&minusA, publicKey) {
		return false
	}
	if !geFromBytesNegVartime(&minusR, signature[:32]) {
		return false
	}

	var lutA [pWindowSize]geCachedT
	{
		var minusA2, tmp geT
		geDouble(&minusA2, &minusA)
		geCache(&lutA[0], &minusA)
		for i := 1; i < pWindowSize; i++ {
			geAdd(&tmp, &minusA2, &lutA[i-1])
			geCache(&lutA[i], &tmp)
		}
	}

	hSlide := slideInit(h[:])
	sSlide := slideInit(s)
	i := int(hSlide.nextCheck)
	if i < int(sSlide.nextCheck) {
		i = int(sSlide.nextCheck)
	}

	sum := &minusA // reuse, as the C does, for clarity of correspondence
	geZero(sum)
	for 0 <= i {
		var tmp geT
		geDouble(&tmp, sum)
		*sum = tmp

		hDigit := slideStep(&hSlide, pWindowWidth, i, h[:])
		sDigit := slideStep(&sSlide, bWindowWidth, i, s)
		if 0 < hDigit {
			geAdd(sum, sum, &lutA[hDigit/2])
		} else if hDigit < 0 {
			geSub(sum, sum, &lutA[-hDigit/2])
		}
		if 0 < sDigit {
			geMadd(sum, sum, &bWindow[sDigit/2])
		} else if sDigit < 0 {
			geMsub(sum, sum, &bWindow[-sDigit/2])
		}
		i--
	}

	var cached geCachedT
	geCache(&cached, &minusR)
	geAdd(sum, sum, &cached)
	var dbl geT
	geDouble(&dbl, sum)
	geDouble(sum, &dbl)
	geDouble(&dbl, sum)
	*sum = dbl

	var check [32]byte
	geToBytes(check[:], sum)
	zeroPoint := [32]byte{1}
	return verify32(check[:], zeroPoint[:])
}

// Verify checks an Ed25519 signature (RFC 8032, plain variant — no dom2
// prefix, no prehashing) over message, for publicKey. This is the only
// Ed25519 operation the TLS client needs: checking a server's
// CertificateVerify signature when its leaf certificate carries an
// Ed25519 key.
func Verify(publicKey, message, sig []byte) bool {
	if len(publicKey) != 32 || len(sig) != 64 {
		return false
	}
	h := hashReduce(sig[:32], publicKey, message)
	return checkEquation(sig, publicKey, h)
}
