package ecdsa

// bytesToLimbs converts nb big-endian bytes into nl little-endian 32-bit
// limbs (nb must equal nl*4).
func bytesToLimbs(in []byte, nl int) []uint32 {
	out := make([]uint32, nl)
	for i := 0; i < nl; i++ {
		b := (nl - 1 - i) * 4
		out[i] = uint32(in[b])<<24 | uint32(in[b+1])<<16 | uint32(in[b+2])<<8 | uint32(in[b+3])
	}
	return out
}

func trimLeadingZeros(b []byte) []byte {
	for 0 < len(b) && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// Verify checks an ECDSA signature per SEC1, ported from ecdsa.c's
// ec_verify (software path).
//
// point is the uncompressed SEC1 public key: 0x04 followed by X and Y, each
// PointLen(curve)/2-ish... concretely 32 bytes each for P-256 and 48 for
// P-384 -- the compressed form is refused rather than supported, since it
// needs a field square root and appears on essentially no TLS certificate.
//
// r and s are as they appear in a DER ECDSA-Sig-Value: big-endian, possibly
// with a leading zero, possibly short. Both are normalised here.
//
// hash may be any length. Per SEC1, the leftmost bits of it are taken, up
// to the bit length of the curve order -- so SHA-384 with P-256 is
// truncated, and SHA-256 with P-384 is used whole.
//
// Returns false on anything wrong at all: a malformed point, a point not on
// the curve, a component outside [1, n-1], or a signature that does not
// verify -- the caller's only correct response to any of them is to reject
// the certificate, so they are not distinguished.
//
// Verification only -- not constant time; nothing passed here may be secret.
func Verify(curve CurveT, point_, r, s, hash []byte) bool {
	cv := curveFor(curve)
	if cv == nil {
		return false
	}
	nl, nb := cv.nl, cv.bytes

	// Uncompressed points only.
	if len(point_) != nb*2+1 || point_[0] != 0x04 {
		return false
	}

	qx := bytesToLimbs(point_[1:1+nb], nl)
	qy := bytesToLimbs(point_[1+nb:1+2*nb], nl)
	if 0 <= cmpN(qx, cv.p) || 0 <= cmpN(qy, cv.p) {
		return false
	}
	q := pointT{x: qx, y: qy, z: cloneLimbs(cv.one)}

	// The point must be ON the curve: y^2 == x^3 - 3x + b.
	y2 := feMul(cv, q.y, q.y)
	x3 := feMul(cv, q.x, q.x)
	x3 = feMul(cv, x3, q.x)
	t := feMul(cv, cv.three, q.x)
	x3 = modSub(x3, t, cv.p)
	x3 = modAdd(x3, cv.b, cv.p)
	if cmpN(y2, x3) != 0 {
		return false
	}

	// DER INTEGERs: a leading zero may be present and the value may be
	// shorter than the curve size.
	r = trimLeadingZeros(r)
	s = trimLeadingZeros(s)
	if len(r) == 0 || nb < len(r) || len(s) == 0 || nb < len(s) {
		return false
	}
	rb := make([]byte, nb)
	copy(rb[nb-len(r):], r)
	sb := make([]byte, nb)
	copy(sb[nb-len(s):], s)
	rLimbs := bytesToLimbs(rb, nl)
	sLimbs := bytesToLimbs(sb, nl)

	// 0 < r < n and 0 < s < n. A zero or out-of-range component is the
	// classic forgery against an implementation that skips this.
	if isZeroN(rLimbs) || 0 <= cmpN(rLimbs, cv.n) {
		return false
	}
	if isZeroN(sLimbs) || 0 <= cmpN(sLimbs, cv.n) {
		return false
	}

	// e: the LEFTMOST bits of the hash, up to the order's bit length
	// (SEC1 4.1.4). Both orders here are a whole number of bytes, so
	// this is a byte-aligned truncation needing no bit shifting.
	eb := make([]byte, nb)
	if nb <= len(hash) {
		copy(eb, hash[:nb])
	} else {
		copy(eb[nb-len(hash):], hash)
	}
	e := bytesToLimbs(eb, nl)
	if 0 <= cmpN(e, cv.n) {
		e, _ = subN(e, cv.n)
	}

	// w = s^-1, u1 = e*w, u2 = r*w, all mod n.
	sm := toMont(sLimbs, cv.montN)
	wm := montInv(sm, cv.montN)
	em := toMont(e, cv.montN)
	rm := toMont(rLimbs, cv.montN)
	u1m := montMul(em, wm, cv.montN)
	u2m := montMul(rm, wm, cv.montN)
	u1 := fromMont(u1m, cv.montN)
	u2 := fromMont(u2m, cv.montN)

	g := pointT{x: cloneLimbs(cv.gx), y: cloneLimbs(cv.gy), z: cloneLimbs(cv.one)}
	rPt := shamir(cv, u1, g, u2, q)

	if pointIsZero(rPt) {
		return false
	}

	// Back to affine and compare x with r, modulo n. One inverse --
	// which is what the Jacobian representation bought.
	zinv := feInv(cv, rPt.z)
	z2 := feMul(cv, zinv, zinv)
	xAff := feMul(cv, rPt.x, z2)

	// x is a field element and r is a scalar, so the comparison is
	// modulo n. p and n are close enough on both curves that at most
	// one subtraction is needed.
	if 0 <= cmpN(xAff, cv.n) {
		xAff, _ = subN(xAff, cv.n)
	}

	return cmpN(xAff, rLimbs) == 0
}
