package ecdsa

// Jacobian coordinates: (X, Y, Z) represents (X/Z^2, Y/Z^3), with the point
// at infinity as Z == 0. Affine addition needs a modular inverse per
// operation; Jacobian costs a few multiplications instead and pays for
// exactly one inverse, at the end (see Verify in ecdsa.go).

type pointT struct {
	x, y, z []uint32
}

func pointZero(nl int) pointT {
	return pointT{x: zeroLimbs(nl), y: zeroLimbs(nl), z: zeroLimbs(nl)}
}

func pointIsZero(a pointT) bool { return isZeroN(a.z) }

// ptDbl doubles a, "dbl-2001-b". Uses a = -3, which both NIST curves have.
func ptDbl(cv *curveParamsT, a pointT) pointT {
	if pointIsZero(a) {
		return pointZero(cv.nl)
	}
	p := cv.p

	delta := feMul(cv, a.z, a.z)
	gamma := feMul(cv, a.y, a.y)
	beta := feMul(cv, a.x, gamma)

	t1 := modSub(a.x, delta, p)
	t2 := modAdd(a.x, delta, p)
	alpha := feMul(cv, t1, t2)
	t1 = modAdd(alpha, alpha, p)
	alpha = modAdd(t1, alpha, p) // 3(X-Z^2)(X+Z^2)

	t1 = feMul(cv, alpha, alpha)
	t2 = modAdd(beta, beta, p)
	t2 = modAdd(t2, t2, p) // 4*beta
	t1 = modSub(t1, t2, p)
	xOut := modSub(t1, t2, p) // X' = alpha^2 - 8*beta

	yz := modAdd(a.y, a.z, p)
	yz = feMul(cv, yz, yz)
	yz = modSub(yz, gamma, p)
	zOut := modSub(yz, delta, p)

	t2 = modSub(t2, xOut, p) // 4*beta - X'
	t2 = feMul(cv, alpha, t2)
	g2 := feMul(cv, gamma, gamma)
	g2 = modAdd(g2, g2, p)
	g2 = modAdd(g2, g2, p)
	g2 = modAdd(g2, g2, p) // 8*gamma^2
	yOut := modSub(t2, g2, p)

	return pointT{x: xOut, y: yOut, z: zOut}
}

// ptAdd adds a and b, "add-2007-bl". The zero and equal-point cases are
// handled by explicit branches rather than by being complete: these are
// public points, so branching on them leaks nothing.
func ptAdd(cv *curveParamsT, a, b pointT) pointT {
	if pointIsZero(a) {
		return b
	}
	if pointIsZero(b) {
		return a
	}
	p := cv.p

	z1z1 := feMul(cv, a.z, a.z)
	z2z2 := feMul(cv, b.z, b.z)
	u1 := feMul(cv, a.x, z2z2)
	u2 := feMul(cv, b.x, z1z1)
	s1 := feMul(cv, a.y, b.z)
	s1 = feMul(cv, s1, z2z2)
	s2 := feMul(cv, b.y, a.z)
	s2 = feMul(cv, s2, z1z1)

	if cmpN(u1, u2) == 0 {
		// Same x: either the same point, where this formula divides by
		// zero and doubling is required, or two points summing to
		// infinity.
		if cmpN(s1, s2) == 0 {
			return ptDbl(cv, a)
		}
		return pointZero(cv.nl)
	}

	h := modSub(u2, u1, p)
	i := modAdd(h, h, p)
	i = feMul(cv, i, i)
	j := feMul(cv, h, i)
	rr := modSub(s2, s1, p)
	rr = modAdd(rr, rr, p)
	v := feMul(cv, u1, i)

	t := feMul(cv, rr, rr)
	t = modSub(t, j, p)
	t = modSub(t, v, p)
	t = modSub(t, v, p)

	y3 := modSub(v, t, p)
	y3 = feMul(cv, rr, y3)
	s1j := feMul(cv, s1, j)
	s1j = modAdd(s1j, s1j, p)
	yOut := modSub(y3, s1j, p)

	z3 := modAdd(a.z, b.z, p)
	z3 = feMul(cv, z3, z3)
	z3 = modSub(z3, z1z1, p)
	z3 = modSub(z3, z2z2, p)
	zOut := feMul(cv, z3, h)

	return pointT{x: t, y: yOut, z: zOut}
}

// shamir computes u1*G + u2*Q by Shamir's trick: one pass over the bits,
// doubling once and adding at most once per bit, rather than two independent
// scalar multiplications.
func shamir(cv *curveParamsT, u1 []uint32, g pointT, u2 []uint32, q pointT) pointT {
	tbl := [4]pointT{pointZero(cv.nl), g, q, ptAdd(cv, g, q)}

	r := pointZero(cv.nl)
	for bit := 32*cv.nl - 1; 0 <= bit; bit-- {
		idx := ((u1[bit/32] >> (bit % 32)) & 1) | (((u2[bit/32] >> (bit % 32)) & 1) << 1)
		r = ptDbl(cv, r)
		if idx != 0 {
			r = ptAdd(cv, r, tbl[idx])
		}
	}
	return r
}
