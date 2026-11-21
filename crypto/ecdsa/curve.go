package ecdsa

import "tls13/crypto/bignum"

// Domain parameters, transcribed directly from ecdsa.c (which itself notes
// these were GENERATED, not hand-transcribed, to avoid exactly the kind of
// error a manual re-typing risks). Little-endian 32-bit limbs, the same
// representation bignum.IntT stores internally, so bignum.FromLimbs loads
// them with a straight copy.

var p256P = []uint32{
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000,
	0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF,
}
var p256N = []uint32{
	0xFC632551, 0xF3B9CAC2, 0xA7179E84, 0xBCE6FAAD,
	0xFFFFFFFF, 0xFFFFFFFF, 0x00000000, 0xFFFFFFFF,
}
var p256B = []uint32{
	0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6, 0x651D06B0,
	0x769886BC, 0xB3EBBD55, 0xAA3A93E7, 0x5AC635D8,
}
var p256GX = []uint32{
	0xD898C296, 0xF4A13945, 0x2DEB33A0, 0x77037D81,
	0x63A440F2, 0xF8BCE6E5, 0xE12C4247, 0x6B17D1F2,
}
var p256GY = []uint32{
	0x37BF51F5, 0xCBB64068, 0x6B315ECE, 0x2BCE3357,
	0x7C0F9E16, 0x8EE7EB4A, 0xFE1A7F9B, 0x4FE342E2,
}

var p384P = []uint32{
	0xFFFFFFFF, 0x00000000, 0x00000000, 0xFFFFFFFF,
	0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
}
var p384N = []uint32{
	0xCCC52973, 0xECEC196A, 0x48B0A77A, 0x581A0DB2,
	0xF4372DDF, 0xC7634D81, 0xFFFFFFFF, 0xFFFFFFFF,
	0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
}
var p384B = []uint32{
	0xD3EC2AEF, 0x2A85C8ED, 0x8A2ED19D, 0xC656398D,
	0x5013875A, 0x0314088F, 0xFE814112, 0x181D9C6E,
	0xE3F82D19, 0x988E056B, 0xE23EE7E4, 0xB3312FA7,
}
var p384GX = []uint32{
	0x72760AB7, 0x3A545E38, 0xBF55296C, 0x5502F25D,
	0x82542A38, 0x59F741E0, 0x8BA79B98, 0x6E1D3B62,
	0xF320AD74, 0x8EB1C71E, 0xBE8B0537, 0xAA87CA22,
}
var p384GY = []uint32{
	0x90EA0E5F, 0x7A431D7C, 0x1D7E819D, 0x0A60B1CE,
	0xB5F0B8C0, 0xE9DA3113, 0x289A147C, 0xF8F41DBD,
	0x9292DC29, 0x5D9E98BF, 0x96262C6F, 0x3617DE4A,
}

// CurveT identifies a supported NIST curve.
type CurveT int

const (
	P256 CurveT = iota
	P384
)

// curveParamsT holds one curve's domain parameters as bignum.IntT
// values, plus what repeated field/order multiplication needs (see
// bignum.MontCtx): pCtx for p, nCtx for n, and aMont/bMont, the curve
// coefficients a=p-3 and b in Montgomery form, since pointDouble/
// pointAdd add them directly to Montgomery-form products (Montgomery
// form is linear under addition, so the coefficient has to already
// be in that form too -- see ecdsa.go's own comments). Precomputing
// these once here, instead of recomputing a per Verify call as
// before, is a free extra win. gx/gy stay ordinary: scalarMult
// converts its own point argument internally, so nothing else needs
// a Montgomery-form base point.
type curveParamsT struct {
	bytes           int
	p, n, b, gx, gy bignum.IntT
	pCtx, nCtx      bignum.MontCtx
	aMont, bMont    bignum.IntT
}

func buildCurve(bytes int, p, n, b, gx, gy []uint32) *curveParamsT {
	pInt := bignum.FromLimbs(p)
	pCtx := bignum.MustMontCtx(pInt)
	bInt := bignum.FromLimbs(b)
	a := bignum.Sub(pInt, bignum.FromUint64(3)) // every NIST curve here has a == -3 mod p

	return &curveParamsT{
		bytes: bytes,
		p:     pInt,
		n:     bignum.FromLimbs(n),
		b:     bInt,
		gx:    bignum.FromLimbs(gx),
		gy:    bignum.FromLimbs(gy),
		pCtx:  pCtx,
		nCtx:  bignum.MustMontCtx(bignum.FromLimbs(n)),
		aMont: pCtx.ToMont(a),
		bMont: pCtx.ToMont(bInt),
	}
}

var curveP256 = buildCurve(32, p256P, p256N, p256B, p256GX, p256GY)
var curveP384 = buildCurve(48, p384P, p384N, p384B, p384GX, p384GY)

func curveFor(id CurveT) *curveParamsT {
	switch id {
	case P256:
		return curveP256
	case P384:
		return curveP384
	default:
		return nil
	}
}

// PointLen returns the length in bytes of an uncompressed point for curve,
// including the leading 0x04.
func PointLen(curve CurveT) int {
	if curve == P384 {
		return 97
	}
	return 65
}
