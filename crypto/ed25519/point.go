package ed25519

// Point (group element, geT) on the twisted Edwards curve, in extended
// projective coordinates: x = X/Z, y = Y/Z, T = XY/Z. ge_cached and
// ge_precomp are Monocypher's auxiliary forms used by point addition;
// see monocypher.c's comment above its own "ge"/"ge_cached"/"ge_precomp"
// for the Yp/Ym/T2 naming (Yp = Y+X, Ym = Y-X, T2 = T*D2).
type geT struct {
	X, Y, Z, T feT
}

type geCachedT struct {
	Yp, Ym, Z, T2 feT
}

type gePrecompT struct {
	Yp, Ym, T2 feT
}

// Curve constant d and 2*d, in the same radix-2^25.5 representation as
// Monocypher's monocypher.c.
var edD = feT{
	-10913610, 13857413, -15372611, 6949391, 114729,
	-8787816, -6275908, -3247719, -18696448, -12055116,
}

var edD2 = feT{
	-21827239, -5839606, -30745221, 13898782, 229458,
	15978800, -12551817, -6495438, 29715968, 9444199,
}

func geZero(p *geT) {
	feZero(&p.X)
	feOne(&p.Y)
	feOne(&p.Z)
	feZero(&p.T)
}

func geToBytes(s []byte, h *geT) {
	var recip, x, y feT
	feInvert(&recip, &h.Z)
	feMul(&x, &h.X, &recip)
	feMul(&y, &h.Y, &recip)
	feToBytes(s, &y)
	s[31] ^= byte(feIsOdd(&x)) << 7
}

// geFromBytesNegVartime decodes h = -s, where s is a point encoded in 32
// bytes (compressed y plus the sign of x). Variable time: inputs must not
// be secret (this is only ever used to check signatures), exactly as
// Monocypher's ge_frombytes_neg_vartime documents.
func geFromBytesNegVartime(h *geT, s []byte) bool {
	feFromBytes(&h.Y, s)
	feOne(&h.Z)
	feSq(&h.T, &h.Y)        // t =   y^2
	feMul(&h.X, &h.T, &edD) // x = d*y^2
	feSub(&h.T, &h.T, &h.Z) // t =   y^2 - 1
	feAdd(&h.X, &h.X, &h.Z) // x = d*y^2 + 1
	feMul(&h.X, &h.T, &h.X) // x = (y^2-1)*(d*y^2+1)
	if !invSqrt(&h.X, &h.X) {
		return false // not on the curve
	}
	feMul(&h.X, &h.T, &h.X) // x = sqrt((y^2-1)/(d*y^2+1))
	if feIsOdd(&h.X) == int(s[31]>>7) {
		feNeg(&h.X, &h.X)
	}
	feMul(&h.T, &h.X, &h.Y)
	return true
}

func geCache(c *geCachedT, p *geT) {
	feAdd(&c.Yp, &p.Y, &p.X)
	feSub(&c.Ym, &p.Y, &p.X)
	feCopy(&c.Z, &p.Z)
	feMul(&c.T2, &p.T, &edD2)
}

// geAdd and the rest of this file's point operations do not wipe
// intermediate buffers: inputs must not be secret, matching Monocypher's
// own comment ("use only to check signatures").
func geAdd(s, p *geT, q *geCachedT) {
	var a, b feT
	feAdd(&a, &p.Y, &p.X)
	feSub(&b, &p.Y, &p.X)
	feMul(&a, &a, &q.Yp)
	feMul(&b, &b, &q.Ym)
	feAdd(&s.Y, &a, &b)
	feSub(&s.X, &a, &b)

	feAdd(&s.Z, &p.Z, &p.Z)
	feMul(&s.Z, &s.Z, &q.Z)
	feMul(&s.T, &p.T, &q.T2)
	feAdd(&a, &s.Z, &s.T)
	feSub(&b, &s.Z, &s.T)

	feMul(&s.T, &s.X, &s.Y)
	feMul(&s.X, &s.X, &b)
	feMul(&s.Y, &s.Y, &a)
	feMul(&s.Z, &a, &b)
}

func geSub(s, p *geT, q *geCachedT) {
	var neg geCachedT
	feCopy(&neg.Ym, &q.Yp)
	feCopy(&neg.Yp, &q.Ym)
	feCopy(&neg.Z, &q.Z)
	feNeg(&neg.T2, &q.T2)
	geAdd(s, p, &neg)
}

func geMadd(s, p *geT, q *gePrecompT) {
	var a, b feT
	feAdd(&a, &p.Y, &p.X)
	feSub(&b, &p.Y, &p.X)
	feMul(&a, &a, &q.Yp)
	feMul(&b, &b, &q.Ym)
	feAdd(&s.Y, &a, &b)
	feSub(&s.X, &a, &b)

	feAdd(&s.Z, &p.Z, &p.Z)
	feMul(&s.T, &p.T, &q.T2)
	feAdd(&a, &s.Z, &s.T)
	feSub(&b, &s.Z, &s.T)

	feMul(&s.T, &s.X, &s.Y)
	feMul(&s.X, &s.X, &b)
	feMul(&s.Y, &s.Y, &a)
	feMul(&s.Z, &a, &b)
}

func geMsub(s, p *geT, q *gePrecompT) {
	neg := gePrecompT{Yp: q.Ym, Ym: q.Yp}
	feNeg(&neg.T2, &q.T2)
	geMadd(s, p, &neg)
}

// geDouble computes s = 2*p.
func geDouble(s, p *geT) {
	var qX, qY, qZ, qT feT
	feSq(&qX, &p.X)
	feSq(&qY, &p.Y)
	feSq(&qZ, &p.Z)
	feMulSmall(&qZ, &qZ, 2)
	feAdd(&qT, &p.X, &p.Y)
	var sT feT
	feSq(&sT, &qT)
	feAdd(&qT, &qY, &qX)
	feSub(&qY, &qY, &qX)
	feSub(&qX, &sT, &qT)
	feSub(&qZ, &qZ, &qY)

	feMul(&s.X, &qX, &qZ)
	feMul(&s.Y, &qT, &qY)
	feMul(&s.Z, &qY, &qZ)
	feMul(&s.T, &qX, &qT)
}

// b_window: 5-bit signed window over the base point B, in cached
// (Niels, Z=1) format, transcribed verbatim from monocypher.c.
var bWindow = [8]gePrecompT{
	{Yp: feT{25967493, -14356035, 29566456, 3660896, -12694345,
		4014787, 27544626, -11754271, -6079156, 2047605},
		Ym: feT{-12545711, 934262, -2722910, 3049990, -727428,
			9406986, 12720692, 5043384, 19500929, -15469378},
		T2: feT{-8738181, 4489570, 9688441, -14785194, 10184609,
			-12363380, 29287919, 11864899, -24514362, -4438546}},
	{Yp: feT{15636291, -9688557, 24204773, -7912398, 616977,
		-16685262, 27787600, -14772189, 28944400, -1550024},
		Ym: feT{16568933, 4717097, -11556148, -1102322, 15682896,
			-11807043, 16354577, -11775962, 7689662, 11199574},
		T2: feT{30464156, -5976125, -11779434, -15670865, 23220365,
			15915852, 7512774, 10017326, -17749093, -9920357}},
	{Yp: feT{10861363, 11473154, 27284546, 1981175, -30064349,
		12577861, 32867885, 14515107, -15438304, 10819380},
		Ym: feT{4708026, 6336745, 20377586, 9066809, -11272109,
			6594696, -25653668, 12483688, -12668491, 5581306},
		T2: feT{19563160, 16186464, -29386857, 4097519, 10237984,
			-4348115, 28542350, 13850243, -23678021, -15815942}},
	{Yp: feT{5153746, 9909285, 1723747, -2777874, 30523605,
		5516873, 19480852, 5230134, -23952439, -15175766},
		Ym: feT{-30269007, -3463509, 7665486, 10083793, 28475525,
			1649722, 20654025, 16520125, 30598449, 7715701},
		T2: feT{28881845, 14381568, 9657904, 3680757, -20181635,
			7843316, -31400660, 1370708, 29794553, -1409300}},
	{Yp: feT{-22518993, -6692182, 14201702, -8745502, -23510406,
		8844726, 18474211, -1361450, -13062696, 13821877},
		Ym: feT{-6455177, -7839871, 3374702, -4740862, -27098617,
			-10571707, 31655028, -7212327, 18853322, -14220951},
		T2: feT{4566830, -12963868, -28974889, -12240689, -7602672,
			-2830569, -8514358, -10431137, 2207753, -3209784}},
	{Yp: feT{-25154831, -4185821, 29681144, 7868801, -6854661,
		-9423865, -12437364, -663000, -31111463, -16132436},
		Ym: feT{25576264, -2703214, 7349804, -11814844, 16472782,
			9300885, 3844789, 15725684, 171356, 6466918},
		T2: feT{23103977, 13316479, 9739013, -16149481, 817875,
			-15038942, 8965339, -14088058, -30714912, 16193877}},
	{Yp: feT{-33521811, 3180713, -2394130, 14003687, -16903474,
		-16270840, 17238398, 4729455, -18074513, 9256800},
		Ym: feT{-25182317, -4174131, 32336398, 5036987, -21236817,
			11360617, 22616405, 9761698, -19827198, 630305},
		T2: feT{-13720693, 2639453, -24237460, -7406481, 9494427,
			-5774029, -6554551, -15960994, -2449256, -14291300}},
	{Yp: feT{-3151181, -5046075, 9282714, 6866145, -31907062,
		-863023, -18940575, 15033784, 25105118, -7894876},
		Ym: feT{-24326370, 15950226, -31801215, -14592823, -11662737,
			-5090925, 1573892, -2625887, 2198790, -15804619},
		T2: feT{-3099351, 10324967, -2241613, 7453183, -5446979,
			-2735503, -13812022, -16236442, -32461234, -12290683}},
}
