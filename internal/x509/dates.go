package x509

func digits2(p []byte) (int, bool) {
	if p[0] < '0' || '9' < p[0] || p[1] < '0' || '9' < p[1] {
		return 0, false
	}
	return int(p[0]-'0')*10 + int(p[1]-'0'), true
}

// daysFromCivil returns the number of days from 1970-01-01 to y-m-d,
// proleptic Gregorian.
//
// Howard Hinnant's civil-from-days: exact for the whole range, no
// table, no loop. Ported from zeitlos's x509.c days_from_civil, not
// reimplemented via time.Date, since the point is porting the
// from-scratch conversion the C uses.
func daysFromCivil(y, m, d int) int64 {
	yy := int64(y)
	if m <= 2 {
		yy--
	}
	var era int64
	if 0 <= yy {
		era = yy / 400
	} else {
		era = (yy - 399) / 400
	}
	yoe := yy - era*400
	mm := int64(m)
	dd := int64(d)
	var doyMonth int64
	if 2 < mm {
		doyMonth = mm - 3
	} else {
		doyMonth = mm + 9
	}
	doy := (153*doyMonth+2)/5 + dd - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

// parseTime parses a UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime
// (YYYYMMDDHHMMSSZ) value into seconds since the Unix epoch. Only the
// Z form is accepted; RFC 5280 requires it.
func parseTime(tag byte, v []byte) (int64, bool) {
	p := v
	var year, mon, day, hh, mm, ss int
	var ok bool

	switch tag {
	case TagUTCTime:
		if len(v) != 13 || p[12] != 'Z' {
			return 0, false
		}
		var n int
		n, ok = digits2(p)
		if !ok {
			return 0, false
		}
		// RFC 5280: 00-49 means 2000-2049, 50-99 means 1950-1999.
		if n < 50 {
			year = 2000 + n
		} else {
			year = 1900 + n
		}
		p = p[2:]

	case TagGenTime:
		if len(v) != 15 || p[14] != 'Z' {
			return 0, false
		}
		hi, ok1 := digits2(p)
		lo, ok2 := digits2(p[2:])
		if !ok1 || !ok2 {
			return 0, false
		}
		year = hi*100 + lo
		p = p[4:]

	default:
		return 0, false
	}

	var ok2, ok3, ok4, ok5 bool
	mon, ok = digits2(p)
	if !ok {
		return 0, false
	}
	day, ok2 = digits2(p[2:])
	if !ok2 {
		return 0, false
	}
	hh, ok3 = digits2(p[4:])
	if !ok3 {
		return 0, false
	}
	mm, ok4 = digits2(p[6:])
	if !ok4 {
		return 0, false
	}
	ss, ok5 = digits2(p[8:])
	if !ok5 {
		return 0, false
	}

	if mon < 1 || 12 < mon || day < 1 || 31 < day {
		return 0, false
	}
	if 23 < hh || 59 < mm || 60 < ss {
		return 0, false
	}

	return daysFromCivil(year, mon, day)*86400 +
		int64(hh)*3600 + int64(mm)*60 + int64(ss), true
}
