package detect

import "strings"

// group is one run of consecutive digits inside a number written in groups.
type group struct{ start, end int }

const maxGroups = 24

// scanDigits finds NIR, card, SIRET, SIREN and phone numbers. It reads each
// number as groups of digits joined by single separators, so that
// "1 85 05 78 006 084 91" and "185057800608491" are the same candidate.
func scanDigits(s, low string, ms []Match) []Match {
	n := len(s)
	for i := 0; i < n; {
		if !isDigit(s[i]) {
			i++
			continue
		}
		// A number glued to a word (CMD2024, v2) is not an identifier.
		glued := letterBefore(s, i)
		var groups [maxGroups]group
		ng, j := 0, i
		for {
			gs := j
			for j < n && isDigit(s[j]) {
				j++
			}
			if ng < maxGroups {
				groups[ng] = group{gs, j}
				ng++
			}
			if k := sepLen(s, j); k > 0 && j+k < n && isDigit(s[j+k]) {
				j += k
				continue
			}
			break
		}
		end := j
		if glued {
			i = end
			continue
		}
		if end < n && (s[end]|0x20 == 'a' || s[end]|0x20 == 'b') {
			if e := corsicanNIR(s, i); e > 0 {
				ms = append(ms, Match{Type: NIR, Start: i, End: e, Score: 0.99})
				i = e
				continue
			}
		}
		if letterAt(s, end) {
			i = end
			continue
		}
		plus := i > 0 && s[i-1] == '+'
		for g := 0; g < ng; {
			m, used := classify(s, low, groups[g:ng], plus && g == 0, g == 0)
			if used == 0 {
				g++
				continue
			}
			ms = append(ms, m)
			g += used
		}
		i = end
	}
	return ms
}

// take gathers the digits of the first groups until exactly want digits are
// read. It fails when the count falls inside a group.
func take(s string, gs []group, want int, buf *[20]byte) (used int, ok bool) {
	c := 0
	for k, g := range gs {
		l := g.end - g.start
		if c+l > want {
			return 0, false
		}
		copy(buf[c:], s[g.start:g.end])
		c += l
		if c == want {
			return k + 1, true
		}
	}
	return 0, false
}

// classify names the number that starts at the first group. whole tells that
// this group opens the number. A phone number has no key to check, so it is
// only reported when it is the whole number and stands alone.
func classify(s, low string, gs []group, plus, whole bool) (Match, int) {
	var buf [20]byte
	start := gs[0].start
	first := s[start]

	if plus {
		// International number: + then 8 to 15 digits (E.164).
		total := 0
		for _, g := range gs {
			total += g.end - g.start
		}
		if total >= 8 && total <= 15 {
			return Match{Type: Phone, Start: start - 1, End: gs[len(gs)-1].end, Score: 0.9}, len(gs)
		}
		return Match{}, 0
	}
	if first == '1' || first == '2' {
		if used, ok := take(s, gs, 15, &buf); ok && nirValid(buf[:15]) {
			return Match{Type: NIR, Start: start, End: gs[used-1].end, Score: 0.99}, used
		}
	}
	if first >= '2' && first <= '6' {
		if used, ok := take(s, gs, 16, &buf); ok && luhn(buf[:16]) {
			return Match{Type: Card, Start: start, End: gs[used-1].end, Score: 0.95}, used
		}
	}
	if first == '3' {
		if used, ok := take(s, gs, 15, &buf); ok && (buf[1] == '4' || buf[1] == '7') && luhn(buf[:15]) {
			return Match{Type: Card, Start: start, End: gs[used-1].end, Score: 0.95}, used
		}
	}
	if used, ok := take(s, gs, 14, &buf); ok && siretValid(buf[:14]) {
		e := gs[used-1].end
		if companyContext(low, start, e) {
			return Match{Type: SIRET, Start: start, End: e, Score: 0.95}, used
		}
	}
	if used, ok := take(s, gs, 9, &buf); ok && luhn(buf[:9]) {
		e := gs[used-1].end
		if companyContext(low, start, e) {
			return Match{Type: SIREN, Start: start, End: e, Score: 0.9}, used
		}
	}
	if first == '0' && whole && standsAlone(s, start, gs[len(gs)-1].end) {
		if used, ok := take(s, gs, 10, &buf); ok && used == len(gs) && buf[1] != '0' {
			return Match{Type: Phone, Start: start, End: gs[used-1].end, Score: 0.85}, used
		}
		if used, ok := take(s, gs, 13, &buf); ok && used == len(gs) && string(buf[:4]) == "0033" {
			return Match{Type: Phone, Start: start, End: gs[used-1].end, Score: 0.85}, used
		}
	}
	return Match{}, 0
}

// standsAlone reports whether the span is not part of a reference such as
// SN-0612345678-A.
func standsAlone(s string, start, end int) bool {
	if start > 0 && strings.IndexByte("-_/#", s[start-1]) >= 0 {
		return false
	}
	return end >= len(s) || strings.IndexByte("-_/", s[end]) < 0
}

// luhn checks the Luhn key of a string of ASCII digits.
func luhn(d []byte) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		v := int(d[i] - '0')
		if alt {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
		alt = !alt
	}
	return sum%10 == 0
}

// siretValid checks a 14-digit SIRET. La Poste (SIREN 356000000) does not
// follow Luhn: the sum of its digits is a multiple of 5.
func siretValid(d []byte) bool {
	if luhn(d) {
		return true
	}
	if string(d[:9]) != "356000000" {
		return false
	}
	sum := 0
	for _, c := range d {
		sum += int(c - '0')
	}
	return sum%5 == 0
}

// nirValid checks the 15 digits of a NIR: plausible month and modulo 97 key.
func nirValid(d []byte) bool {
	month := int(d[3]-'0')*10 + int(d[4]-'0')
	if month == 0 || (month > 12 && month < 20) || (month > 42 && month < 50) {
		return false
	}
	return nirKey(d[:13]) == int(d[13]-'0')*10+int(d[14]-'0')
}

func nirKey(d []byte) int {
	r := 0
	for _, c := range d {
		r = (r*10 + int(c-'0')) % 97
	}
	return 97 - r
}

// corsicanNIR reads a NIR whose department is 2A or 2B, starting at i. It
// returns the end offset, or 0. For the key, 2A counts as 19 and 2B as 18.
func corsicanNIR(s string, i int) int {
	var d [15]byte
	c, j, letter := 0, i, false
	for c < 15 && j < len(s) {
		ch := s[j]
		switch {
		case isDigit(ch):
			d[c] = ch
		case c == 6 && d[5] == '2' && (ch|0x20 == 'a' || ch|0x20 == 'b'):
			letter = true
			d[5] = '1'
			if ch|0x20 == 'a' {
				d[6] = '9'
			} else {
				d[6] = '8'
			}
		default:
			return 0
		}
		c++
		j++
		if c < 15 {
			if k := sepLen(s, j); k > 0 {
				j += k
			}
		}
	}
	if c != 15 || !letter || (d[0] != '1' && d[0] != '2') {
		return 0
	}
	if j < len(s) && (isDigit(s[j]) || letterAt(s, j)) {
		return 0
	}
	if !nirValid(d[:]) {
		return 0
	}
	return j
}

var companyWords = []string{"siret", "siren", "rcs", "r.c.s", "kbis", "immatricul", "tva"}

// companyContext reports whether a word naming a company number stands near
// the span. One 9-digit number in ten passes Luhn by chance, so SIREN and
// SIRET are only reported with such a word.
func companyContext(low string, start, end int) bool {
	a := start - 64
	if a < 0 {
		a = 0
	}
	b := end + 24
	if b > len(low) {
		b = len(low)
	}
	before, after := low[a:start], low[end:b]
	for _, w := range companyWords {
		if strings.Contains(before, w) || strings.Contains(after, w) {
			return true
		}
	}
	return false
}
