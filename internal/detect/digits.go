package detect

import (
	"strings"
	"unicode/utf8"
)

// group is one run of consecutive digits inside a number written in groups.
type group struct{ start, end int }

// identifierLabels may be glued to the number they introduce: NIR185057800608491.
var identifierLabels = []string{"nir", "nss", "num", "siret", "siren", "tva", "iban", "cb", "no"}

// gluedLabel reports whether the word that ends at offset i is one of the
// identifier labels.
func gluedLabel(low string, i int) bool {
	a := i
	for a > 0 && isAlpha(low[a-1]) {
		a--
	}
	if a > 0 && (isDigit(low[a-1]) || low[a-1] == '_' || low[a-1] >= utf8.RuneSelf) {
		return false
	}
	w := low[a:i]
	for _, l := range identifierLabels {
		if w == l {
			return true
		}
	}
	return false
}

// trunkZero returns the length of a French trunk prefix "(0)" written after
// the country code, as in "+33 (0)6 12 34 56 78": optional space, "(0)",
// optional space, then a digit. Zero if none.
func trunkZero(s string, j int) int {
	k := j
	if k < len(s) && s[k] == ' ' {
		k++
	}
	if k+3 > len(s) || s[k:k+3] != "(0)" {
		return 0
	}
	k += 3
	if k < len(s) && s[k] == ' ' {
		k++
	}
	if k < len(s) && isDigit(s[k]) {
		return k - j
	}
	return 0
}

// scanDigits finds NIR, card, SIRET, SIREN and phone numbers. It reads each
// number as groups of digits joined by short separators, so that
// "1 85 05 78 006 084 91" and "185057800608491" are the same candidate.
//
// A group glued to a word (CMD2024, A12, 3DS, 9h) is not part of an
// identifier: only that first or last group is dropped, and the other groups
// are still classified. Labels such as NIR or SIRET may be glued to the
// number they introduce.
func scanDigits(s, low string, ms []Match) []Match {
	n := len(s)
	groups := make([]group, 0, 32)
	for i := 0; i < n; {
		if !isDigit(s[i]) {
			i++
			continue
		}
		plus := i > 0 && s[i-1] == '+'
		groups = groups[:0]
		j := i
		for {
			gs := j
			for j < n && isDigit(s[j]) {
				j++
			}
			groups = append(groups, group{gs, j})
			if k := sepLen(s, j); k > 0 && j+k < n && isDigit(s[j+k]) {
				j += k
				continue
			}
			if plus && len(groups) == 1 {
				if k := trunkZero(s, j); k > 0 {
					j += k
					continue
				}
			}
			break
		}
		end := j
		first := 0
		if letterBefore(s, i) && !gluedLabel(low, i) {
			first = 1
		}
		if first == 0 && end < n && (s[end]|0x20 == 'a' || s[end]|0x20 == 'b') {
			if e := corsicanNIR(s, i); e > 0 {
				ms = append(ms, Match{Type: NIR, Start: i, End: e, Score: 0.99})
				i = e
				continue
			}
		}
		last := len(groups)
		if letterAt(s, end) {
			last--
		}
		for g := first; g < last; {
			m, used := classify(s, low, groups[g:last], plus && g == 0, g == 0)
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

// companyWords name a company number. Short words must stand alone (a plural
// s is allowed); the others are prefixes (immatriculation, sociétés).
var companyWords = []struct {
	w      string
	prefix bool
}{
	{"siret", false}, {"siren", false}, {"rcs", false}, {"r.c.s", true}, {"kbis", false}, {"tva", false},
	{"immatricul", true}, {"societe", true}, {"société", true}, {"entreprise", true},
	{"etablissement", true}, {"établissement", true},
}

// companyContext reports whether a word naming a company number stands in
// the same sentence as the span. One 9-digit number in ten passes Luhn by
// chance, so SIREN and SIRET are only reported with such a word.
func companyContext(low string, start, end int) bool {
	a := sentenceStart(low, start)
	b := sentenceEnd(low, end)
	return hasCompanyWord(low[a:start]) || hasCompanyWord(low[end:b])
}

const maxSentence = 240

// sentenceStart returns the start of the sentence that holds offset i, at
// most maxSentence bytes back. A dot ends a sentence only after a word of two
// characters or more and before a space, so "R.C.S. Paris" stays one phrase.
func sentenceStart(low string, i int) int {
	limit := i - maxSentence
	if limit < 0 {
		limit = 0
	}
	for j := i - 1; j > limit; j-- {
		if sentenceBreak(low, j) {
			return j + 1
		}
	}
	return limit
}

func sentenceEnd(low string, i int) int {
	limit := i + maxSentence
	if limit > len(low) {
		limit = len(low)
	}
	for j := i; j < limit; j++ {
		if sentenceBreak(low, j) {
			return j
		}
	}
	return limit
}

func sentenceBreak(low string, j int) bool {
	switch low[j] {
	case '\n', ';', '!', '?':
		return true
	case '.':
		if j+1 < len(low) && low[j+1] != ' ' && low[j+1] != '\n' {
			return false
		}
		return j >= 2 && isAlnum(low[j-1]) && isAlnum(low[j-2])
	}
	return false
}

func hasCompanyWord(t string) bool {
	for _, cw := range companyWords {
		for pos := 0; ; {
			k := strings.Index(t[pos:], cw.w)
			if k < 0 {
				break
			}
			a, b := pos+k, pos+k+len(cw.w)
			pos = b
			if a > 0 && (isAlpha(t[a-1]) || t[a-1] >= utf8.RuneSelf) {
				continue
			}
			if !cw.prefix {
				if b < len(t) && t[b] == 's' {
					b++
				}
				if b < len(t) && (isAlpha(t[b]) || t[b] >= utf8.RuneSelf) {
					continue
				}
			}
			return true
		}
	}
	return false
}
