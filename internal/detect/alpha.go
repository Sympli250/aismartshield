package detect

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// ibanLen gives the IBAN length of each supported country.
var ibanLen = map[string]int{
	"AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24,
	"DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22,
	"GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27, "LI": 21,
	"LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15,
	"PL": 28, "PT": 25, "RO": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
	"TN": 24, "TR": 26,
}

// scanAlpha finds IBAN and French VAT numbers: both start with two letters
// followed by two digits.
func scanAlpha(s string, ms []Match) []Match {
	n := len(s)
	for i := 0; i+12 < n; i++ {
		if !isAlpha(s[i]) {
			continue
		}
		if !isAlpha(s[i+1]) || letterBefore(s, i) {
			continue
		}
		cc := string([]byte{s[i] &^ 0x20, s[i+1] &^ 0x20})
		if !isDigit(s[i+2]) || !isDigit(s[i+3]) {
			// "FR 44 732 829 320": a space may follow the country code.
			if cc == "FR" && s[i+2] == ' ' && isDigit(s[i+3]) {
				if e := readTVA(s, i); e > 0 {
					ms = append(ms, Match{Type: TVA, Start: i, End: e, Score: 0.95})
					i = e - 1
				}
			}
			continue
		}
		if want, ok := ibanLen[cc]; ok {
			if e := readIBAN(s, i, want); e > 0 {
				ms = append(ms, Match{Type: IBAN, Start: i, End: e, Score: 0.99})
				i = e - 1
				continue
			}
		}
		if cc == "FR" {
			if e := readTVA(s, i); e > 0 {
				ms = append(ms, Match{Type: TVA, Start: i, End: e, Score: 0.95})
				i = e - 1
			}
		}
	}
	return ms
}

// readIBAN reads want letters or digits from i, single spaces allowed
// between them, and checks the modulo 97 key. It returns the end offset or 0.
func readIBAN(s string, i, want int) int {
	var buf [34]byte
	c, j := 0, i
	for c < want && j < len(s) {
		ch := s[j]
		if !isAlnum(ch) {
			return 0
		}
		if isAlpha(ch) {
			ch &^= 0x20
		}
		buf[c] = ch
		c++
		j++
		if c < want {
			if j < len(s) && s[j] == ' ' {
				j++
			} else if j+1 < len(s) && s[j] == 0xC2 && s[j+1] == 0xA0 {
				j += 2
			}
		}
	}
	if c != want || (j < len(s) && (isDigit(s[j]) || letterAt(s, j))) {
		return 0
	}
	// Move the four leading characters to the end, letters count as 10..35.
	r := 0
	add := func(ch byte) {
		if isDigit(ch) {
			r = (r*10 + int(ch-'0')) % 97
		} else {
			r = (r*100 + int(ch-'A') + 10) % 97
		}
	}
	for _, ch := range buf[4:want] {
		add(ch)
	}
	for _, ch := range buf[:4] {
		add(ch)
	}
	if r != 1 {
		return 0
	}
	return j
}

// readTVA reads a French VAT number at i: FR, a two-digit key, the SIREN.
func readTVA(s string, i int) int {
	var d [11]byte
	c, j := 0, i+2
	for c < 11 && j < len(s) {
		if s[j] == ' ' && j > i+1 && j+1 < len(s) && isDigit(s[j+1]) {
			j++
		}
		if !isDigit(s[j]) {
			return 0
		}
		d[c] = s[j]
		c++
		j++
	}
	if c != 11 || (j < len(s) && (isDigit(s[j]) || letterAt(s, j))) {
		return 0
	}
	siren := 0
	for _, ch := range d[2:] {
		siren = (siren*10 + int(ch-'0')) % 97
	}
	if (12+3*siren)%97 != int(d[0]-'0')*10+int(d[1]-'0') {
		return 0
	}
	return j
}

func isLocalChar(c byte) bool {
	return isAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

// scanEmails finds e-mail addresses around each '@'.
func scanEmails(s string, ms []Match) []Match {
	for pos := 0; pos < len(s); {
		k := strings.IndexByte(s[pos:], '@')
		if k < 0 {
			break
		}
		at := pos + k
		pos = at + 1
		a := at
		for a > 0 {
			if isLocalChar(s[a-1]) {
				a--
				continue
			}
			// accented letters: rené.dupont@exemple.fr
			if r, size := utf8.DecodeLastRuneInString(s[:a]); r != utf8.RuneError && size > 1 && unicode.IsLetter(r) {
				a -= size
				continue
			}
			break
		}
		for a < at && (s[a] == '.' || s[a] == '-') {
			a++
		}
		if a == at {
			continue
		}
		b, lastDot := at+1, -1
		for b < len(s) && (isAlnum(s[b]) || s[b] == '-' || s[b] == '.') {
			if s[b] == '.' {
				if s[b-1] == '.' || s[b-1] == '@' {
					break
				}
				lastDot = b
			}
			b++
		}
		for b > at+1 && (s[b-1] == '.' || s[b-1] == '-') {
			b--
		}
		lastDot = at + 1 + strings.LastIndexByte(s[at+1:b], '.')
		if lastDot <= at+1 || lastDot >= b-2 {
			continue
		}
		tld := true
		for _, c := range []byte(s[lastDot+1 : b]) {
			if !isAlpha(c) {
				tld = false
				break
			}
		}
		if !tld {
			continue
		}
		ms = append(ms, Match{Type: Email, Start: a, End: b, Score: 0.99})
		pos = b
	}
	return ms
}
