// Package detect finds sensitive values in a text: French identifiers,
// banking data, contact details, technical secrets and dictionary terms.
//
// Every detector is a hand-written scanner over the bytes of the text. No
// regular expression runs on the hot path, and digits separated by spaces,
// dots or dashes are read in place, so no normalised copy is needed.
package detect

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Type is a category of sensitive value. Policies are keyed by Type.
type Type string

const (
	NIR    Type = "NIR"            // numéro de sécurité sociale
	Card   Type = "CARTE_BANCAIRE" // numéro de carte bancaire
	IBAN   Type = "IBAN"
	SIREN  Type = "SIREN"
	SIRET  Type = "SIRET"
	TVA    Type = "TVA" // TVA intracommunautaire française
	Email  Type = "EMAIL"
	Phone  Type = "TELEPHONE"
	Secret Type = "SECRET"       // clé d'API, jeton, clé privée, mot de passe
	Dict   Type = "DICTIONNAIRE" // terme défini par l'organisation
)

// Types lists every category, in a stable order.
var Types = []Type{NIR, Card, IBAN, SIREN, SIRET, TVA, Email, Phone, Secret, Dict}

// Known reports whether name is a category.
func Known(name string) bool {
	for _, t := range Types {
		if string(t) == name {
			return true
		}
	}
	return false
}

// Match is one detected value: text[Start:End].
type Match struct {
	Type  Type
	Sub   string // detail for Secret: CLE_API, JWT, CLE_PRIVEE, MOT_DE_PASSE
	Start int
	End   int
	Score float64
}

// Engine scans texts. It is safe for concurrent use.
type Engine struct {
	terms []string // dictionary terms, ASCII-lowercased
}

// New builds an engine with the given dictionary terms. Terms are matched
// without regard to ASCII case.
func New(dictionary []string) *Engine {
	e := &Engine{}
	for _, t := range dictionary {
		t = strings.TrimSpace(t)
		if t != "" {
			e.terms = append(e.terms, asciiLower(t))
		}
	}
	return e
}

// Scan returns the sensitive values of s, sorted by position, without overlap.
// Overlaps are settled by the detectors' own priority.
func (e *Engine) Scan(s string) []Match {
	return resolve(e.ScanAll(s))
}

// ScanAll returns every candidate of s, overlapping ones included, so that
// the caller can settle overlaps with Resolve and its own ranking.
func (e *Engine) ScanAll(s string) []Match {
	if len(s) < 6 {
		return nil
	}
	low := asciiLower(s)
	var ms []Match
	ms = scanSecrets(s, low, ms)
	ms = scanAlpha(s, ms)
	ms = scanDigits(s, low, ms)
	ms = scanEmails(s, ms)
	for _, t := range e.terms {
		for pos := 0; ; {
			i := strings.Index(low[pos:], t)
			if i < 0 {
				break
			}
			ms = append(ms, Match{Type: Dict, Start: pos + i, End: pos + i + len(t), Score: 1})
			pos += i + len(t)
		}
	}
	return ms
}

// priority decides which match survives when two overlap.
func priority(t Type) int {
	switch t {
	case Secret:
		return 4
	case NIR, Card, IBAN, SIRET, SIREN, TVA:
		return 3
	case Email, Phone:
		return 2
	}
	return 1
}

func resolve(ms []Match) []Match { return Resolve(ms, nil) }

// Resolve sorts matches by position and removes overlaps. When two matches
// overlap, the one whose type ranks higher wins; rank may be nil, and ties
// fall back on the detectors' priority. A higher-ranked match that starts
// inside a kept one replaces it, so a strict category is never swallowed by
// a lax one.
func Resolve(ms []Match, rank func(Type) int) []Match {
	if len(ms) < 2 {
		return ms
	}
	score := func(t Type) int {
		r := 0
		if rank != nil {
			r = rank(t)
		}
		return r*10 + priority(t)
	}
	sort.Slice(ms, func(i, j int) bool {
		a, b := ms[i], ms[j]
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		if pa, pb := score(a.Type), score(b.Type); pa != pb {
			return pa > pb
		}
		return a.End > b.End
	})
	out := ms[:1]
	for _, m := range ms[1:] {
		last := &out[len(out)-1]
		if m.Start >= last.End {
			out = append(out, m)
			continue
		}
		// A number read inside a longer identifier whose key was checked
		// (sixteen digits of an IBAN that happen to pass Luhn) is not a
		// second identifier, however strict its category.
		if m.End <= last.End && priority(m.Type) == 3 && priority(last.Type) == 3 {
			continue
		}
		if score(m.Type) > score(last.Type) {
			*last = m
		}
	}
	return out
}

// asciiLower lowercases ASCII letters only, so byte offsets stay the same.
// It returns s itself when there is nothing to change.
func asciiLower(s string) string {
	i := 0
	for ; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			break
		}
	}
	if i == len(s) {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if c := b[i]; c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// letterBefore reports whether the character that ends at offset i is a
// letter, a digit or an underscore.
func letterBefore(s string, i int) bool {
	if i <= 0 {
		return false
	}
	c := s[i-1]
	if c < utf8.RuneSelf {
		return isAlnum(c) || c == '_'
	}
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return unicode.IsLetter(r)
}

// letterAt reports whether the character that starts at offset i is a letter
// or an underscore.
func letterAt(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	c := s[i]
	if c < utf8.RuneSelf {
		return isAlpha(c) || c == '_'
	}
	r, _ := utf8.DecodeRuneInString(s[i:])
	return unicode.IsLetter(r)
}

// sepLen returns the byte length of a digit separator at offset i: one or
// two spaces or tabs (copies from a spreadsheet or a PDF), a dot, a dash, a
// no-break space or a narrow no-break space. Zero if none.
func sepLen(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	switch s[i] {
	case ' ', '\t':
		if i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t') {
			return 2
		}
		return 1
	case '.', '-':
		return 1
	case 0xC2:
		if i+1 < len(s) && s[i+1] == 0xA0 {
			return 2
		}
	case 0xE2:
		if i+2 < len(s) && s[i+1] == 0x80 && s[i+2] == 0xAF {
			return 3
		}
	}
	return 0
}

// Normalize returns the comparison form of a detected value: digits and
// letters only, uppercased, for structured identifiers; lowercased for
// e-mail addresses; unchanged otherwise.
func Normalize(t Type, v string) string {
	switch t {
	case NIR, Card, IBAN, SIREN, SIRET, TVA, Phone:
		b := make([]byte, 0, len(v))
		for i := 0; i < len(v); i++ {
			c := v[i]
			switch {
			case isDigit(c), c == '+':
				b = append(b, c)
			case isAlpha(c):
				b = append(b, c&^0x20)
			}
		}
		return string(b)
	case Email:
		return asciiLower(v)
	}
	return v
}
