package detect

import (
	"math"
	"strings"
)

// keyPrefix describes a provider key format: a fixed prefix then a token.
type keyPrefix struct {
	prefix string
	min    int  // minimum token length after the prefix
	exact  bool // the token is exactly min uppercase letters or digits
	random bool // the token must look random (a digit and enough entropy)
}

var keyPrefixes = []keyPrefix{
	{prefix: "sk-", min: 20, random: true},
	{prefix: "sk_live_", min: 20, random: true},
	{prefix: "rk_live_", min: 20, random: true},
	{prefix: "ghp_", min: 30, random: true},
	{prefix: "gho_", min: 30, random: true},
	{prefix: "ghu_", min: 30, random: true},
	{prefix: "ghs_", min: 30, random: true},
	{prefix: "ghr_", min: 30, random: true},
	{prefix: "github_pat_", min: 30, random: true},
	{prefix: "glpat-", min: 20, random: true},
	{prefix: "hf_", min: 30, random: true},
	{prefix: "npm_", min: 30, random: true},
	{prefix: "xoxb-", min: 20, random: true},
	{prefix: "xoxp-", min: 20, random: true},
	{prefix: "xoxa-", min: 20, random: true},
	{prefix: "xoxs-", min: 20, random: true},
	{prefix: "AIza", min: 35, random: true},
	{prefix: "AKIA", min: 16, exact: true},
	{prefix: "ASIA", min: 16, exact: true},
}

var secretWords = []string{
	"password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
	"api-key", "access_key", "mot de passe", "motdepasse", "mdp",
}

func isTokenChar(c byte) bool { return isAlnum(c) || c == '_' || c == '-' }

func scanSecrets(s, low string, ms []Match) []Match {
	ms = scanKeys(s, ms)
	ms = scanJWT(s, ms)
	ms = scanPEM(s, ms)
	ms = scanURLPasswords(s, ms)
	ms = scanAssignments(s, low, ms)
	return ms
}

func scanKeys(s string, ms []Match) []Match {
	for _, kp := range keyPrefixes {
		for pos := 0; ; {
			k := strings.Index(s[pos:], kp.prefix)
			if k < 0 {
				break
			}
			a := pos + k
			b := a + len(kp.prefix)
			pos = b
			if a > 0 && isAlnum(s[a-1]) {
				continue
			}
			e := b
			if kp.exact {
				for e < len(s) && e-b < kp.min && (isDigit(s[e]) || (s[e] >= 'A' && s[e] <= 'Z')) {
					e++
				}
				if e-b != kp.min || (e < len(s) && isAlnum(s[e])) {
					continue
				}
			} else {
				for e < len(s) && isTokenChar(s[e]) {
					e++
				}
				if e-b < kp.min || (kp.random && !looksRandom(s[b:e])) {
					continue
				}
			}
			ms = append(ms, Match{Type: Secret, Sub: "CLE_API", Start: a, End: e, Score: 0.95})
			pos = e
		}
	}
	return ms
}

// scanJWT finds three base64url segments joined by dots, the first two
// starting with "eyJ" (an encoded JSON object).
func scanJWT(s string, ms []Match) []Match {
	for pos := 0; ; {
		k := strings.Index(s[pos:], "eyJ")
		if k < 0 {
			break
		}
		a := pos + k
		pos = a + 3
		if a > 0 && isTokenChar(s[a-1]) {
			continue
		}
		e, ok := a, true
		for seg := 0; seg < 3 && ok; seg++ {
			b := e
			for e < len(s) && isTokenChar(s[e]) {
				e++
			}
			if e-b < 8 || (seg == 1 && !strings.HasPrefix(s[b:], "eyJ")) {
				ok = false
			}
			if seg < 2 {
				if e < len(s) && s[e] == '.' {
					e++
				} else {
					ok = false
				}
			}
		}
		if ok {
			ms = append(ms, Match{Type: Secret, Sub: "JWT", Start: a, End: e, Score: 0.95})
			pos = e
		}
	}
	return ms
}

// scanPEM finds private key blocks, from the BEGIN line to the END line, or
// to the end of the text when the block is cut.
func scanPEM(s string, ms []Match) []Match {
	const begin = "-----BEGIN "
	for pos := 0; ; {
		k := strings.Index(s[pos:], begin)
		if k < 0 {
			break
		}
		a := pos + k
		pos = a + len(begin)
		hdr := s[pos:min(len(s), pos+40)]
		c := strings.Index(hdr, "-----")
		if c < 0 || !strings.HasSuffix(hdr[:c], "PRIVATE KEY") {
			continue
		}
		e := len(s)
		if z := strings.Index(s[pos:], "-----END "); z >= 0 {
			tail := pos + z + len("-----END ")
			if t := strings.Index(s[tail:], "-----"); t >= 0 && t < 40 {
				e = tail + t + 5
			}
		}
		ms = append(ms, Match{Type: Secret, Sub: "CLE_PRIVEE", Start: a, End: e, Score: 0.99})
		pos = e
		if pos >= len(s) {
			break
		}
	}
	return ms
}

// scanURLPasswords finds the password of scheme://user:password@host.
func scanURLPasswords(s string, ms []Match) []Match {
	for pos := 0; ; {
		k := strings.Index(s[pos:], "://")
		if k < 0 {
			break
		}
		b := pos + k + 3
		pos = b
		// The password ends at the LAST '@' of the authority: it may hold
		// '@' itself (postgres://admin:P@ss@db).
		colon, at := -1, -1
		for e := b; e < len(s) && e-b < 256; e++ {
			c := s[e]
			if c == ':' && colon < 0 {
				colon = e
				continue
			}
			if c == '@' {
				at = e
				continue
			}
			if c == '/' || c == ' ' || c == '\n' || c == '\t' || c == '"' || c == '\'' || c == '<' || c == '>' {
				break
			}
		}
		if colon > b && at > colon+3 {
			ms = append(ms, Match{Type: Secret, Sub: "MOT_DE_PASSE", Start: colon + 1, End: at, Score: 0.9})
			pos = at
		}
	}
	return ms
}

// scanAssignments finds values given to a name such as password or token:
// password=..., "api_key": "...", mot de passe : ...
func scanAssignments(s, low string, ms []Match) []Match {
	for _, w := range secretWords {
		for pos := 0; ; {
			k := strings.Index(low[pos:], w)
			if k < 0 {
				break
			}
			j := pos + k + len(w)
			pos = j
			if j < len(s) && (s[j] == '"' || s[j] == '\'') {
				j++
			}
			for j < len(s) && s[j] == ' ' {
				j++
			}
			if j >= len(s) || (s[j] != ':' && s[j] != '=') {
				continue
			}
			j++
			for j < len(s) && s[j] == ' ' {
				j++
			}
			if j >= len(s) {
				break
			}
			var a, e int
			if q := s[j]; q == '"' || q == '\'' {
				a = j + 1
				e = a
				for e < len(s) && s[e] != q && s[e] != '\n' && e-a <= 200 {
					e++
				}
				if e >= len(s) || s[e] != q || !quotedSecret(s[a:e]) {
					continue
				}
			} else {
				a, e = j, j
				for e < len(s) && e-a <= 200 && !strings.ContainsRune(" \t\r\n,;\"'&", rune(s[e])) {
					e++
				}
				if !bareSecret(s[a:e]) {
					continue
				}
			}
			ms = append(ms, Match{Type: Secret, Sub: "MOT_DE_PASSE", Start: a, End: e, Score: 0.8})
			pos = e
		}
	}
	return ms
}

// quotedSecret accepts a quoted value unless it is a placeholder or a phrase.
func quotedSecret(v string) bool {
	if len(v) < 6 || len(v) > 200 {
		return false
	}
	return !strings.ContainsAny(v, " <>{}$[")
}

// bareSecret accepts an unquoted value only when it looks like a credential:
// long enough, with a digit and a letter, and no code punctuation.
func bareSecret(v string) bool {
	if len(v) < 8 || len(v) > 200 || strings.ContainsAny(v, "()[]{}<>$") {
		return false
	}
	digit, letter := false, false
	for i := 0; i < len(v); i++ {
		digit = digit || isDigit(v[i])
		letter = letter || isAlpha(v[i])
	}
	return digit && letter
}

// looksRandom reports whether a token holds a digit and enough Shannon
// entropy to be a generated key, not a name made of words.
func looksRandom(v string) bool {
	var freq [256]int
	digit := false
	for i := 0; i < len(v); i++ {
		freq[v[i]]++
		digit = digit || isDigit(v[i])
	}
	if !digit {
		return false
	}
	h, n := 0.0, float64(len(v))
	for _, f := range freq {
		if f > 0 {
			p := float64(f) / n
			h -= p * math.Log2(p)
		}
	}
	return h >= 3.0
}
