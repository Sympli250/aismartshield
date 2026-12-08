package shield

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Sympli250/aismartshield/internal/detect"
)

// Mapper holds the tokens of one request. Tokens are numbered in order of
// first appearance, so a conversation resent in full gets the same tokens at
// every turn and nothing has to be kept between requests.
type Mapper struct {
	tokens map[string]string // category + normalised value -> token
	values map[string]string // token -> original value
	escape map[string]string // token -> original value, JSON-escaped
	counts map[detect.Type]int
	maxLen int
}

func newMapper() *Mapper {
	return &Mapper{
		tokens: map[string]string{},
		values: map[string]string{},
		escape: map[string]string{},
		counts: map[detect.Type]int{},
	}
}

// Len returns the number of distinct values replaced.
func (m *Mapper) Len() int {
	if m == nil {
		return 0
	}
	return len(m.values)
}

// Token returns the token standing for a value, creating it if needed.
func (m *Mapper) Token(t detect.Type, value string) string {
	key := string(t) + "\x00" + detect.Normalize(t, value)
	if tok, ok := m.tokens[key]; ok {
		return tok
	}
	m.counts[t]++
	tok := "[" + string(t) + "_" + strconv.Itoa(m.counts[t]) + "]"
	m.tokens[key] = tok
	m.values[tok] = value
	esc, _ := json.Marshal(value)
	m.escape[tok] = string(esc[1 : len(esc)-1])
	if len(tok) > m.maxLen {
		m.maxLen = len(tok)
	}
	return tok
}

// Restore puts the original values back in a plain text.
func (m *Mapper) Restore(s string) string { return m.replace(s, m.values) }

// RestoreJSON puts the original values back in a JSON document.
func (m *Mapper) RestoreJSON(s string) string { return m.replace(s, m.escape) }

func (m *Mapper) replace(s string, table map[string]string) string {
	i := strings.IndexByte(s, '[')
	if i < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 32)
	last := 0
	for i >= 0 {
		end := i + m.maxLen
		if end > len(s) {
			end = len(s)
		}
		if j := strings.IndexByte(s[i:end], ']'); j > 0 {
			if v, ok := table[s[i:i+j+1]]; ok {
				b.WriteString(s[last:i])
				b.WriteString(v)
				last = i + j + 1
				i = last - 1
			}
		}
		k := strings.IndexByte(s[i+1:], '[')
		if k < 0 {
			break
		}
		i += 1 + k
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// streamRestorer restores tokens in a text that arrives in pieces. It holds
// back the end of a piece only while it may be the start of a token.
type streamRestorer struct {
	m       *Mapper
	pending string
}

func (r *streamRestorer) Feed(chunk string) string {
	t := r.pending + chunk
	cut := len(t)
	if p := strings.LastIndexByte(t, '['); p >= 0 && len(t)-p < r.m.maxLen && tokenStart(t[p+1:]) {
		cut = p
	}
	r.pending = t[cut:]
	return r.m.Restore(t[:cut])
}

// Flush returns what is still held back.
func (r *streamRestorer) Flush() string {
	p := r.pending
	r.pending = ""
	return p
}

// tokenStart reports whether s can be the inside of an unfinished token.
func tokenStart(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '_' {
			return false
		}
	}
	return true
}
