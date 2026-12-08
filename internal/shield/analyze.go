package shield

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Sympli250/aismartshield/internal/config"
	"github.com/Sympli250/aismartshield/internal/detect"
)

// kind is the shape of an analysed request.
type kind int

const (
	kindNone       kind = iota
	kindChat            // /chat/completions
	kindCompletion      // /completions
	kindEmbedding       // /embeddings
	kindImage           // /images/generations
)

func kindOf(path string) kind {
	switch {
	case strings.HasSuffix(path, "/chat/completions"):
		return kindChat
	case strings.HasSuffix(path, "/completions"):
		return kindCompletion
	case strings.HasSuffix(path, "/embeddings"):
		return kindEmbedding
	case strings.HasSuffix(path, "/images/generations"):
		return kindImage
	}
	return kindNone
}

const hint = "Les éléments entre crochets suivis d'un numéro, de la forme [CATEGORIE_N], sont des références opaques. " +
	"Recopie-les exactement, sans les modifier, les traduire ni deviner leur valeur."

// slot is one text of the request, with the way to write it back.
type slot struct {
	text string
	set  func(string)
}

// tally counts the detections of one category handled with one action.
type tally struct {
	Type   detect.Type
	Action config.Action
	Count  int
	prints map[string]bool
}

// verdict is the outcome of the analysis of one request.
type verdict struct {
	body    []byte // new body, nil when the request goes through unchanged
	model   string
	user    string // "user" field of the body
	routed  string // sovereign model the request was sent to
	blocked bool
	mapper  *Mapper
	tallies []*tally
}

// analyze applies the policy to a JSON request body.
func (s *Server) analyze(k kind, raw []byte, pol *policy) (*verdict, error) {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("corps JSON illisible : %w", err)
	}
	v := &verdict{}
	v.model, _ = doc["model"].(string)
	v.user, _ = doc["user"].(string)

	slots := collect(k, doc)
	found := make([][]detect.Match, len(slots))
	hit := false
	for i, sl := range slots {
		ms := pol.engine.Scan(sl.text)
		keep := ms[:0]
		for _, m := range ms {
			if m.Score >= s.cfg.MinScore {
				keep = append(keep, m)
			}
		}
		found[i] = keep
		hit = hit || len(keep) > 0
	}
	if !hit {
		return v, nil
	}

	// A route decision changes the target model, hence the zone the other
	// rules apply to.
	zone := s.cfg.ZoneOf(v.model)
	for i := range slots {
		for _, m := range found[i] {
			if pol.rules.Action(m.Type, zone) == config.Route && v.routed == "" {
				v.routed = s.cfg.SovereignModel
			}
		}
	}
	finalZone := zone
	if v.routed != "" {
		finalZone = s.cfg.ZoneOf(v.routed)
	}

	tallies := map[string]*tally{}
	note := func(m detect.Match, a config.Action, value string) {
		key := string(m.Type) + "/" + string(a)
		t := tallies[key]
		if t == nil {
			t = &tally{Type: m.Type, Action: a, prints: map[string]bool{}}
			tallies[key] = t
		}
		t.Count++
		t.prints[s.events.fingerprint(detect.Normalize(m.Type, value))] = true
	}

	changed := false
	for i, sl := range slots {
		if len(found[i]) == 0 {
			continue
		}
		var b strings.Builder
		last := 0
		for _, m := range found[i] {
			value := sl.text[m.Start:m.End]
			a := pol.rules.Action(m.Type, zone)
			if a == config.Route {
				// The request leaves for the sovereign model; the value is
				// then handled as that zone requires.
				note(m, config.Route, value)
				a = pol.rules.Action(m.Type, finalZone)
				if a == config.Route || a == config.Log {
					continue
				}
			} else if v.routed != "" {
				a = pol.rules.Action(m.Type, finalZone)
			}
			if a == config.Pseudonymize && k == kindEmbedding {
				a = config.Log // a token would distort the vector
			}
			note(m, a, value)
			var repl string
			switch a {
			case config.Block:
				v.blocked = true
				continue
			case config.Mask:
				repl = "[" + string(m.Type) + " MASQUÉ]"
			case config.Pseudonymize:
				if v.mapper == nil {
					v.mapper = newMapper()
				}
				repl = v.mapper.Token(m.Type, value)
			default:
				continue
			}
			b.WriteString(sl.text[last:m.Start])
			b.WriteString(repl)
			last = m.End
		}
		if last > 0 {
			b.WriteString(sl.text[last:])
			sl.set(b.String())
			changed = true
		}
	}

	for _, t := range tallies {
		v.tallies = append(v.tallies, t)
	}
	sort.Slice(v.tallies, func(i, j int) bool {
		a, b := v.tallies[i], v.tallies[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Action < b.Action
	})
	if v.blocked {
		v.mapper, v.routed = nil, ""
		return v, nil
	}
	if v.routed != "" {
		doc["model"] = v.routed
		changed = true
	}
	if v.mapper.Len() > 0 && k == kindChat && s.cfg.Hint() {
		addHint(doc)
	}
	if changed {
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(doc); err != nil {
			return nil, err
		}
		v.body = bytes.TrimRight(out.Bytes(), "\n")
	}
	return v, nil
}

// collect lists the texts of a request that go to the model.
func collect(k kind, doc map[string]any) []slot {
	var out []slot
	field := func(m map[string]any, name string) {
		switch val := m[name].(type) {
		case string:
			out = append(out, slot{val, func(s string) { m[name] = s }})
		case []any:
			for i, item := range val {
				if str, ok := item.(string); ok {
					out = append(out, slot{str, func(s string) { val[i] = s }})
				}
			}
		}
	}
	switch k {
	case kindCompletion, kindImage:
		field(doc, "prompt")
	case kindEmbedding:
		field(doc, "input")
	case kindChat:
		msgs, _ := doc["messages"].([]any)
		for _, item := range msgs {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			switch content := msg["content"].(type) {
			case string:
				out = append(out, slot{content, func(s string) { msg["content"] = s }})
			case []any:
				for _, p := range content {
					if part, ok := p.(map[string]any); ok {
						if _, ok := part["text"].(string); ok {
							field(part, "text")
						}
					}
				}
			}
			calls, _ := msg["tool_calls"].([]any)
			for _, c := range calls {
				if call, ok := c.(map[string]any); ok {
					if fn, ok := call["function"].(map[string]any); ok {
						field(fn, "arguments")
					}
				}
			}
			if fn, ok := msg["function_call"].(map[string]any); ok {
				field(fn, "arguments")
			}
		}
	}
	return out
}

// addHint tells the model to copy the tokens unchanged.
func addHint(doc map[string]any) {
	msgs, _ := doc["messages"].([]any)
	if len(msgs) > 0 {
		if first, ok := msgs[0].(map[string]any); ok && first["role"] == "system" {
			if text, ok := first["content"].(string); ok {
				first["content"] = text + "\n\n" + hint
				return
			}
		}
	}
	doc["messages"] = append([]any{map[string]any{"role": "system", "content": hint}}, msgs...)
}
