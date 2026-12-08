package shield

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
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
	kindImage           // /images/generations (edits and variations are multipart)
	kindResponses       // /responses (OpenAI Responses API)
	kindMessages        // /messages (Anthropic Messages API)
)

// cleanPath normalises a request path before it is matched: escaped
// characters are decoded, repeated and trailing slashes are dropped, and
// dot segments are resolved. "/v1/chat/completions/" and
// "/v1//chat/completions%2F" are the same route as "/v1/chat/completions".
func cleanPath(p string) string {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	return path.Clean("/" + strings.TrimLeft(p, "/"))
}

// kindOf names the model route of a path. Every other route is kindNone; its
// JSON bodies are still analysed, as generic documents.
func kindOf(p string) kind {
	p = strings.ToLower(cleanPath(p))
	switch {
	case strings.HasSuffix(p, "/chat/completions"):
		return kindChat
	case strings.HasSuffix(p, "/completions"):
		return kindCompletion
	case strings.HasSuffix(p, "/embeddings"):
		return kindEmbedding
	case strings.HasSuffix(p, "/images/generations"):
		return kindImage
	case strings.HasSuffix(p, "/responses"):
		return kindResponses
	case strings.HasSuffix(p, "/messages"):
		return kindMessages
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
	stream  bool
	routed  string // sovereign model the request was sent to
	blocked bool
	mapper  *Mapper
	tallies []*tally
}

// analyze applies the policy to a JSON request body.
//
// Semantics of the actions, in order:
//   - each detection gets the action of its category in the zone of the
//     requested model;
//   - if any detection asks for route, the request goes to the sovereign
//     model; every detection then gets the STRICTER of its action in the
//     original zone and in the sovereign zone, so a route never relaxes
//     another rule;
//   - route is refused (block) on embeddings and images, whose target cannot
//     be swapped for a chat model;
//   - each detection is counted once, under the action finally applied
//     (route when the value goes to the sovereign model unchanged).
func (s *Server) analyze(k kind, raw []byte, pol *policy) (*verdict, error) {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w : %v", errNotJSON, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w : plusieurs documents", errNotJSON)
	}
	v := &verdict{}
	obj, _ := doc.(map[string]any)
	if obj != nil {
		v.model, _ = obj["model"].(string)
		v.user, _ = obj["user"].(string)
		v.stream, _ = obj["stream"].(bool)
	}

	zone := s.cfg.ZoneOf(v.model)
	// Overlapping detections are settled by the strictness of their action
	// in this zone, then by the detector's own priority: a protected term
	// inside an e-mail address is never swallowed by a laxer e-mail rule.
	strictness := func(t detect.Type) int { return config.Rank(pol.rules.Action(t, zone)) }

	slots := collect(&doc)
	found := make([][]detect.Match, len(slots))
	hit := false
	for i, sl := range slots {
		all := pol.engine.ScanAll(sl.text)
		keep := all[:0]
		for _, m := range all {
			if m.Score >= s.cfg.MinScore {
				keep = append(keep, m)
			}
		}
		found[i] = detect.Resolve(keep, strictness)
		hit = hit || len(found[i]) > 0
	}
	if !hit {
		return v, nil
	}

	routable := k != kindEmbedding && k != kindImage
	for i := range slots {
		for _, m := range found[i] {
			if pol.rules.Action(m.Type, zone) == config.Route && routable && s.cfg.SovereignModel != "" {
				v.routed = s.cfg.SovereignModel
			}
		}
	}
	finalZone := zone
	if v.routed != "" {
		finalZone = s.cfg.ZoneOf(v.routed)
	}

	// effective returns the action applied to a category.
	effective := func(t detect.Type) config.Action {
		a := pol.rules.Action(t, zone)
		if v.routed != "" {
			a = config.Stricter(a, pol.rules.Action(t, finalZone))
		}
		if a == config.Route && !routable {
			a = config.Block // no sovereign target for this route
		}
		if a == config.Route && v.routed == "" {
			a = config.Block // route asked but no sovereign model configured
		}
		if a == config.Pseudonymize && k == kindEmbedding {
			a = config.Log // a token would distort the vector
		}
		return a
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
			a := effective(m.Type)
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
			default: // log, route: the value goes through unchanged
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
	if v.routed != "" && obj != nil {
		obj["model"] = v.routed
		changed = true
	}
	if v.mapper.Len() > 0 && k == kindChat && s.cfg.Hint() && obj != nil {
		addHint(obj)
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

// idKeys hold identifiers. Their value is skipped when it is a single token,
// as an identifier always is: a sentence under such a key is still analysed.
var idKeys = map[string]bool{
	"model": true, "id": true, "object": true,
	"tool_call_id": true, "call_id": true, "tool_use_id": true,
}

// binaryKeys hold inline files. Their value is skipped when it has no space,
// as base64 never has: a sentence under such a key is still analysed.
var binaryKeys = map[string]bool{"data": true, "b64_json": true, "file_data": true}

// callerKeys are top-level fields that describe the caller to the upstream
// (accounting, quotas, logs). They are not part of the prompt, and rewriting
// them would break the attribution of requests, so they are left as they are.
var callerKeys = map[string]bool{
	"user": true, "metadata": true, "safety_identifier": true, "prompt_cache_key": true,
}

// skip reports whether a string is left out of the analysis.
func skip(key, v string) bool {
	switch {
	case v == "":
		return true
	case idKeys[key]:
		return len(v) <= 128 && !strings.ContainsAny(v, " \t\n")
	case binaryKeys[key]:
		return len(v) >= 64 && strings.IndexByte(v, ' ') < 0
	case strings.HasPrefix(v, "data:"):
		head := v[:min(len(v), 128)]
		return strings.Contains(head, ";base64,")
	}
	return false
}

// collect lists the texts of a request: every string of the JSON tree except
// identifiers, inline files and the fields that describe the caller. No
// field is skipped on its name alone, so a new SDK field is analysed by
// default. Maps are walked in key order so that tokens are numbered the same
// way at every turn.
func collect(root *any) []slot {
	var out []slot
	var walk func(v any, key string, depth int, set func(any))
	walk = func(v any, key string, depth int, set func(any)) {
		switch t := v.(type) {
		case string:
			if !skip(key, t) {
				out = append(out, slot{t, func(s string) { set(s) }})
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if depth == 0 && callerKeys[k] {
					continue
				}
				walk(t[k], k, depth+1, func(nv any) { t[k] = nv })
			}
		case []any:
			for i := range t {
				walk(t[i], key, depth+1, func(nv any) { t[i] = nv })
			}
		}
	}
	walk(*root, "", 0, func(nv any) { *root = nv })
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
