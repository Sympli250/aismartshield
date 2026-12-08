// Package shield is the proxy itself: it analyses the requests sent to the
// models, applies the policy, relays to the upstream and restores the
// pseudonymised values in the answers.
package shield

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Sympli250/aismartshield/internal/config"
	"github.com/Sympli250/aismartshield/internal/detect"
)

// InstanceKeyHeader carries the key of an instance that declares one
// (key_env). It is checked, then removed before the request is relayed.
const InstanceKeyHeader = "X-AISS-Instance-Key"

// policy is a compiled policy: its rules and the engine with its dictionary.
type policy struct {
	rules  *config.Policy
	engine *detect.Engine
}

// Server is the HTTP handler of the proxy.
type Server struct {
	cfg       *config.Config
	policies  map[string]*policy
	upstream  *url.URL
	upstreams map[string]*url.URL // by instance
	proxy     *httputil.ReverseProxy
	events    *journal
	maxBody   int64
}

// state travels with a request from the analysis to the answer.
type state struct {
	upstream *url.URL
	mapper   *Mapper
	actions  string
	routed   string
}

type stateKey struct{}

// errNotJSON marks a body that is not a JSON document.
var errNotJSON = errors.New("corps non JSON")

// restoreError marks a failure while the answer was being restored.
type restoreError struct{ err error }

func (e restoreError) Error() string { return "restauration : " + e.err.Error() }
func (e restoreError) Unwrap() error { return e.err }

// New builds the proxy. Events are written to log as JSON lines; hmacKey
// keys the fingerprints of the detected values.
func New(cfg *config.Config, log io.Writer, hmacKey []byte) (*Server, error) {
	s := &Server{
		cfg:       cfg,
		policies:  map[string]*policy{},
		upstreams: map[string]*url.URL{},
		events:    newJournal(log, hmacKey),
		maxBody:   int64(cfg.MaxBodyMB) << 20,
	}
	var err error
	if s.upstream, err = url.Parse(cfg.Upstream); err != nil {
		return nil, err
	}
	for name, p := range cfg.Policies {
		s.policies[name] = &policy{rules: p, engine: detect.New(p.Dictionary)}
	}
	for name, in := range cfg.Instances {
		if in.Upstream != "" {
			if s.upstreams[name], err = url.Parse(in.Upstream); err != nil {
				return nil, err
			}
		}
	}
	s.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			st := pr.In.Context().Value(stateKey{}).(*state)
			pr.SetURL(st.upstream)
			pr.Out.Header.Del(InstanceKeyHeader)
			if st.mapper.Len() > 0 {
				// The answer has to be read: let the transport negotiate and
				// undo the compression itself.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := s.restore(resp); err != nil {
				return restoreError{err}
			}
			return nil
		},
		FlushInterval: -1,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns:          512,
			MaxIdleConnsPerHost:   256,
			IdleConnTimeout:       90 * time.Second,
			ResponseHeaderTimeout: 10 * time.Minute,
		},
		ErrorHandler: s.proxyError,
	}
	return s, nil
}

// proxyError answers a failed relay. A request cancelled by its client gets
// no answer and is journaled as such, not as an upstream failure.
func (s *Server) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	var re restoreError
	switch {
	case errors.Is(err, context.Canceled) || r.Context().Err() != nil:
		s.events.write(Event{Event: "cancelled", Route: r.URL.Path, Detail: "client cancelled"})
	case errors.As(err, &re):
		s.events.write(Event{Event: "error", Route: r.URL.Path, Detail: "restore failed"})
		writeError(w, http.StatusBadGateway, "restore_error", "AI Smart Shield n'a pas pu remettre les valeurs d'origine dans la réponse.", nil)
	default:
		s.events.write(Event{Event: "error", Route: r.URL.Path, Detail: "upstream unreachable"})
		writeError(w, http.StatusBadGateway, "upstream_error", "AI Smart Shield n'a pas pu joindre le service de modèles.", nil)
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch cleanPath(r.URL.Path) {
	case "/health":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
		return
	case "/metrics":
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = io.WriteString(w, s.events.metrics())
		return
	}
	s.events.requests.Add(1)
	instance := firstHeader(r, s.cfg.InstanceHeaders)
	user := firstHeader(r, s.cfg.UserHeaders)
	st := &state{upstream: s.upstream}
	pol := s.policies["default"]
	if in := s.cfg.Instances[instance]; in != nil {
		if key := in.Key(); key != "" &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get(InstanceKeyHeader)), []byte(key)) != 1 {
			s.events.write(Event{Event: "error", Instance: instance, Route: r.URL.Path, Detail: "bad instance key"})
			writeError(w, http.StatusForbidden, "dlp_error", "Instance non autorisée.", nil)
			return
		}
		if u := s.upstreams[instance]; u != nil {
			st.upstream = u
		}
		if in.Policy != "" {
			pol = s.policies[in.Policy]
		}
	}

	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
		if !s.inspect(w, r, st, pol, instance, user) {
			return
		}
	}
	s.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
}

// inspect reads and analyses a request body. The Content-Type is not
// trusted: every body that parses as JSON is analysed, on every route. A
// model route whose body is not JSON cannot be checked, so the fail mode
// decides; on the other routes (file uploads, audio) such a body is relayed
// and journaled as unanalysed. It returns false when it has answered.
func (s *Server) inspect(w http.ResponseWriter, r *http.Request, st *state, pol *policy, instance, user string) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "dlp_error", "Requête trop volumineuse pour être analysée.", nil)
		} else {
			writeError(w, http.StatusBadRequest, "dlp_error", "Requête illisible.", nil)
		}
		return false
	}
	setBody(r, raw)
	k := kindOf(r.URL.Path)

	start := time.Now()
	v, err := s.safeAnalyze(k, raw, pol)
	s.events.scanNanos.Add(int64(time.Since(start)))
	s.events.scans.Add(1)
	if err != nil {
		if errors.Is(err, errNotJSON) && k == kindNone {
			s.events.write(Event{Event: "unanalyzed", Instance: instance, User: user, Route: r.URL.Path})
			return true
		}
		s.events.write(Event{Event: "error", Instance: instance, User: user, Route: r.URL.Path, Detail: "analysis failed"})
		if s.cfg.FailMode == "closed" {
			writeError(w, http.StatusBadRequest, "dlp_error", "AI Smart Shield n'a pas pu analyser la requête ; elle n'a pas été transmise.", nil)
			return false
		}
		return true
	}
	if user == "" {
		user = v.user
	}
	var actions []string
	for _, t := range v.tallies {
		s.events.count(string(t.Type), string(t.Action), t.Count)
		prints := make([]string, 0, len(t.prints))
		for p := range t.prints {
			prints = append(prints, p)
		}
		s.events.write(Event{
			Event: "detection", Instance: instance, User: user, Model: v.model, Route: r.URL.Path,
			Type: string(t.Type), Count: t.Count, Action: string(t.Action), Fingerprints: prints,
		})
		if a := string(t.Action); a != "log" && !contains(actions, a) {
			actions = append(actions, a)
		}
	}
	if v.blocked {
		s.events.blocked.Add(1)
		writeBlocked(w, v.tallies)
		return false
	}
	st.mapper, st.routed, st.actions = v.mapper, v.routed, strings.Join(actions, ",")
	if v.body != nil {
		setBody(r, v.body)
	}
	return true
}

func setBody(r *http.Request, raw []byte) {
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
}

// safeAnalyze turns a panic of the analysis into an error, so that the fail
// mode decides what happens to the request.
func (s *Server) safeAnalyze(k kind, raw []byte, pol *policy) (v *verdict, err error) {
	defer func() {
		if p := recover(); p != nil {
			v, err = nil, fmt.Errorf("analyse interrompue : %v", p)
		}
	}()
	if !json.Valid(raw) {
		return nil, errNotJSON
	}
	return s.analyze(k, raw, pol)
}

// restore puts the original values back in the answer of the upstream.
func (s *Server) restore(resp *http.Response) error {
	st, _ := resp.Request.Context().Value(stateKey{}).(*state)
	if st == nil {
		return nil
	}
	if st.actions != "" {
		resp.Header.Set("X-AISS-Actions", st.actions)
	}
	if st.routed != "" {
		resp.Header.Set("X-AISS-Routed-Model", st.routed)
	}
	if st.mapper.Len() == 0 {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "text/event-stream") {
		resp.Body = newSSEReader(resp.Body, st.mapper)
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	var out string
	if strings.Contains(ct, "json") {
		out = restoreJSONBody(body, st.mapper)
	} else {
		out = st.mapper.Restore(string(body))
	}
	resp.Body = io.NopCloser(strings.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	return nil
}

// restoreJSONBody restores the tokens in every string of a JSON answer. A
// string that itself holds JSON (tool call arguments) is decoded, restored
// and encoded again, so a value with quotes or backslashes keeps both
// documents valid. A body that does not parse falls back on the escaped
// replacement.
func restoreJSONBody(body []byte, m *Mapper) string {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return m.RestoreJSON(string(body))
	}
	doc = restoreTree(doc, m)
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(doc) != nil {
		return m.RestoreJSON(string(body))
	}
	return string(bytes.TrimRight(b.Bytes(), "\n"))
}

func restoreTree(v any, m *Mapper) any {
	switch t := v.(type) {
	case string:
		return restoreString(t, m)
	case map[string]any:
		for k, val := range t {
			t[k] = restoreTree(val, m)
		}
	case []any:
		for i, val := range t {
			t[i] = restoreTree(val, m)
		}
	}
	return v
}

func restoreString(s string, m *Mapper) string {
	plain := m.Restore(s)
	if plain == s {
		return s
	}
	trim := strings.TrimSpace(s)
	if trim != "" && (trim[0] == '{' || trim[0] == '[') && json.Valid([]byte(trim)) {
		return restoreJSONBody([]byte(trim), m)
	}
	return plain
}

func firstHeader(r *http.Request, names []string) string {
	for _, n := range names {
		if v := r.Header.Get(n); v != "" {
			return v
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

var labels = map[detect.Type]string{
	detect.NIR: "numéro de sécurité sociale", detect.Card: "carte bancaire", detect.IBAN: "IBAN",
	detect.SIREN: "SIREN", detect.SIRET: "SIRET", detect.TVA: "numéro de TVA",
	detect.Email: "adresse e-mail", detect.Phone: "numéro de téléphone",
	detect.Secret: "secret technique", detect.Dict: "terme protégé",
}

// writeBlocked answers a refused request in the OpenAI error format. It
// names the categories to remove, never the values.
func writeBlocked(w http.ResponseWriter, tallies []*tally) {
	var parts []string
	var list []map[string]any
	for _, t := range tallies {
		if t.Action != config.Block {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", labels[t.Type], t.Count))
		list = append(list, map[string]any{"type": t.Type, "count": t.Count})
	}
	msg := "Message bloqué par AI Smart Shield. Il contient des données qui ne doivent pas être envoyées à ce modèle : " +
		strings.Join(parts, ", ") + ". Retirez-les puis renvoyez votre message."
	writeError(w, http.StatusBadRequest, "dlp_blocked", msg, list)
}

func writeError(w http.ResponseWriter, status int, code, msg string, detections []map[string]any) {
	body := map[string]any{"message": msg, "type": "invalid_request_error", "param": nil, "code": code}
	if detections != nil {
		body["detections"] = detections
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": body})
}
