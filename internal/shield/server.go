// Package shield is the proxy itself: it analyses the requests sent to the
// models, applies the policy, relays to the upstream and restores the
// pseudonymised values in the answers.
package shield

import (
	"bufio"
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
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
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
	active    atomic.Int64 // calls in progress
}

// state travels with a request from the analysis to the answer.
type state struct {
	upstream *url.URL
	mapper   *Mapper
	actions  string
	routed   string

	// journal of the call
	id, route, mode     string
	instance, user      string
	model               string
	stream, analyzed    bool
	answered            bool // the upstream sent its headers
	status              int
	bytesIn, detections int
	start, forward      time.Time
	analyze, ttfb       time.Duration
	restore             atomic.Int64 // nanoseconds spent restoring the answer
}

type stateKey struct{}

// errNotJSON marks a body that is not a JSON document.
var errNotJSON = errors.New("corps non JSON")

// restoreError marks a failure while the answer was being restored.
type restoreError struct{ err error }

func (e restoreError) Error() string { return "restauration : " + e.err.Error() }
func (e restoreError) Unwrap() error { return e.err }

// New builds the proxy. Events are kept in memory and written in batches:
// to log as JSON lines (unless journal.stdout is false or log is nil) and to
// the sinks added with AddSink. hmacKey keys the fingerprints of the
// detected values.
func New(cfg *config.Config, log io.Writer, hmacKey []byte) (*Server, error) {
	s := &Server{
		cfg:       cfg,
		policies:  map[string]*policy{},
		upstreams: map[string]*url.URL{},
		events: newJournal(hmacKey, JournalOptions{
			Buffer: cfg.Journal.Buffer, Batch: cfg.Journal.Batch,
			Every: time.Duration(cfg.Journal.FlushSeconds * float64(time.Second)),
		}),
		maxBody: int64(cfg.MaxBodyMB) << 20,
	}
	if log != nil && cfg.Journal.StdoutOn() {
		s.events.addSink(lineSink{log})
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
	st, _ := r.Context().Value(stateKey{}).(*state)
	if st == nil {
		st = &state{}
	}
	var re restoreError
	switch {
	case errors.Is(err, context.Canceled) || r.Context().Err() != nil:
		st.status = 499
		s.events.write(st.event("cancelled", "client cancelled"))
	case errors.As(err, &re):
		st.status = http.StatusBadGateway
		s.events.write(st.event("error", "restore failed"))
		writeError(w, http.StatusBadGateway, "restore_error", "AI Smart Shield n'a pas pu remettre les valeurs d'origine dans la réponse.", nil)
	default:
		st.status = http.StatusBadGateway
		s.events.write(st.event("error", "upstream unreachable"))
		writeError(w, http.StatusBadGateway, "upstream_error", "AI Smart Shield n'a pas pu joindre le service de modèles.", nil)
	}
}

// event starts an event of this call.
func (st *state) event(kind, detail string) Event {
	return Event{
		Event: kind, Request: st.id, Instance: st.instance, User: st.user, Model: st.model,
		Route: st.route, Mode: st.mode, Detail: detail,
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
	s.active.Add(1)
	defer s.active.Add(-1)
	st := &state{
		upstream: s.upstream,
		id:       newID(),
		start:    time.Now(),
		route:    r.URL.Path,
		mode:     s.cfg.Mode,
		instance: firstHeader(r, s.cfg.InstanceHeaders),
		user:     firstHeader(r, s.cfg.UserHeaders),
	}
	defer s.journalCall(st)

	pol := s.policies["default"]
	if in := s.cfg.Instances[st.instance]; in != nil {
		if key := in.Key(); key != "" &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get(InstanceKeyHeader)), []byte(key)) != 1 {
			st.status = http.StatusForbidden
			s.events.write(st.event("error", "bad instance key"))
			writeError(w, http.StatusForbidden, "dlp_error", "Instance non autorisée.", nil)
			return
		}
		if u := s.upstreams[st.instance]; u != nil {
			st.upstream = u
		}
		if in.Policy != "" {
			pol = s.policies[in.Policy]
		}
	}

	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
		if !s.inspect(w, r, st, pol) {
			return
		}
	}
	st.forward = time.Now()
	s.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
}

// journalCall writes the request event of a call: what was done and how
// long each part took. added_ms is what the proxy itself cost: the analysis
// of the request plus the restoration of the answer.
func (s *Server) journalCall(st *state) {
	e := st.event("request", "")
	e.Status, e.Stream, e.BytesIn, e.Detections = st.status, st.stream, st.bytesIn, st.detections
	e.Analyzed = &st.analyzed
	restore := time.Duration(st.restore.Load())
	e.AnalyzeMs, e.RestoreMs, e.AddedMs = ms(st.analyze), ms(restore), ms(st.analyze+restore)
	if st.answered {
		e.UpstreamMs = ms(st.ttfb)
	}
	e.TotalMs = ms(time.Since(st.start))
	s.events.write(e)
}

// inspect reads and analyses a request body. The Content-Type is not
// trusted: every body that parses as JSON is analysed, on every route. A
// model route whose body is not JSON cannot be checked, so the fail mode
// decides; on the other routes (file uploads, audio) such a body is relayed
// and journaled as unanalysed. It returns false when it has answered.
//
// In audit mode the policy is evaluated and journaled, and the request is
// always relayed as it came: nothing is blocked, rewritten or rerouted.
func (s *Server) inspect(w http.ResponseWriter, r *http.Request, st *state, pol *policy) bool {
	enforce := s.cfg.Mode == config.Enforce
	k := kindOf(r.URL.Path)
	body := bufio.NewReaderSize(r.Body, 4096)
	rest := struct {
		io.Reader
		io.Closer
	}{body, r.Body}
	if k == kindNone && !startsJSON(body) {
		// A file upload or an empty body on a route that is not a model
		// route: relayed as it comes, without being held in memory.
		r.Body = rest
		s.events.write(st.event("unanalyzed", ""))
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(rest, s.maxBody+1))
	if err != nil {
		st.status = http.StatusBadRequest
		writeError(w, http.StatusBadRequest, "dlp_error", "Requête illisible.", nil)
		return false
	}
	st.bytesIn = len(raw)
	if int64(len(raw)) > s.maxBody {
		if enforce {
			st.status = http.StatusRequestEntityTooLarge
			writeError(w, http.StatusRequestEntityTooLarge, "dlp_error", "Requête trop volumineuse pour être analysée.", nil)
			return false
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), body), r.Body}
		s.events.write(st.event("unanalyzed", "body too large"))
		return true
	}
	setBody(r, raw)

	start := time.Now()
	v, err := s.safeAnalyze(k, raw, pol)
	st.analyze = time.Since(start)
	s.events.scanNanos.Add(int64(st.analyze))
	s.events.scans.Add(1)
	if err != nil {
		if errors.Is(err, errNotJSON) && k == kindNone {
			s.events.write(st.event("unanalyzed", ""))
			return true
		}
		s.events.write(st.event("error", "analysis failed"))
		if enforce && s.cfg.FailMode == "closed" {
			st.status = http.StatusBadRequest
			writeError(w, http.StatusBadRequest, "dlp_error", "AI Smart Shield n'a pas pu analyser la requête ; elle n'a pas été transmise.", nil)
			return false
		}
		return true
	}
	st.analyzed, st.model, st.stream = true, v.model, v.stream
	if st.user == "" {
		st.user = v.user
	}
	var actions []string
	for _, t := range v.tallies {
		s.events.count(string(t.Type), string(t.Action), t.Count)
		st.detections += t.Count
		prints := make([]string, 0, len(t.prints))
		for p := range t.prints {
			prints = append(prints, p)
		}
		sort.Strings(prints)
		e := st.event("detection", "")
		e.Type, e.Count, e.Action, e.Fingerprints, e.Enforced = string(t.Type), t.Count, string(t.Action), prints, &enforce
		s.events.write(e)
		if a := string(t.Action); a != "log" && !contains(actions, a) {
			actions = append(actions, a)
		}
	}
	if !enforce {
		return true
	}
	if v.blocked {
		s.events.blocked.Add(1)
		st.status = http.StatusBadRequest
		writeBlocked(w, v.tallies)
		return false
	}
	st.mapper, st.routed, st.actions = v.mapper, v.routed, strings.Join(actions, ",")
	if v.body != nil {
		setBody(r, v.body)
	}
	return true
}

// startsJSON reports whether the body opens a JSON object or array. Only
// the first bytes are looked at; nothing is consumed.
func startsJSON(body *bufio.Reader) bool {
	head, _ := body.Peek(512)
	for _, c := range head {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			return true
		}
		return false
	}
	return len(head) == 512 // nothing but blanks so far: read it to decide
}

func setBody(r *http.Request, raw []byte) {
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
}

// AddSink adds a store for the journal, such as a database.
func (s *Server) AddSink(sink Sink) { s.events.addSink(sink) }

// Flush writes the events still in memory.
func (s *Server) Flush() { s.events.flush() }

// Close flushes the journal and closes its sinks.
func (s *Server) Close() { s.events.close() }

// safeAnalyze turns a panic of the analysis into an error, so that the fail
// mode decides what happens to the request.
func (s *Server) safeAnalyze(k kind, raw []byte, pol *policy) (v *verdict, err error) {
	defer func() {
		if p := recover(); p != nil {
			v, err = nil, fmt.Errorf("analyse interrompue : %v", p)
		}
	}()
	return s.analyze(k, raw, pol)
}

// restore puts the original values back in the answer of the upstream.
func (s *Server) restore(resp *http.Response) error {
	st, _ := resp.Request.Context().Value(stateKey{}).(*state)
	if st == nil {
		return nil
	}
	st.status = resp.StatusCode
	if !st.forward.IsZero() {
		st.ttfb, st.answered = time.Since(st.forward), true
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
		resp.Body = newSSEReader(resp.Body, st.mapper, &st.restore)
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	begin := time.Now()
	defer func() { st.restore.Add(int64(time.Since(begin))) }()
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
