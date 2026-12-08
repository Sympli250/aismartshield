// Package shield is the proxy itself: it analyses the requests sent to the
// models, applies the policy, relays to the upstream and restores the
// pseudonymised values in the answers.
package shield

import (
	"bytes"
	"context"
	"encoding/json"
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
			if st.mapper.Len() > 0 {
				// The answer has to be read: let the transport negotiate and
				// undo the compression itself.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: s.restore,
		FlushInterval:  -1,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns:          512,
			MaxIdleConnsPerHost:   256,
			IdleConnTimeout:       90 * time.Second,
			ResponseHeaderTimeout: 10 * time.Minute,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.events.write(Event{Event: "error", Route: r.URL.Path, Detail: "upstream unreachable"})
			writeError(w, http.StatusBadGateway, "upstream_error", "AI Smart Shield n'a pas pu joindre le service de modèles.", nil)
		},
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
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
		if u := s.upstreams[instance]; u != nil {
			st.upstream = u
		}
		if in.Policy != "" {
			pol = s.policies[in.Policy]
		}
	}

	k := kindOf(r.URL.Path)
	isJSON := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
	switch {
	case r.Method == http.MethodPost && k != kindNone && isJSON:
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.maxBody))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "dlp_error", "Requête trop volumineuse pour être analysée.", nil)
			return
		}
		start := time.Now()
		v, err := s.safeAnalyze(k, raw, pol)
		s.events.scanNanos.Add(int64(time.Since(start)))
		s.events.scans.Add(1)
		if err != nil {
			s.events.write(Event{Event: "error", Instance: instance, User: user, Route: r.URL.Path, Detail: "analysis failed"})
			if s.cfg.FailMode == "closed" {
				writeError(w, http.StatusBadRequest, "dlp_error", "AI Smart Shield n'a pas pu analyser la requête ; elle n'a pas été transmise.", nil)
				return
			}
			v = &verdict{}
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
			return
		}
		st.mapper, st.routed, st.actions = v.mapper, v.routed, strings.Join(actions, ",")
		if v.body != nil {
			raw = v.body
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
	case r.Method == http.MethodPost:
		s.events.write(Event{Event: "unanalyzed", Instance: instance, User: user, Route: r.URL.Path})
	}
	s.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
}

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
	if st.actions != "" {
		resp.Header.Set("X-AISS-Actions", st.actions)
	}
	if st.routed != "" {
		resp.Header.Set("X-AISS-Routed-Model", st.routed)
	}
	if st.mapper.Len() == 0 {
		return nil
	}
	ct := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "text/event-stream"):
		resp.Body = newSSEReader(resp.Body, st.mapper)
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
	case strings.HasPrefix(ct, "application/json"):
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		out := st.mapper.RestoreJSON(string(body))
		resp.Body = io.NopCloser(strings.NewReader(out))
		resp.ContentLength = int64(len(out))
		resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	}
	return nil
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
