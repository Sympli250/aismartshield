package shield

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"runtime"
	"runtime/metrics"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sympli250/aismartshield/internal/config"
	"github.com/Sympli250/aismartshield/internal/detect"
)

//go:embed ui
var uiFiles embed.FS

// The console keeps its figures in memory: they start again from zero with
// the process.
const (
	fastStep   = 5 * time.Second // resolution of the last hour
	fastPoints = 720
	slowEvery  = 12 // fast steps per slow point: one minute
	slowPoints = 1440
	ringSize   = 5000 // events kept for the live journal
	topKeys    = 2000 // users or models followed one by one
	testMax    = 200 << 10
)

// hostCounters are the raw counters of the machine.
type hostCounters struct {
	cpuTotal, cpuIdle      float64
	memTotalKB, memAvailKB float64
	load1                  float64
}

// Point is one interval of the series shown by the console.
type Point struct {
	T        int64          `json:"t"`       // end of the interval, Unix seconds
	Req      int            `json:"req"`     // calls
	Flagged  int            `json:"flagged"` // calls with at least one detection
	Det      int            `json:"det"`     // detected values
	Err      int            `json:"err"`
	Unan     int            `json:"unan"`
	Timed    int            `json:"timed"` // analysed calls, the weight of add_avg
	AddAvg   float64        `json:"add_avg"`
	AddP95   float64        `json:"add_p95"`
	AddMax   float64        `json:"add_max"`
	UpAvg    float64        `json:"up_avg"`
	CPU      float64        `json:"cpu"`      // process, % of the cores it may use
	MemMB    float64        `json:"mem"`      // process memory in use
	HeapMB   float64        `json:"heap"`     // live objects
	Gor      float64        `json:"gor"`      // goroutines
	Active   float64        `json:"active"`   // calls in progress
	HostCPU  float64        `json:"host_cpu"` // machine, %, -1 when unknown
	HostMem  float64        `json:"host_mem"`
	HostLoad float64        `json:"host_load"`
	Types    map[string]int `json:"types,omitempty"` // "TYPE/action" -> values
}

// bucket gathers what happens during one interval.
type bucket struct {
	p      Point
	added  []float64
	addSum float64
	upSum  float64
	upN    int
	sysN   int
}

func (b *bucket) event(e *Event) {
	switch e.Event {
	case "request":
		b.p.Req++
		if e.Detections > 0 {
			b.p.Flagged++
		}
		if e.Analyzed != nil && *e.Analyzed && e.AddedMs != nil {
			b.p.Timed++
			b.addSum += *e.AddedMs
			b.p.AddMax = math.Max(b.p.AddMax, *e.AddedMs)
			if len(b.added) < 4096 {
				b.added = append(b.added, *e.AddedMs)
			}
		}
		if e.UpstreamMs != nil {
			b.upSum += *e.UpstreamMs
			b.upN++
		}
	case "detection":
		b.p.Det += e.Count
		if b.p.Types == nil {
			b.p.Types = map[string]int{}
		}
		b.p.Types[e.Type+"/"+e.Action] += e.Count
	case "error":
		b.p.Err++
	case "unanalyzed":
		b.p.Unan++
	}
}

func (b *bucket) system(s Point) {
	b.sysN++
	b.p.CPU += s.CPU
	b.p.MemMB += s.MemMB
	b.p.HeapMB += s.HeapMB
	b.p.Gor += s.Gor
	b.p.Active += s.Active
	b.p.HostCPU += s.HostCPU
	b.p.HostMem += s.HostMem
	b.p.HostLoad += s.HostLoad
}

// close turns the bucket into a point and empties it.
func (b *bucket) close(t time.Time) Point {
	p := b.p
	p.T = t.Unix()
	if p.Timed > 0 {
		p.AddAvg = round3(b.addSum / float64(p.Timed))
		sort.Float64s(b.added)
		p.AddP95 = round3(b.added[(len(b.added)-1)*95/100])
		p.AddMax = round3(p.AddMax)
	}
	if b.upN > 0 {
		p.UpAvg = round3(b.upSum / float64(b.upN))
	}
	if n := float64(b.sysN); n > 0 {
		p.CPU, p.MemMB, p.HeapMB = round3(p.CPU/n), round3(p.MemMB/n), round3(p.HeapMB/n)
		p.Gor, p.Active = round3(p.Gor/n), round3(p.Active/n)
		p.HostCPU, p.HostMem, p.HostLoad = round3(p.HostCPU/n), round3(p.HostMem/n), round3(p.HostLoad/n)
	}
	*b = bucket{added: b.added[:0]}
	return p
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

// series is a ring of points.
type series struct {
	pts  []Point
	size int
	cur  bucket
}

func (s *series) push(p Point) {
	if len(s.pts) == s.size {
		copy(s.pts, s.pts[1:])
		s.pts = s.pts[:s.size-1]
	}
	s.pts = append(s.pts, p)
}

func (s *series) last(n int) []Point {
	if n > len(s.pts) {
		n = len(s.pts)
	}
	return append([]Point(nil), s.pts[len(s.pts)-n:]...)
}

// top counts the calls and detections of one user or one model.
type top struct {
	Name string `json:"name"`
	Req  int    `json:"req"`
	Det  int    `json:"det"`
}

// ConsoleOptions configures the administration console.
type ConsoleOptions struct {
	Key     string // required: sent by the browser as a bearer token
	Version string
	Stores  []string // names of the journal stores, for display
}

// Console is the administration console: a sink of the journal that keeps
// recent events and time series in memory, and the HTTP handler that shows
// them. It is meant for its own listener, never for the proxy's.
type Console struct {
	srv     *Server
	opt     ConsoleOptions
	started time.Time
	static  http.Handler
	stop    chan struct{}
	once    sync.Once

	mu           sync.Mutex
	ring         []Event // circular
	head, kept   int
	fast, slow   series
	ticks        int
	users        map[string]*top
	models       map[string]*top
	lastCPU      time.Duration
	lastWall     time.Time
	lastHost     hostCounters
	hostOK       bool
	metricSample []metrics.Sample
}

// Console builds the console and plugs it into the journal.
func (s *Server) Console(opt ConsoleOptions) *Console {
	sub, _ := fs.Sub(uiFiles, "ui")
	c := &Console{
		srv:     s,
		opt:     opt,
		started: time.Now(),
		static:  http.FileServer(http.FS(sub)),
		stop:    make(chan struct{}),
		ring:    make([]Event, ringSize),
		fast:    series{size: fastPoints},
		slow:    series{size: slowPoints},
		users:   map[string]*top{},
		models:  map[string]*top{},
		metricSample: []metrics.Sample{
			{Name: "/memory/classes/total:bytes"},
			{Name: "/memory/classes/heap/released:bytes"},
			{Name: "/memory/classes/heap/objects:bytes"},
		},
		lastCPU:  processCPU(),
		lastWall: time.Now(),
	}
	c.lastHost, c.hostOK = readHost()
	s.events.addSink(c)
	go c.sample()
	return c
}

// Write receives the events of the journal.
func (c *Console) Write(batch []Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range batch {
		e := &batch[i]
		c.ring[c.head] = *e
		c.head = (c.head + 1) % ringSize
		if c.kept < ringSize {
			c.kept++
		}
		c.fast.cur.event(e)
		c.slow.cur.event(e)
		if e.Event == "request" || e.Event == "detection" {
			count(c.users, e.User, e)
			count(c.models, e.Model, e)
		}
	}
	return nil
}

// Close stops the sampling.
func (c *Console) Close() error {
	c.once.Do(func() { close(c.stop) })
	return nil
}

func count(m map[string]*top, name string, e *Event) {
	if name == "" {
		name = "(inconnu)"
	}
	t := m[name]
	if t == nil {
		if len(m) >= topKeys {
			name = "(autres)"
			if t = m[name]; t == nil {
				t = &top{Name: name}
				m[name] = t
			}
		} else {
			t = &top{Name: name}
			m[name] = t
		}
	}
	if e.Event == "request" {
		t.Req++
	} else {
		t.Det += e.Count
	}
}

// sample measures the process and the machine at every step and closes the
// intervals.
func (c *Console) sample() {
	tick := time.NewTicker(fastStep)
	defer tick.Stop()
	for {
		select {
		case <-c.stop:
			return
		case now := <-tick.C:
			sys := c.measure(now)
			c.mu.Lock()
			c.fast.cur.system(sys)
			c.slow.cur.system(sys)
			c.fast.push(c.fast.cur.close(now))
			if c.ticks++; c.ticks%slowEvery == 0 {
				c.slow.push(c.slow.cur.close(now))
			}
			c.mu.Unlock()
		}
	}
}

func (c *Console) measure(now time.Time) Point {
	p := Point{HostCPU: -1, HostMem: -1, HostLoad: -1}
	cpu := processCPU()
	if wall := now.Sub(c.lastWall); wall > 0 {
		p.CPU = 100 * float64(cpu-c.lastCPU) / float64(wall) / float64(runtime.GOMAXPROCS(0))
	}
	c.lastCPU, c.lastWall = cpu, now
	metrics.Read(c.metricSample)
	val := func(i int) float64 {
		if c.metricSample[i].Value.Kind() == metrics.KindUint64 {
			return float64(c.metricSample[i].Value.Uint64())
		}
		return 0
	}
	p.MemMB = (val(0) - val(1)) / (1 << 20)
	p.HeapMB = val(2) / (1 << 20)
	p.Gor = float64(runtime.NumGoroutine())
	p.Active = float64(c.srv.active.Load())
	if h, ok := readHost(); ok && c.hostOK {
		if d := h.cpuTotal - c.lastHost.cpuTotal; d > 0 {
			p.HostCPU = 100 * (1 - (h.cpuIdle-c.lastHost.cpuIdle)/d)
		}
		p.HostMem = 100 * (1 - h.memAvailKB/h.memTotalKB)
		p.HostLoad = h.load1
		c.lastHost = h
	}
	return p
}

// ServeHTTP serves the pages without a key, and the data with it.
func (c *Console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "méthode refusée", http.StatusMethodNotAllowed)
			return
		}
		c.static.ServeHTTP(w, r)
		return
	}
	given := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if c.opt.Key == "" || subtle.ConstantTimeCompare([]byte(given), []byte(c.opt.Key)) != 1 {
		time.Sleep(400 * time.Millisecond) // slows down guessing
		reply(w, http.StatusUnauthorized, map[string]string{"error": "clé refusée"})
		return
	}
	switch {
	case r.URL.Path == "/api/overview" && r.Method == http.MethodGet:
		reply(w, 200, c.overview(r.URL.Query().Get("range")))
	case r.URL.Path == "/api/events" && r.Method == http.MethodGet:
		reply(w, 200, c.eventsPage(r.URL.Query()))
	case r.URL.Path == "/api/policy" && r.Method == http.MethodGet:
		reply(w, 200, c.policyView())
	case r.URL.Path == "/api/test" && r.Method == http.MethodPost:
		c.test(w, r)
	default:
		reply(w, http.StatusNotFound, map[string]string{"error": "inconnu"})
	}
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (c *Console) overview(rng string) map[string]any {
	c.mu.Lock()
	var pts []Point
	step := int(fastStep / time.Second)
	switch rng {
	case "1h":
		pts = c.fast.last(fastPoints)
	case "24h":
		pts, step = c.slow.last(slowPoints), step*slowEvery
	default:
		pts = c.fast.last(60)
	}
	users, models := ranked(c.users), ranked(c.models)
	c.mu.Unlock()
	j := c.srv.events
	return map[string]any{
		"meta": map[string]any{
			"version":       c.opt.Version,
			"mode":          c.srv.cfg.Mode,
			"upstream":      safeURL(c.srv.cfg.Upstream),
			"started":       c.started.Unix(),
			"now":           time.Now().Unix(),
			"cores":         runtime.GOMAXPROCS(0),
			"step":          step,
			"requests":      j.requests.Load(),
			"active":        c.srv.active.Load(),
			"dropped":       j.dropped.Load(),
			"sink_errors":   j.sinkErrors.Load(),
			"buffer_used":   len(j.in),
			"buffer_size":   cap(j.in),
			"stores":        c.opt.Stores,
			"flush_seconds": j.opt.Every.Seconds(),
		},
		"points": pts,
		"users":  users,
		"models": models,
	}
}

func ranked(m map[string]*top) []top {
	out := make([]top, 0, len(m))
	for _, t := range m {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Req != out[j].Req {
			return out[i].Req > out[j].Req
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// eventsPage returns recent events, newest first.
func (c *Console) eventsPage(q url.Values) map[string]any {
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	kind, typ, action, req := q.Get("event"), q.Get("type"), q.Get("action"), q.Get("req")
	text := strings.ToLower(q.Get("q"))
	out := []Event{}
	c.mu.Lock()
	total := c.kept
	for i := 1; i <= c.kept && len(out) < limit; i++ {
		e := &c.ring[(c.head-i+ringSize)%ringSize]
		if (kind != "" && e.Event != kind) || (typ != "" && e.Type != typ) ||
			(action != "" && e.Action != action) || (req != "" && e.Request != req) {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(e.User+"\n"+e.Model+"\n"+e.Route+"\n"+e.Instance+"\n"+e.Request+"\n"+e.Detail), text) {
			continue
		}
		out = append(out, *e)
	}
	c.mu.Unlock()
	return map[string]any{"events": out, "kept": total, "capacity": ringSize}
}

// policyView describes the configuration, without any secret: no key, no
// dictionary term, no credentials of an upstream.
func (c *Console) policyView() map[string]any {
	cfg := c.srv.cfg
	zones := []string{}
	seen := map[string]bool{}
	add := func(z string) {
		if z != "" && !seen[z] {
			seen[z] = true
			zones = append(zones, z)
		}
	}
	for _, z := range cfg.Zones {
		add(z.Zone)
	}
	add(cfg.DefaultZone)
	policies := map[string]any{}
	for name, p := range cfg.Policies {
		matrix := map[string]map[string]string{}
		for _, t := range detect.Types {
			row := map[string]string{}
			for _, z := range zones {
				row[z] = string(p.Action(t, z))
			}
			matrix[string(t)] = row
		}
		policies[name] = map[string]any{"matrix": matrix, "terms": len(p.Dictionary)}
	}
	instances := map[string]any{}
	for name, in := range cfg.Instances {
		pol := in.Policy
		if pol == "" {
			pol = "default"
		}
		instances[name] = map[string]any{"policy": pol, "own_upstream": in.Upstream != "", "key": in.Key() != ""}
	}
	return map[string]any{
		"mode": cfg.Mode, "fail_mode": cfg.FailMode, "min_score": cfg.MinScore, "max_body_mb": cfg.MaxBodyMB,
		"upstream": safeURL(cfg.Upstream), "sovereign_model": cfg.SovereignModel, "default_zone": cfg.DefaultZone,
		"zones": cfg.Zones, "zone_names": zones, "types": detect.Types,
		"policies": policies, "instances": instances,
		"user_headers": cfg.UserHeaders, "instance_headers": cfg.InstanceHeaders,
	}
}

func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User = nil
	return u.String()
}

// test runs the detection and the policy on a text typed in the console.
// Nothing is journaled and the text is not kept.
func (c *Console) test(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text   string `json:"text"`
		Model  string `json:"model"`
		Policy string `json:"policy"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, testMax+4096))
	if err != nil || json.Unmarshal(body, &in) != nil || len(in.Text) > testMax {
		reply(w, http.StatusBadRequest, map[string]string{"error": "texte illisible ou trop long"})
		return
	}
	if in.Policy == "" {
		in.Policy = "default"
	}
	pol := c.srv.policies[in.Policy]
	if pol == nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "politique inconnue"})
		return
	}
	cfg := c.srv.cfg
	zone := cfg.ZoneOf(in.Model)
	begin := time.Now()
	all := pol.engine.ScanAll(in.Text)
	keep := all[:0]
	for _, m := range all {
		if m.Score >= cfg.MinScore {
			keep = append(keep, m)
		}
	}
	found := detect.Resolve(keep, func(t detect.Type) int { return config.Rank(pol.rules.Action(t, zone)) })
	took := time.Since(begin)
	sort.Slice(found, func(i, j int) bool { return found[i].Start < found[j].Start })

	type segment struct {
		Text   string  `json:"text"`
		Type   string  `json:"type,omitempty"`
		Sub    string  `json:"sub,omitempty"`
		Action string  `json:"action,omitempty"`
		Score  float64 `json:"score,omitempty"`
	}
	type line struct {
		Type   string `json:"type"`
		Action string `json:"action"`
		Count  int    `json:"count"`
	}
	segments := []segment{}
	lines := []line{}
	index := map[string]int{}
	strictest := config.Action("")
	at := 0
	for _, m := range found {
		if m.Start < at || m.End > len(in.Text) {
			continue
		}
		if m.Start > at {
			segments = append(segments, segment{Text: in.Text[at:m.Start]})
		}
		action := pol.rules.Action(m.Type, zone)
		segments = append(segments, segment{Text: in.Text[m.Start:m.End], Type: string(m.Type), Sub: m.Sub, Action: string(action), Score: m.Score})
		at = m.End
		key := string(m.Type) + "/" + string(action)
		if i, ok := index[key]; ok {
			lines[i].Count++
		} else {
			index[key] = len(lines)
			lines = append(lines, line{string(m.Type), string(action), 1})
		}
		if strictest == "" || config.Rank(action) > config.Rank(strictest) {
			strictest = action
		}
	}
	if at < len(in.Text) {
		segments = append(segments, segment{Text: in.Text[at:]})
	}
	reply(w, 200, map[string]any{
		"zone": zone, "mode": cfg.Mode, "segments": segments, "summary": lines,
		"strictest": strictest, "ms": round3(took.Seconds() * 1000),
	})
}
