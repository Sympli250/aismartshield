package shield

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one entry of the journal. It never holds a detected value nor any
// text of the conversation: values appear only as keyed fingerprints.
//
// Kinds of event:
//   - request: one per call, with its timings;
//   - detection: one per category and action found in a call;
//   - unanalyzed: a body that was relayed without analysis;
//   - error, cancelled.
type Event struct {
	ID       string    `json:"-" bson:"_id"`
	Time     time.Time `json:"ts" bson:"ts"`
	Event    string    `json:"event" bson:"event"`
	Request  string    `json:"req,omitempty" bson:"req,omitempty"` // joins the events of one call
	Instance string    `json:"instance,omitempty" bson:"instance,omitempty"`
	User     string    `json:"user,omitempty" bson:"user,omitempty"`
	Model    string    `json:"model,omitempty" bson:"model,omitempty"`
	Route    string    `json:"route" bson:"route"`
	Mode     string    `json:"mode,omitempty" bson:"mode,omitempty"` // audit or enforce

	// detection
	Type         string   `json:"type,omitempty" bson:"type,omitempty"`
	Count        int      `json:"count,omitempty" bson:"count,omitempty"`
	Action       string   `json:"action,omitempty" bson:"action,omitempty"` // action of the policy
	Enforced     *bool    `json:"enforced,omitempty" bson:"enforced,omitempty"`
	Fingerprints []string `json:"fingerprints,omitempty" bson:"fingerprints,omitempty"`

	// request
	Status     int      `json:"status,omitempty" bson:"status,omitempty"`
	Stream     bool     `json:"stream,omitempty" bson:"stream,omitempty"`
	Analyzed   *bool    `json:"analyzed,omitempty" bson:"analyzed,omitempty"`
	Detections int      `json:"detections,omitempty" bson:"detections,omitempty"`
	BytesIn    int      `json:"bytes_in,omitempty" bson:"bytes_in,omitempty"`
	AnalyzeMs  *float64 `json:"analyze_ms,omitempty" bson:"analyze_ms,omitempty"`   // reading the request: parse, detect, rewrite
	RestoreMs  *float64 `json:"restore_ms,omitempty" bson:"restore_ms,omitempty"`   // putting values back in the answer
	AddedMs    *float64 `json:"added_ms,omitempty" bson:"added_ms,omitempty"`       // analyze + restore: what the proxy costs
	UpstreamMs *float64 `json:"upstream_ms,omitempty" bson:"upstream_ms,omitempty"` // until the first byte of the answer
	TotalMs    *float64 `json:"total_ms,omitempty" bson:"total_ms,omitempty"`       // whole call, stream included

	Detail string `json:"detail,omitempty" bson:"detail,omitempty"`
}

// Sink stores batches of events. Write is called from one goroutine.
type Sink interface {
	Write(batch []Event) error
	Close() error
}

// JournalOptions tunes the in-memory buffer of the journal.
type JournalOptions struct {
	Buffer  int           // events held in memory before new ones are dropped
	Batch   int           // events per write to a sink
	Every   time.Duration // longest wait before a write
	Backlog int           // events kept for a sink that fails
}

func (o *JournalOptions) defaults() {
	if o.Buffer <= 0 {
		o.Buffer = 10000
	}
	if o.Batch <= 0 {
		o.Batch = 500
	}
	if o.Every <= 0 {
		o.Every = 2 * time.Second
	}
	if o.Backlog <= 0 {
		o.Backlog = 50000
	}
}

// journal keeps events in memory and writes them to its sinks in batches,
// from a goroutine of its own: a request never waits for a disk or a
// database. It also holds the counters of /metrics.
type journal struct {
	key  []byte
	opt  JournalOptions
	in   chan Event
	sync chan chan struct{}
	stop chan struct{}
	done chan struct{}

	mu    sync.Mutex
	sinks []*sinkQueue

	requests   atomic.Int64
	blocked    atomic.Int64
	scanNanos  atomic.Int64
	scans      atomic.Int64
	dropped    atomic.Int64
	sinkErrors atomic.Int64
	detections sync.Map // "TYPE/action" -> *atomic.Int64
}

// sinkQueue is a sink with the events it has not accepted yet.
type sinkQueue struct {
	sink    Sink
	pending []Event
}

// newJournal starts a journal. An empty key is replaced by a random one, in
// which case fingerprints cannot be compared from one run to the next.
func newJournal(key []byte, opt JournalOptions) *journal {
	if len(key) == 0 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	opt.defaults()
	j := &journal{
		key:  key,
		opt:  opt,
		in:   make(chan Event, opt.Buffer),
		sync: make(chan chan struct{}),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	go j.run()
	return j
}

func (j *journal) addSink(s Sink) {
	j.mu.Lock()
	j.sinks = append(j.sinks, &sinkQueue{sink: s})
	j.mu.Unlock()
}

// fingerprint is a keyed hash of a value: stable for counting repeats, of no
// use to recover the value without the key.
func (j *journal) fingerprint(value string) string {
	h := hmac.New(sha256.New, j.key)
	h.Write([]byte(value))
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// newID returns a random identifier of 16 hexadecimal characters.
func newID() string {
	var b [8]byte
	v := mrand.Uint64()
	for i := range b {
		b[i] = byte(v >> (8 * i))
	}
	return hex.EncodeToString(b[:])
}

// write queues an event. It never blocks: when the buffer is full the event
// is dropped and counted.
func (j *journal) write(e Event) {
	e.ID = newID() + newID()
	e.Time = time.Now().UTC()
	select {
	case j.in <- e:
	default:
		j.dropped.Add(1)
	}
}

func (j *journal) run() {
	defer close(j.done)
	tick := time.NewTicker(j.opt.Every)
	defer tick.Stop()
	batch := make([]Event, 0, j.opt.Batch)
	flush := func() {
		j.deliver(batch)
		batch = batch[:0]
	}
	drain := func() {
		for {
			select {
			case e := <-j.in:
				if batch = append(batch, e); len(batch) >= j.opt.Batch {
					flush()
				}
			default:
				flush()
				return
			}
		}
	}
	for {
		select {
		case e := <-j.in:
			if batch = append(batch, e); len(batch) >= j.opt.Batch {
				flush()
			}
		case <-tick.C:
			flush()
		case ack := <-j.sync:
			drain()
			close(ack)
		case <-j.stop:
			drain()
			j.mu.Lock()
			for _, q := range j.sinks {
				_ = q.sink.Close()
			}
			j.mu.Unlock()
			return
		}
	}
}

// deliver hands a batch to every sink. A sink that fails keeps its events
// and gets them again at the next write, up to the backlog limit.
func (j *journal) deliver(batch []Event) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, q := range j.sinks {
		q.pending = append(q.pending, batch...)
		if len(q.pending) == 0 {
			continue
		}
		if err := q.sink.Write(q.pending); err != nil {
			j.sinkErrors.Add(1)
			if over := len(q.pending) - j.opt.Backlog; over > 0 {
				j.dropped.Add(int64(over))
				q.pending = append(q.pending[:0], q.pending[over:]...)
			}
			continue
		}
		q.pending = q.pending[:0]
	}
}

// flush writes everything queued so far and returns once it is done.
func (j *journal) flush() {
	ack := make(chan struct{})
	select {
	case j.sync <- ack:
		<-ack
	case <-j.done:
	}
}

// close flushes the journal and closes its sinks.
func (j *journal) close() {
	select {
	case <-j.done:
	default:
		close(j.stop)
		<-j.done
	}
}

func (j *journal) count(typ, action string, n int) {
	c, _ := j.detections.LoadOrStore(typ+"/"+action, new(atomic.Int64))
	c.(*atomic.Int64).Add(int64(n))
}

// metrics renders the counters in the Prometheus text format.
func (j *journal) metrics() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# TYPE aiss_requests_total counter\naiss_requests_total %d\n", j.requests.Load())
	fmt.Fprintf(&b, "# TYPE aiss_blocked_total counter\naiss_blocked_total %d\n", j.blocked.Load())
	fmt.Fprintf(&b, "# TYPE aiss_scan_seconds summary\naiss_scan_seconds_sum %g\naiss_scan_seconds_count %d\n",
		float64(j.scanNanos.Load())/1e9, j.scans.Load())
	fmt.Fprintf(&b, "# TYPE aiss_events_dropped_total counter\naiss_events_dropped_total %d\n", j.dropped.Load())
	fmt.Fprintf(&b, "# TYPE aiss_journal_errors_total counter\naiss_journal_errors_total %d\n", j.sinkErrors.Load())
	var lines []string
	j.detections.Range(func(k, v any) bool {
		typ, action, _ := strings.Cut(k.(string), "/")
		lines = append(lines, fmt.Sprintf("aiss_detections_total{type=%q,action=%q} %d", typ, action, v.(*atomic.Int64).Load()))
		return true
	})
	sort.Strings(lines)
	b.WriteString("# TYPE aiss_detections_total counter\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	return b.String()
}

// lineSink writes events as JSON lines, for the standard output.
type lineSink struct{ w io.Writer }

func (s lineSink) Write(batch []Event) error {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	for i := range batch {
		if err := enc.Encode(&batch[i]); err != nil {
			return err
		}
	}
	_, err := io.WriteString(s.w, b.String())
	return err
}

func (lineSink) Close() error { return nil }

// ms converts a duration to milliseconds with microsecond precision.
func ms(d time.Duration) *float64 {
	v := float64(d.Microseconds()) / 1000
	return &v
}
