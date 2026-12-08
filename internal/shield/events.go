package shield

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one line of the journal. It never holds a detected value nor any
// text of the conversation: values appear only as keyed fingerprints.
type Event struct {
	Time         string   `json:"ts"`
	Event        string   `json:"event"` // detection, unanalyzed, error
	Instance     string   `json:"instance,omitempty"`
	User         string   `json:"user,omitempty"`
	Model        string   `json:"model,omitempty"`
	Route        string   `json:"route"`
	Type         string   `json:"type,omitempty"`
	Count        int      `json:"count,omitempty"`
	Action       string   `json:"action,omitempty"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	Detail       string   `json:"detail,omitempty"`
}

// journal writes events as JSON lines and keeps the counters of /metrics.
type journal struct {
	mu  sync.Mutex
	enc *json.Encoder
	key []byte

	requests   atomic.Int64
	blocked    atomic.Int64
	scanNanos  atomic.Int64
	scans      atomic.Int64
	detections sync.Map // "TYPE/action" -> *atomic.Int64
}

// newJournal writes to w. An empty key is replaced by a random one, in which
// case fingerprints cannot be compared from one run to the next.
func newJournal(w io.Writer, key []byte) *journal {
	if len(key) == 0 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	return &journal{enc: json.NewEncoder(w), key: key}
}

// fingerprint is a keyed hash of a value: stable for counting repeats, of no
// use to recover the value without the key.
func (j *journal) fingerprint(value string) string {
	h := hmac.New(sha256.New, j.key)
	h.Write([]byte(value))
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func (j *journal) write(e Event) {
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	j.mu.Lock()
	_ = j.enc.Encode(e)
	j.mu.Unlock()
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
