package shield

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Sympli250/aismartshield/internal/config"
)

const policyYAML = `
upstream: "%s"
zones:
  - zone: ue
    models: ["mistral-*"]
sovereign_model: mistral-large
policies:
  default:
    rules:
      SECRET: mask
      NIR: block
      CARTE_BANCAIRE: block
      IBAN: { ue: log, default: pseudonymize }
      EMAIL: { ue: log, default: pseudonymize }
      TELEPHONE: { ue: log, default: pseudonymize }
      DICTIONNAIRE: { ue: log, default: route }
    dictionary: ["Projet Aurore"]
`

// bench is a proxy in front of a fake upstream that records what it gets.
type bench struct {
	t        *testing.T
	proxy    *httptest.Server
	received []string // bodies seen by the upstream
	reply    func(w http.ResponseWriter, body string)
	log      bytes.Buffer
	srv      *Server
}

func newBench(t *testing.T) *bench {
	b := &bench{t: t}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		b.received = append(b.received, string(body))
		if b.reply != nil {
			b.reply(w, string(body))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	t.Cleanup(up.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(policyYAML, up.URL)))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, &b.log, []byte("clé de test"))
	if err != nil {
		t.Fatal(err)
	}
	b.srv = srv
	b.proxy = httptest.NewServer(srv)
	t.Cleanup(b.proxy.Close)
	return b
}

// TestMain runs the suite in enforce mode: the default mode only audits.
func TestMain(m *testing.M) {
	os.Setenv("AISS_MODE", "enforce")
	os.Exit(m.Run())
}

// settled waits for the calls in progress to end, then for their events to
// be written.
func settled(s *Server) {
	for i := 0; i < 2000 && s.active.Load() > 0; i++ {
		time.Sleep(time.Millisecond)
	}
	s.Flush()
}

// journal returns the events written so far.
func (b *bench) journal() string {
	settled(b.srv)
	return b.log.String()
}

func chat(model, text string, stream bool) string {
	body, _ := json.Marshal(map[string]any{
		"model":    model,
		"stream":   stream,
		"messages": []any{map[string]any{"role": "user", "content": text}},
	})
	return string(body)
}

func (b *bench) post(path, body string) (*http.Response, string) {
	resp, err := http.Post(b.proxy.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, string(out)
}

func TestCleanRequestIsUntouched(t *testing.T) {
	b := newBench(t)
	body := `{"model":"gpt-4o",  "messages":[{"role":"user","content":"Résume ce texte en 200 mots."}]}`
	resp, _ := b.post("/v1/chat/completions", body)
	if resp.StatusCode != 200 || len(b.received) != 1 || b.received[0] != body {
		t.Fatalf("la requête saine a été modifiée : %d %q", resp.StatusCode, b.received)
	}
	j := b.journal()
	if strings.Count(j, "\n") != 1 || !strings.Contains(j, `"event":"request"`) || !strings.Contains(j, `"status":200`) {
		t.Errorf("journal inattendu : %s", j)
	}
	for _, f := range []string{`"analyze_ms":`, `"added_ms":`, `"upstream_ms":`, `"total_ms":`, `"analyzed":true`, `"mode":"enforce"`} {
		if !strings.Contains(j, f) {
			t.Errorf("champ %s absent : %s", f, j)
		}
	}
}

func TestBlock(t *testing.T) {
	b := newBench(t)
	resp, out := b.post("/v1/chat/completions", chat("gpt-4o", "Mon numéro de sécu est le 1 85 05 78 006 084 91.", false))
	if resp.StatusCode != 400 || !strings.Contains(out, `"code":"dlp_blocked"`) {
		t.Fatalf("blocage attendu, reçu %d %s", resp.StatusCode, out)
	}
	if len(b.received) != 0 {
		t.Error("la requête bloquée est arrivée au service de modèles")
	}
	if strings.Contains(out, "006 084") {
		t.Error("le message de blocage contient la valeur")
	}
}

func TestMaskSecret(t *testing.T) {
	b := newBench(t)
	secret := "S3cretValue99"
	resp, _ := b.post("/v1/chat/completions", chat("mistral-small", "Mon fichier contient DB_PASSWORD="+secret+" et ça plante.", false))
	if resp.StatusCode != 200 || len(b.received) != 1 {
		t.Fatalf("statut %d", resp.StatusCode)
	}
	if strings.Contains(b.received[0], secret) || !strings.Contains(b.received[0], "[SECRET MASQUÉ]") {
		t.Errorf("secret non masqué : %s", b.received[0])
	}
	if got := resp.Header.Get("X-AISS-Actions"); got != "mask" {
		t.Errorf("X-AISS-Actions = %q", got)
	}
}

func TestPseudonymizeAndRestore(t *testing.T) {
	b := newBench(t)
	b.reply = func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"J'écris à [EMAIL_1] et je vire sur [IBAN_1]. [EMAIL_2] reste en copie."}}]}`)
	}
	text := "Écris à jean.dupont@exemple.fr, copie marie@exemple.fr, puis encore jean.dupont@exemple.fr. IBAN FR76 3000 6000 0112 3456 7890 189."
	resp, out := b.post("/v1/chat/completions", chat("gpt-4o", text, false))
	if resp.StatusCode != 200 {
		t.Fatalf("statut %d %s", resp.StatusCode, out)
	}
	sent := b.received[0]
	for _, v := range []string{"jean.dupont@exemple.fr", "marie@exemple.fr", "FR76"} {
		if strings.Contains(sent, v) {
			t.Errorf("valeur %q envoyée au modèle : %s", v, sent)
		}
	}
	if strings.Count(sent, "[EMAIL_1]") != 2 || !strings.Contains(sent, "[EMAIL_2]") || !strings.Contains(sent, "[IBAN_1]") {
		t.Errorf("jetons inattendus : %s", sent)
	}
	if !strings.Contains(sent, "références opaques") {
		t.Error("consigne sur les jetons absente")
	}
	want := "J'écris à jean.dupont@exemple.fr et je vire sur FR76 3000 6000 0112 3456 7890 189. marie@exemple.fr reste en copie."
	if !strings.Contains(out, want) {
		t.Errorf("réponse non restituée : %s", out)
	}
}

func TestEuropeanModelIsOnlyLogged(t *testing.T) {
	b := newBench(t)
	body := chat("mistral-small", "Écris à jean.dupont@exemple.fr.", false)
	b.post("/v1/chat/completions", body)
	if b.received[0] != body {
		t.Errorf("requête modifiée pour un modèle européen : %s", b.received[0])
	}
	if !strings.Contains(b.journal(), `"type":"EMAIL"`) || !strings.Contains(b.journal(), `"action":"log"`) {
		t.Errorf("événement absent : %s", b.journal())
	}
}

func TestRouteToSovereignModel(t *testing.T) {
	b := newBench(t)
	resp, _ := b.post("/v1/chat/completions", chat("gpt-4o", "Point sur le projet Aurore, contact jean.dupont@exemple.fr.", false))
	var got map[string]any
	_ = json.Unmarshal([]byte(b.received[0]), &got)
	if got["model"] != "mistral-large" || resp.Header.Get("X-AISS-Routed-Model") != "mistral-large" {
		t.Errorf("bascule absente : %s", b.received[0])
	}
	// Le routage ne relâche jamais une règle : l'e-mail, pseudonymisé hors UE,
	// le reste après la bascule vers le modèle souverain.
	if strings.Contains(b.received[0], "jean.dupont@exemple.fr") {
		t.Errorf("e-mail relâché par la bascule : %s", b.received[0])
	}
}

// streamed sends each piece as one chat completion chunk.
func streamed(pieces ...string) func(http.ResponseWriter, string) {
	return func(w http.ResponseWriter, _ string) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i, p := range pieces {
			chunk, _ := json.Marshal(map[string]any{
				"id": "c1", "object": "chat.completion.chunk", "model": "gpt-4o",
				"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": p}, "finish_reason": nil}},
			})
			if i == len(pieces)-1 {
				chunk = bytes.Replace(chunk, []byte(`"finish_reason":null`), []byte(`"finish_reason":"stop"`), 1)
			}
			fmt.Fprintf(w, "data: %s\n\n", chunk)
			w.(http.Flusher).Flush()
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}
}

func readStream(t *testing.T, body string) string {
	var text strings.Builder
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	done := false
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		if line == "data: [DONE]" {
			done = true
			continue
		}
		var ev struct {
			Choices []struct {
				Delta struct{ Content string }
			}
		}
		if err := json.Unmarshal([]byte(line[6:]), &ev); err != nil {
			t.Fatalf("événement illisible : %s", line)
		}
		for _, c := range ev.Choices {
			text.WriteString(c.Delta.Content)
		}
	}
	if !done {
		t.Error("fin de flux [DONE] absente")
	}
	return text.String()
}

func TestStreamRestoresSplitTokens(t *testing.T) {
	cases := [][]string{
		{"Bon", "jour [EM", "AIL_1", "] ! Tableau [1, 2] et [", "TELEPHONE_1]."},
		{"[", "E", "M", "A", "I", "L", "_", "1", "]", " puis [TELEPHONE_1"},
		{"Liste [a] [EMAIL_9] [EMAIL_1][TELEPHONE_1] fin ["},
	}
	want := []string{
		"Bonjour a.b@exemple.fr ! Tableau [1, 2] et 06 12 34 56 78.",
		"a.b@exemple.fr puis [TELEPHONE_1",
		"Liste [a] [EMAIL_9] a.b@exemple.fr06 12 34 56 78 fin [",
	}
	for i, pieces := range cases {
		b := newBench(t)
		b.reply = streamed(pieces...)
		resp, out := b.post("/v1/chat/completions", chat("gpt-4o", "Contact : a.b@exemple.fr, 06 12 34 56 78.", true))
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
			t.Fatalf("type %q", ct)
		}
		if got := readStream(t, out); got != want[i] {
			t.Errorf("cas %d\n  obtenu  %q\n  attendu %q", i, got, want[i])
		}
	}
}

func TestStreamWithoutTokensIsRelayedAsIs(t *testing.T) {
	b := newBench(t)
	b.reply = streamed("Bonjour", " tout", " le monde")
	_, viaProxy := b.post("/v1/chat/completions", chat("gpt-4o", "Contact : a.b@exemple.fr.", true))
	rec := httptest.NewRecorder()
	streamed("Bonjour", " tout", " le monde")(rec, "")
	if viaProxy != rec.Body.String() {
		t.Errorf("flux modifié :\n%s", viaProxy)
	}
}

func TestToolCallArgumentsAreRestored(t *testing.T) {
	b := newBench(t)
	b.reply = func(w http.ResponseWriter, _ string) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, args := range []string{`{"to":"[EMA`, `IL_1]","subject":"Bonjour"}`} {
			chunk, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "finish_reason": nil,
				"delta": map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": args}}}}}}})
			fmt.Fprintf(w, "data: %s\n\n", chunk)
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}
	_, out := b.post("/v1/chat/completions", chat("gpt-4o", "Envoie un mail à a.b@exemple.fr.", true))
	var args strings.Builder
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "data: {") {
			continue
		}
		var ev struct {
			Choices []struct {
				Delta struct {
					ToolCalls []struct{ Function struct{ Arguments string } } `json:"tool_calls"`
				}
			}
		}
		_ = json.Unmarshal([]byte(line[6:]), &ev)
		for _, c := range ev.Choices {
			for _, tc := range c.Delta.ToolCalls {
				args.WriteString(tc.Function.Arguments)
			}
		}
	}
	if args.String() != `{"to":"a.b@exemple.fr","subject":"Bonjour"}` {
		t.Errorf("arguments : %s", args.String())
	}
}

func TestOtherRoutes(t *testing.T) {
	b := newBench(t)
	b.post("/v1/embeddings", `{"model":"gpt-embed","input":["Contact a.b@exemple.fr"]}`)
	if !strings.Contains(b.received[0], "a.b@exemple.fr") {
		t.Error("un jeton a remplacé la valeur dans une requête d'embedding")
	}
	resp, _ := b.post("/v1/embeddings", `{"model":"gpt-embed","input":"carte 4111 1111 1111 1111"}`)
	if resp.StatusCode != 400 {
		t.Errorf("embedding avec carte : statut %d", resp.StatusCode)
	}
	resp, _ = b.post("/v1/chat/completions", `{"model": pas du json`)
	if resp.StatusCode != 400 {
		t.Errorf("corps illisible en fail-closed : statut %d", resp.StatusCode)
	}
	resp, _ = b.post("/v1/audio/transcriptions", "--x\r\nfichier binaire\r\n--x--")
	if resp.StatusCode != 200 || !strings.Contains(b.journal(), `"event":"unanalyzed"`) {
		t.Errorf("route non analysée : statut %d", resp.StatusCode)
	}
	if r, err := http.Get(b.proxy.URL + "/health"); err != nil || r.StatusCode != 200 {
		t.Error("/health")
	}
	r, _ := http.Get(b.proxy.URL + "/metrics")
	m, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(m), `aiss_detections_total{type="CARTE_BANCAIRE",action="block"} 1`) {
		t.Errorf("métriques :\n%s", m)
	}
}

// TestJournalHoldsNoValue checks that no detected value reaches the journal.
func TestJournalHoldsNoValue(t *testing.T) {
	b := newBench(t)
	values := []string{"jean.dupont@exemple.fr", "0612345678", "06 12 34 56 78", "185057800608491", "S3cretValue99",
		"FR7630006000011234567890189", "4111111111111111", "Aurore"}
	texts := []string{
		"Mail jean.dupont@exemple.fr, tél. 06 12 34 56 78, IBAN FR76 3000 6000 0112 3456 7890 189.",
		"NIR 185057800608491 et carte 4111 1111 1111 1111.",
		"DB_PASSWORD=S3cretValue99 pour le projet Aurore.",
	}
	for _, text := range texts {
		for _, model := range []string{"gpt-4o", "mistral-small"} {
			b.post("/v1/chat/completions", chat(model, text, false))
		}
	}
	journal := b.journal()
	if strings.Count(journal, "\n") < 8 {
		t.Fatalf("journal trop court :\n%s", journal)
	}
	squeezed := strings.NewReplacer(" ", "").Replace(journal)
	for _, v := range values {
		if strings.Contains(journal, v) || strings.Contains(squeezed, strings.ReplaceAll(v, " ", "")) {
			t.Errorf("la valeur %q apparaît dans le journal", v)
		}
	}
}

func BenchmarkAnalyzeChat20k(b *testing.B) {
	cfg, _ := config.Parse([]byte(fmt.Sprintf(policyYAML, "http://localhost:1")))
	srv, _ := New(cfg, io.Discard, []byte("k"))
	var text strings.Builder
	for i := 0; text.Len() < 20000; i++ {
		fmt.Fprintf(&text, "Compte rendu n° %d du 12/05/2024 : budget de 1 234 567,89 € validé, commande CMD2024-00017. ", i)
	}
	clean := []byte(chat("gpt-4o", text.String(), false))
	dirty := []byte(chat("gpt-4o", text.String()+" Contact : jean.dupont@exemple.fr, 06 12 34 56 78.", false))
	for name, body := range map[string][]byte{"sain": clean, "avec_donnees": dirty} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if _, err := srv.analyze(kindChat, body, srv.policies["default"]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestAuditModeChangesNothing checks the default mode: the policy is
// evaluated and journaled, the request is relayed as it came.
func TestAuditModeChangesNothing(t *testing.T) {
	t.Setenv("AISS_MODE", "")
	b := newBench(t)
	body := chat("gpt-4o", "NIR 1 85 05 78 006 084 91, mail jean.dupont@exemple.fr, DB_PASSWORD=S3cretValue99, projet Aurore.", false)
	resp, _ := b.post("/v1/chat/completions", body)
	if resp.StatusCode != 200 || len(b.received) != 1 || b.received[0] != body {
		t.Fatalf("le mode audit a modifié ou bloqué la requête : %d %q", resp.StatusCode, b.received)
	}
	if resp.Header.Get("X-AISS-Actions") != "" {
		t.Error("en-tête d'action en mode audit")
	}
	j := b.journal()
	for _, f := range []string{`"type":"NIR","count":1,"action":"block","enforced":false`, `"action":"pseudonymize","enforced":false`,
		`"action":"mask","enforced":false`, `"mode":"audit"`, `"event":"request"`, `"detections":4`} {
		if !strings.Contains(j, f) {
			t.Errorf("attendu %s dans le journal :\n%s", f, j)
		}
	}
	// Rien n'est refusé non plus quand l'analyse est impossible.
	resp, _ = b.post("/v1/chat/completions", `{"model": pas du json`)
	if resp.StatusCode != 200 {
		t.Errorf("corps illisible en mode audit : statut %d", resp.StatusCode)
	}
}

// TestJournalBatches checks the in-memory journal: batches, retry after a
// failed write, and the drop counter when the buffer is full.
func TestJournalBatches(t *testing.T) {
	sink := &fakeSink{fail: 1}
	j := newJournal([]byte("k"), JournalOptions{Buffer: 100, Batch: 10, Every: time.Hour})
	j.addSink(sink)
	for i := 0; i < 25; i++ {
		j.write(Event{Event: "request", Route: "/x"})
	}
	j.flush()
	j.flush()
	if sink.total != 25 || sink.calls < 3 {
		t.Errorf("%d événements en %d écritures, attendu 25 en 3 au moins", sink.total, sink.calls)
	}
	if j.sinkErrors.Load() != 1 {
		t.Errorf("erreurs d'écriture : %d", j.sinkErrors.Load())
	}
	j.close()
	if !sink.closed {
		t.Error("stockage non fermé")
	}

	full := newJournal([]byte("k"), JournalOptions{Buffer: 5, Batch: 1000, Every: time.Hour})
	block := &fakeSink{}
	full.addSink(block)
	full.mu.Lock() // the writer is stuck: the buffer fills up
	for i := 0; i < 50; i++ {
		full.write(Event{Event: "request"})
	}
	full.mu.Unlock()
	if full.dropped.Load() == 0 {
		t.Error("aucun événement abandonné alors que le tampon est plein")
	}
	full.close()
}

type fakeSink struct {
	fail, calls, total int
	closed             bool
}

func (f *fakeSink) Write(batch []Event) error {
	f.calls++
	if f.fail > 0 {
		f.fail--
		return fmt.Errorf("base injoignable")
	}
	f.total += len(batch)
	return nil
}

func (f *fakeSink) Close() error { f.closed = true; return nil }
