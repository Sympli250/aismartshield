package shield

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sympli250/aismartshield/internal/config"
)

// Tests des correctifs de la revue du 8 décembre 2026 (proxy et analyse).

func TestNewRoutesAreAnalysed(t *testing.T) {
	for _, c := range []struct{ path, body string }{
		{"/v1/responses", `{"model":"gpt-4o","instructions":"aide","input":[{"role":"user","content":[{"type":"input_text","text":"NIR 1 85 05 78 006 084 91"}]}]}`},
		{"/v1/messages", `{"model":"claude-x","system":"NIR 1 85 05 78 006 084 91","messages":[{"role":"user","content":"bonjour"}]}`},
		{"/v1/chat/completions%2F", chat("gpt-4o", "NIR 1 85 05 78 006 084 91", false)},
		{"/v1/whatever", `{"text":"NIR 1 85 05 78 006 084 91"}`},
	} {
		b := newBench(t)
		resp, _ := b.post(c.path, c.body)
		if resp.StatusCode != 400 || len(b.received) != 0 {
			t.Errorf("%s : NIR transmis (statut %d)", c.path, resp.StatusCode)
		}
	}
}

func TestNonJSONBodyOnModelRouteFailsClosed(t *testing.T) {
	b := newBench(t)
	req, _ := http.NewRequest(http.MethodPost, b.proxy.URL+"/v1/chat/completions", strings.NewReader("NIR 1 85 05 78 006 084 91"))
	req.Header.Set("Content-Type", "text/plain")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 || len(b.received) != 0 {
		t.Errorf("corps non JSON transmis : statut %d", resp.StatusCode)
	}
}

func TestNonJSONUploadIsRelayedAndJournaled(t *testing.T) {
	b := newBench(t)
	req, _ := http.NewRequest(http.MethodPost, b.proxy.URL+"/v1/audio/transcriptions", strings.NewReader("--x\r\nbinaire\r\n--x--"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(b.log.String(), `"event":"unanalyzed"`) {
		t.Errorf("envoi de fichier : statut %d, journal %s", resp.StatusCode, b.log.String())
	}
}

func TestRouteRefusedOnEmbeddings(t *testing.T) {
	b := newBench(t)
	resp, _ := b.post("/v1/embeddings", `{"model":"gpt-embed","input":"Point sur le projet Aurore"}`)
	if resp.StatusCode != 400 || len(b.received) != 0 {
		t.Errorf("route sur un embedding : statut %d", resp.StatusCode)
	}
}

func TestOverlapKeepsStricterAction(t *testing.T) {
	b := newBench(t)
	// "aurore" (route hors UE) dans une adresse e-mail (pseudonymize hors UE) :
	// la catégorie la plus stricte, l'e-mail, l'emporte ; la requête n'est pas routée.
	b.post("/v1/chat/completions", chat("gpt-4o", "écris à projet.aurore@exemple.fr", false))
	if len(b.received) != 1 || strings.Contains(b.received[0], "projet.aurore@exemple.fr") {
		t.Errorf("valeur transmise : %v", b.received)
	}
}

func TestToolArgumentsWithQuotesStayValid(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"send","arguments":"{\"projet\":\"[DICTIONNAIRE_1]\"}"}}]}}]}`)
	}))
	t.Cleanup(up.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
upstream: "%s"
policies:
  default:
    rules:
      DICTIONNAIRE: pseudonymize
    dictionary: ['code "Aube\2"']
`, up.URL)))
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	srv, _ := New(cfg, &log, []byte("k"))
	proxy := httptest.NewServer(srv)
	t.Cleanup(proxy.Close)
	resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"le code \"Aube\\2\" avance"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var doc struct {
		Choices []struct {
			Message struct {
				ToolCalls []struct{ Function struct{ Arguments string } } `json:"tool_calls"`
			}
		}
	}
	if err := json.Unmarshal(out, &doc); err != nil || len(doc.Choices) == 0 || len(doc.Choices[0].Message.ToolCalls) == 0 {
		t.Fatalf("réponse illisible : %v %s", err, out)
	}
	var args map[string]string
	if err := json.Unmarshal([]byte(doc.Choices[0].Message.ToolCalls[0].Function.Arguments), &args); err != nil {
		t.Fatalf("arguments invalides : %v %s", err, out)
	}
	if args["projet"] != `code "Aube\2"` {
		t.Errorf("valeur restituée : %q", args["projet"])
	}
}

func TestInstanceKey(t *testing.T) {
	t.Setenv("AISS_TEST_KEY", "secret-instance")
	var headers []http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = append(headers, r.Header.Clone())
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[]}`)
	}))
	t.Cleanup(up.Close)
	cfg, err := config.Parse([]byte(fmt.Sprintf(policyYAML+`
instances:
  preprod:
    key_env: AISS_TEST_KEY
`, up.URL)))
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	srv, err := New(cfg, &log, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(srv)
	t.Cleanup(proxy.Close)
	send := func(key string) int {
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(chat("gpt-4o", "bonjour", false)))
		req.Header.Set("X-AISS-Instance", "preprod")
		if key != "" {
			req.Header.Set(InstanceKeyHeader, key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(""); code != 403 {
		t.Errorf("sans clé : statut %d", code)
	}
	if code := send("mauvaise"); code != 403 {
		t.Errorf("mauvaise clé : statut %d", code)
	}
	if code := send("secret-instance"); code != 200 {
		t.Errorf("bonne clé : statut %d", code)
	}
	if len(headers) != 1 || headers[0].Get(InstanceKeyHeader) != "" {
		t.Errorf("clé d'instance transmise ou requêtes inattendues : %d", len(headers))
	}
}

func TestStableTokensAcrossTurns(t *testing.T) {
	b := newBench(t)
	turn1 := `{"model":"gpt-4o","messages":[{"role":"user","content":"mail a.b@exemple.fr"}]}`
	turn2 := `{"model":"gpt-4o","messages":[{"role":"user","content":"mail a.b@exemple.fr"},{"role":"assistant","content":"noté"},{"role":"user","content":"et c.d@exemple.fr ?"}]}`
	b.post("/v1/chat/completions", turn1)
	b.post("/v1/chat/completions", turn2)
	if !strings.Contains(b.received[0], "[EMAIL_1]") || !strings.Contains(b.received[1], "[EMAIL_1]") || !strings.Contains(b.received[1], "[EMAIL_2]") {
		t.Errorf("jetons instables :\n%s\n%s", b.received[0], b.received[1])
	}
}
