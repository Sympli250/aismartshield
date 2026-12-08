package shield

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const consoleKey = "cle-de-console-de-test"

func consoleOf(t *testing.T, b *bench) (get func(path, key string) (int, string), post func(path, body string) (int, string)) {
	t.Helper()
	c := b.srv.Console(ConsoleOptions{Key: consoleKey, Version: "test"})
	ts := httptest.NewServer(c)
	t.Cleanup(func() { ts.Close(); _ = c.Close() })
	do := func(method, path, key, body string) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s : en-têtes de sécurité absents", path)
		}
		return resp.StatusCode, string(out)
	}
	return func(path, key string) (int, string) { return do("GET", path, key, "") },
		func(path, body string) (int, string) { return do("POST", path, consoleKey, body) }
}

// The pages hold no data and are public; every figure needs the key.
func TestConsoleNeedsItsKey(t *testing.T) {
	get, _ := consoleOf(t, newBench(t))
	if code, body := get("/", ""); code != 200 || !strings.Contains(body, "app.js") {
		t.Errorf("page d'accueil : %d", code)
	}
	for _, path := range []string{"/api/overview", "/api/events", "/api/policy", "/api/test"} {
		if code, _ := get(path, ""); code != http.StatusUnauthorized {
			t.Errorf("%s sans clé : %d", path, code)
		}
		if code, _ := get(path, "mauvaise-cle"); code != http.StatusUnauthorized {
			t.Errorf("%s avec une mauvaise clé : %d", path, code)
		}
	}
	if code, _ := get("/api/overview", consoleKey); code != 200 {
		t.Errorf("/api/overview avec la clé : %d", code)
	}
}

// The console shows events, never a detected value, a dictionary term or a
// key.
func TestConsoleShowsEventsWithoutValues(t *testing.T) {
	b := newBench(t)
	get, _ := consoleOf(t, b)
	b.post("/v1/chat/completions", chat("gpt-4o", "Écris à jean.dupont@exemple.fr au sujet du projet Aurore.", false))
	settled(b.srv)

	_, body := get("/api/events?type=EMAIL", consoleKey)
	var page struct {
		Events []Event `json:"events"`
		Kept   int     `json:"kept"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 1 || page.Events[0].Type != "EMAIL" || page.Events[0].Request == "" {
		t.Fatalf("événement e-mail attendu : %s", body)
	}
	_, all := get("/api/events", consoleKey)
	_, one := get("/api/events?req="+page.Events[0].Request, consoleKey)
	_, none := get("/api/events?q=personne-de-ce-nom", consoleKey)
	_, pol := get("/api/policy", consoleKey)
	_, over := get("/api/overview?range=1h", consoleKey)
	if !strings.Contains(one, `"event":"request"`) || strings.Contains(none, `"event":"request"`) {
		t.Errorf("filtres du journal : %s / %s", one, none)
	}
	for name, out := range map[string]string{"events": all, "policy": pol, "overview": over} {
		for _, secret := range []string{"jean.dupont", "Aurore", "aurore", consoleKey} {
			if strings.Contains(out, secret) {
				t.Errorf("%s contient « %s »", name, secret)
			}
		}
	}
	if !strings.Contains(pol, `"matrix"`) || !strings.Contains(over, `"users"`) {
		t.Errorf("politique ou synthèse incomplète")
	}
}

// The tester applies the policy to a text and journals nothing.
func TestConsoleTester(t *testing.T) {
	b := newBench(t)
	_, post := consoleOf(t, b)
	code, body := post("/api/test", `{"text":"Été : carte 4111 1111 1111 1111 et jean@exemple.fr — fin","model":"gpt-4o"}`)
	var out struct {
		Strictest string `json:"strictest"`
		Segments  []struct{ Text, Type, Action string }
	}
	if code != 200 || json.Unmarshal([]byte(body), &out) != nil {
		t.Fatalf("testeur : %d %s", code, body)
	}
	var text, types string
	for _, s := range out.Segments {
		text += s.Text
		types += s.Type + ","
	}
	if text != "Été : carte 4111 1111 1111 1111 et jean@exemple.fr — fin" || out.Strictest != "block" ||
		!strings.Contains(types, "CARTE_BANCAIRE") || !strings.Contains(types, "EMAIL") {
		t.Errorf("testeur : %s", body)
	}
	if code, _ := post("/api/test", `{"text":"x","policy":"inconnue"}`); code != http.StatusBadRequest {
		t.Errorf("politique inconnue : %d", code)
	}
	if j := b.journal(); j != "" {
		t.Errorf("le testeur a écrit au journal : %s", j)
	}
}

// A bucket turns the events of an interval into one point.
func TestConsoleBucket(t *testing.T) {
	var b bucket
	yes := true
	for i := 1; i <= 100; i++ {
		v := float64(i)
		b.event(&Event{Event: "request", Analyzed: &yes, AddedMs: &v, UpstreamMs: &v, Detections: i % 2})
	}
	b.event(&Event{Event: "detection", Type: "EMAIL", Action: "log", Count: 3})
	b.event(&Event{Event: "error"})
	b.system(Point{CPU: 10, MemMB: 20})
	b.system(Point{CPU: 30, MemMB: 40})
	p := b.close(time.Unix(0, 0))
	if p.Req != 100 || p.Flagged != 50 || p.Det != 3 || p.Err != 1 || p.AddAvg != 50.5 || p.AddP95 != 95 || p.AddMax != 100 ||
		p.CPU != 20 || p.MemMB != 30 || p.Types["EMAIL/log"] != 3 {
		t.Errorf("point inattendu : %+v", p)
	}
	if b.p.Req != 0 || len(b.added) != 0 {
		t.Error("intervalle non remis à zéro")
	}
}
