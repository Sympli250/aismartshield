package shield

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sympli250/aismartshield/internal/config"
)

// Tests de non-regression pour les defauts confirmes le 8 decembre 2026.
// Chaque test doit ECHOUER sur la version 0.1 et passer apres le correctif.
// Fichier a deposer dans internal/shield/.

func yml(lines ...string) string { return strings.Join(lines, "\n") }

type rig struct {
	proxy    *httptest.Server
	received []string
	log      strings.Builder
	srv      *Server
}

func setup(t *testing.T, policy string) *rig { return setupCT(t, policy, "application/json") }

func setupCT(t *testing.T, policy, replyCT string) *rig {
	t.Helper()
	r := &rig{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.received = append(r.received, string(b))
		w.Header().Set("Content-Type", replyCT)
		_, _ = io.WriteString(w, "{\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"la valeur est [EMAIL_1]\"}}]}")
	}))
	t.Cleanup(up.Close)
	cfg, err := config.Parse([]byte(strings.Replace(policy, "%s", up.URL, 1)))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, &r.log, []byte("cle"))
	if err != nil {
		t.Fatal(err)
	}
	r.srv = srv
	r.proxy = httptest.NewServer(srv)
	t.Cleanup(r.proxy.Close)
	return r
}

func (r *rig) send(path, ctype, body string) *http.Response {
	req, _ := http.NewRequest(http.MethodPost, r.proxy.URL+path, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	return resp
}

func (r *rig) leaked() bool {
	for _, b := range r.received {
		if strings.Contains(b, "006 084") {
			return true
		}
	}
	return false
}

const nirBody = "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"NIR 1 85 05 78 006 084 91\"}]}"

var basePolicy = yml(
	"upstream: \"%s\"",
	"zones:",
	"  - zone: ue",
	"    models: [\"mistral-*\"]",
	"sovereign_model: mistral-large",
	"policies:",
	"  default:",
	"    rules:",
	"      NIR: block",
)

// 1. Le type de media est insensible a la casse : une requete avec
// Application/JSON doit etre analysee comme une requete JSON.
func TestRegressionContentTypeCasing(t *testing.T) {
	r := setup(t, basePolicy)
	resp := r.send("/v1/chat/completions", "Application/JSON", nirBody)
	resp.Body.Close()
	if r.leaked() {
		t.Error("le NIR a ete transmis au modele : le type de media a ete compare sans normaliser la casse")
	}
}

// 2. Une barre oblique finale ne doit pas desactiver lanalyse.
func TestRegressionTrailingSlashPath(t *testing.T) {
	r := setup(t, basePolicy)
	resp := r.send("/v1/chat/completions/", "application/json", nirBody)
	resp.Body.Close()
	if r.leaked() {
		t.Error("le NIR a ete transmis au modele : le chemin na pas ete normalise")
	}
}

// 3. Une forme de requete inconnue ne doit pas passer inchangee.
func TestRegressionUnknownRequestShape(t *testing.T) {
	r := setup(t, basePolicy)
	body := "{\"model\":\"gpt-4o\",\"system\":\"NIR 1 85 05 78 006 084 91\",\"messages\":[{\"role\":\"user\",\"content\":\"bonjour\"}]}"
	resp := r.send("/v1/chat/completions", "application/json", body)
	resp.Body.Close()
	if r.leaked() {
		t.Error("le champ system de premier niveau na pas ete analyse")
	}
}

// 4. Une regle par zone sans cle default ne doit pas degrader laction en log.
func TestRegressionMissingZoneDefaultFailsClosed(t *testing.T) {
	pol := yml(
		"upstream: \"%s\"",
		"zones:",
		"  - zone: ue",
		"    models: [\"mistral-*\"]",
		"policies:",
		"  default:",
		"    rules:",
		"      NIR: { ue: block }",
	)
	r := setup(t, pol)
	resp := r.send("/v1/chat/completions", "application/json", nirBody)
	resp.Body.Close()
	if r.leaked() {
		t.Error("hors zone ue, la regle NIR est tombee en log au lieu de block")
	}
}

// 5. Une action route ne doit pas pouvoir relacher le block dune autre categorie.
func TestRegressionRouteDoesNotDowngradeBlock(t *testing.T) {
	pol := yml(
		"upstream: \"%s\"",
		"zones:",
		"  - zone: ue",
		"    models: [\"mistral-*\"]",
		"sovereign_model: mistral-large",
		"policies:",
		"  default:",
		"    rules:",
		"      NIR: { ue: log, default: block }",
		"      DICTIONNAIRE: { ue: log, default: route }",
		"    dictionary: [\"Projet Aurore\"]",
	)
	r := setup(t, pol)
	body := "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Projet Aurore : NIR 1 85 05 78 006 084 91\"}]}"
	resp := r.send("/v1/chat/completions", "application/json", body)
	resp.Body.Close()
	if r.leaked() {
		t.Error("le routage a transforme le block du NIR en log")
	}
}

// 6. Une valeur ne doit etre journalisee quune fois.
func TestRegressionNoDoubleCountOnRoute(t *testing.T) {
	pol := yml(
		"upstream: \"%s\"",
		"zones:",
		"  - zone: ue",
		"    models: [\"mistral-*\"]",
		"sovereign_model: mistral-large",
		"policies:",
		"  default:",
		"    rules:",
		"      SECRET: { ue: mask, default: route }",
	)
	r := setup(t, pol)
	body := "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"cle DB_PASSWORD=S3cretValue99\"}]}"
	resp := r.send("/v1/chat/completions", "application/json", body)
	resp.Body.Close()
	settled(r.srv)
	if n := strings.Count(r.log.String(), "\"type\":\"SECRET\""); n != 1 {
		t.Errorf("le secret apparait %d fois dans le journal, attendu 1 :\n%s", n, r.log.String())
	}
}

// 7. Les jetons doivent etre restitues quelle que soit la reponse.
func TestRegressionRestoreOutsideJSON(t *testing.T) {
	// La regle EMAIL doit pseudonymiser, sinon aucun jeton nest cree et il ny a rien a restituer.
	r := setupCT(t, basePolicy+"\n      EMAIL: pseudonymize", "text/plain; charset=utf-8")
	body := "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"mail jean.dupont@exemple.fr\"}]}"
	req, _ := http.NewRequest(http.MethodPost, r.proxy.URL+"/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(out), "[EMAIL_1]") {
		t.Errorf("le jeton na pas ete restitue dans une reponse non JSON : %s", out)
	}
}
