package detect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

type want struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type sample struct {
	Text   string `json:"text"`
	Expect []want `json:"expect"`
}

// fake builds a secret-looking value at run time, so that no test file holds
// a string a secret scanner would flag.
func fake(prefix string, n int) string {
	const pool = "a8Zk3Qw9Lm2Xc7Vb5Nn1Rt6Yp4Hs0DfGj"
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; i < n; i++ {
		b.WriteByte(pool[(i*7+3)%len(pool)])
	}
	return b.String()
}

func found(e *Engine, text string) []want {
	var out []want
	for _, m := range e.Scan(text) {
		out = append(out, want{string(m.Type), text[m.Start:m.End]})
	}
	return out
}

func key(ws []want) string {
	s := make([]string, len(ws))
	for i, w := range ws {
		s[i] = w.Type + "=" + w.Value
	}
	sort.Strings(s)
	return strings.Join(s, " | ")
}

func TestSecrets(t *testing.T) {
	e := New(nil)
	gh := fake("gh"+"p_", 36)
	sk := fake("sk-"+"proj-", 40)
	jwt := fake("eyJ", 20) + "." + fake("eyJ", 30) + "." + fake("", 40)
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + fake("", 60) + "\n-----END RSA PRIVATE KEY-----"
	cases := []struct {
		text string
		want []want
	}{
		{"mon jeton " + gh + " ne marche plus", []want{{"SECRET", gh}}},
		{"OPENAI_API_KEY=" + sk, []want{{"SECRET", sk}}},
		{"Authorization: Bearer " + jwt, []want{{"SECRET", jwt}}},
		{"voici la clé :\n" + pem + "\nmerci", []want{{"SECRET", pem}}},
		{"clé AWS AKIAIOSFODNN7EXAMPLE dans le script", []want{{"SECRET", "AKIAIOSFODNN7EXAMPLE"}}},
		{"postgres://admin:Tr0ub4dor3@db.interne:5432/app", []want{{"SECRET", "Tr0ub4dor3"}}},
		{`{"password": "hunter2x"}`, []want{{"SECRET", "hunter2x"}}},
		{"DB_PASSWORD=S3cretValue99", []want{{"SECRET", "S3cretValue99"}}},
		{"mot de passe : Soleil2024!", []want{{"SECRET", "Soleil2024!"}}},
		// Pièges : du code et de la prose, pas des secrets.
		{"password = request.form['password']", nil},
		{"Le mot de passe : comment le changer ?", nil},
		{"token = getToken()", nil},
		{"max_tokens: 4096", nil},
		{"pip install sk-learn-contrib-extensions-package", nil},
		{"password: ${DB_PASSWORD}", nil},
		{"voir https://exemple.fr/page et http://autre.fr", nil},
	}
	for _, c := range cases {
		if got := found(e, c.text); key(got) != key(c.want) {
			t.Errorf("%q\n  obtenu  %s\n  attendu %s", c.text, key(got), key(c.want))
		}
	}
}

func TestDictionary(t *testing.T) {
	e := New([]string{"Diffusion restreinte", "Projet Aurore"})
	got := found(e, "Note en DIFFUSION RESTREINTE sur le projet aurore.")
	exp := []want{{"DICTIONNAIRE", "DIFFUSION RESTREINTE"}, {"DICTIONNAIRE", "projet aurore"}}
	if key(got) != key(exp) {
		t.Errorf("obtenu %s", key(got))
	}
}

// TestCorpus measures recall and precision on the annotated French corpus.
func TestCorpus(t *testing.T) {
	f, err := os.Open("../../testdata/corpus_fr.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	e := New(nil)
	tp, fp, fn, lines := 0, 0, 0, 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		lines++
		var s sample
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			t.Fatalf("ligne %d : %v", lines, err)
		}
		exp := map[string]bool{}
		for _, w := range s.Expect {
			exp[w.Type+"="+w.Value] = true
		}
		for _, g := range found(e, s.Text) {
			k := g.Type + "=" + g.Value
			if exp[k] {
				tp++
				delete(exp, k)
			} else {
				fp++
				t.Logf("faux positif  %s  dans %q", k, s.Text)
			}
		}
		for k := range exp {
			fn++
			t.Logf("manqué        %s  dans %q", k, s.Text)
		}
	}
	recall := float64(tp) / float64(tp+fn)
	precision := float64(tp) / float64(tp+fp)
	t.Logf("%d phrases, %d valeurs : rappel %.1f %%, précision %.1f %%", lines, tp+fn, recall*100, precision*100)
	if recall < 0.99 || precision < 0.97 {
		t.Errorf("seuils non tenus (rappel 99 %%, précision 97 %%)")
	}
}

func longText() string {
	var b strings.Builder
	for i := 0; b.Len() < 20000; i++ {
		fmt.Fprintf(&b, "Bonjour, voici le compte rendu numéro %d de la réunion du 12/05/2024 à 10 h 30. ", i)
		b.WriteString("Le budget de 1 234 567,89 € a été validé pour la commande CMD2024-00017. ")
		if i%20 == 0 {
			b.WriteString("Contact : jean.dupont@exemple.fr, 06 12 34 56 78, IBAN FR76 3000 6000 0112 3456 7890 189. ")
		}
	}
	return b.String()
}

func BenchmarkScan20k(b *testing.B) {
	e := New([]string{"Diffusion restreinte", "Confidentiel"})
	text := longText()
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		e.Scan(text)
	}
}
