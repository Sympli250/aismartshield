package shield

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

// The fields that describe the caller to the upstream are not prompt text:
// rewriting them would break the attribution of requests.
func TestCallerFieldsAreLeftAlone(t *testing.T) {
	b := newBench(t)
	body := `{"model":"gpt-4o","user":"jean.dupont@exemple.fr","metadata":{"user_email":"jean.dupont@exemple.fr"},"messages":[{"role":"user","content":"Bonjour"}]}`
	resp, _ := b.post("/v1/chat/completions", body)
	if resp.StatusCode != 200 || b.received[0] != body {
		t.Fatalf("requête réécrite : %s", b.received[0])
	}
	if got := resp.Header.Get("X-AISS-Actions"); got != "" {
		t.Errorf("X-AISS-Actions = %q", got)
	}
	// Le même mot dans un message reste analysé.
	b.post("/v1/chat/completions", `{"model":"gpt-4o","messages":[{"role":"user","content":"metadata user jean.dupont@exemple.fr"}]}`)
	if strings.Contains(b.received[1], "jean.dupont@exemple.fr") {
		t.Errorf("e-mail d'un message non pseudonymisé : %s", b.received[1])
	}
}

// No field escapes the analysis on its name alone: a sentence under a key
// that usually holds an identifier, an enumeration or a file is analysed.
func TestNoFieldIsSkippedOnItsName(t *testing.T) {
	for _, key := range []string{"detail", "data", "style", "id", "type", "format", "b64_json", "tool_call_id"} {
		b := newBench(t)
		body := fmt.Sprintf(`{"model":"claude","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_01A09q90qw90lq917835lq9","name":"note","input":{%q:"NIR 1 85 05 78 006 084 91"}}]}]}`, key)
		resp, _ := b.post("/v1/messages", body)
		if resp.StatusCode != http.StatusBadRequest || len(b.received) != 0 {
			t.Errorf("clé %q : NIR non bloqué (statut %d)", key, resp.StatusCode)
		}
	}
	// Un identifiant et un fichier en base64 restent ignorés.
	b := newBench(t)
	body := `{"model":"gpt-4o","messages":[{"role":"tool","tool_call_id":"call_0612345678","content":[{"type":"image","data":"` +
		strings.Repeat("QUJD0612345678", 20) + `"}]}]}`
	resp, _ := b.post("/v1/chat/completions", body)
	if resp.StatusCode != 200 || b.received[0] != body {
		t.Errorf("identifiant ou fichier modifié : %d", resp.StatusCode)
	}
}

// Sixteen digits of an IBAN that happen to pass Luhn are not a bank card.
func TestIBANIsNotBlockedAsCard(t *testing.T) {
	b := newBench(t)
	blocked := 0
	for i := 0; i < 200; i++ {
		bban := fmt.Sprintf("30006%05d%013d", i*37%100000, i*7919123+1234567801)
		r := 0
		for _, c := range bban + "152700" { // F=15, R=27, then 00
			r = (r*10 + int(c-'0')) % 97
		}
		raw := fmt.Sprintf("FR%02d%s", 98-r, bban)
		var g []string
		for j := 0; j < len(raw); j += 4 {
			g = append(g, raw[j:min(j+4, len(raw))])
		}
		resp, _ := b.post("/v1/chat/completions", chat("gpt-4o", "Virement sur "+strings.Join(g, " ")+" merci", false))
		if resp.StatusCode != 200 {
			blocked++
		}
	}
	if blocked != 0 {
		t.Errorf("%d IBAN sur 200 bloqués comme cartes bancaires", blocked)
	}
	if n := strings.Count(b.journal(), `"type":"IBAN"`); n != 200 {
		t.Errorf("%d IBAN reconnus sur 200", n)
	}
}

// A file upload is relayed as it comes, whatever its size.
func TestLargeUploadIsRelayed(t *testing.T) {
	b := newBench(t)
	size := 0
	b.reply = func(w http.ResponseWriter, body string) {
		size = len(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"file-1"}`)
	}
	big := "--x\r\n" + strings.Repeat("0123456789abcdef", 3<<20) // 48 Mo
	resp, err := http.Post(b.proxy.URL+"/v1/files", "multipart/form-data; boundary=x", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || size != len(big) {
		t.Errorf("envoi de 48 Mo : statut %d, %d octets reçus sur %d", resp.StatusCode, size, len(big))
	}
	if !strings.Contains(b.journal(), `"event":"unanalyzed"`) {
		t.Error("envoi non noté dans le journal")
	}
}
