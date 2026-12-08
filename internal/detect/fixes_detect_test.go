package detect

import (
	"strings"
	"testing"
)

// Tests des correctifs de la revue du 8 décembre 2026 (détecteurs).

func has(t *testing.T, text string, typ Type, value string) {
	t.Helper()
	for _, m := range New(nil).Scan(text) {
		if m.Type == typ && text[m.Start:m.End] == value {
			return
		}
	}
	t.Errorf("%s %q non détecté dans %q : %v", typ, value, text, found(New(nil), text))
}

func hasNot(t *testing.T, text string, typ Type) {
	t.Helper()
	for _, m := range New(nil).Scan(text) {
		if m.Type == typ {
			t.Errorf("%s détecté à tort dans %q : %q", typ, text, text[m.Start:m.End])
		}
	}
}

func TestRegressionNIRGluedToLabel(t *testing.T) {
	has(t, "NIR185057800608491", NIR, "185057800608491")
	has(t, "nss185057800608491 merci", NIR, "185057800608491")
	hasNot(t, "CMD2024", Card)
}

func TestGluedGroupOnlyIsDropped(t *testing.T) {
	has(t, "Paiement carte 4111 1111 1111 1111 3DS validé", Card, "4111 1111 1111 1111")
	has(t, "NIR 1 85 05 78 006 084 91 2e étage", NIR, "1 85 05 78 006 084 91")
	has(t, "Rappelez le 06 12 34 56 78 9h-18h", Phone, "06 12 34 56 78")
	has(t, "commande CMD2024 4111 1111 1111 1111", Card, "4111 1111 1111 1111")
	has(t, "client A12 185057800608491", NIR, "185057800608491")
}

func TestRegressionSiretContextWindow(t *testing.T) {
	far := "Pour le dossier de cession de la branche, le SIRET est le suivant, merci de me confirmer le numéro : 732 829 320 00009"
	has(t, far, SIRET, "732 829 320 00009")
	// Une phrase précédente ne donne pas de contexte.
	hasNot(t, "Le SIRET viendra plus tard. Voici le code 732829320", SIREN)
	// « rcs » à l'intérieur d'un mot n'est pas un contexte.
	hasNot(t, "les arcs de la place 732829320", SIREN)
	has(t, "R.C.S. Paris 732 829 320", SIREN, "732 829 320")
	has(t, "la société 732829320 est immatriculée", SIREN, "732829320")
}

func TestLongNumberRuns(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 30; i++ {
		b.WriteString("1 ")
	}
	b.WriteString("4111 1111 1111 1111")
	has(t, b.String(), Card, "4111 1111 1111 1111")
}

func TestSeparatorsTabAndDoubleSpace(t *testing.T) {
	has(t, "carte 4111\t1111\t1111\t1111", Card, "4111\t1111\t1111\t1111")
	has(t, "carte 4111  1111  1111  1111", Card, "4111  1111  1111  1111")
}

func TestPhoneTrunkZero(t *testing.T) {
	has(t, "appelez le +33 (0)6 12 34 56 78 demain", Phone, "+33 (0)6 12 34 56 78")
}

func TestURLPasswordWithAt(t *testing.T) {
	text := "postgres://admin:P@ssw0rd!2024@db.local/app"
	has(t, text, Secret, "P@ssw0rd!2024")
	has(t, "mysql://root:Motdepasse@2024@db/app", Secret, "Motdepasse@2024")
}

func TestAccentedEmail(t *testing.T) {
	has(t, "écrire à rené.dupont@exemple.fr", Email, "rené.dupont@exemple.fr")
	has(t, "«jean@exemple.fr»", Email, "jean@exemple.fr")
}

func TestResolveByRank(t *testing.T) {
	text := "contact aurore@exemple.fr"
	e := New([]string{"aurore"})
	all := e.ScanAll(text)
	// Le terme du dictionnaire, plus strict, l'emporte sur l'e-mail.
	got := Resolve(all, func(ty Type) int {
		if ty == Dict {
			return 4
		}
		return 0
	})
	if len(got) != 1 || got[0].Type != Dict {
		t.Errorf("chevauchement mal arbitré : %v", got)
	}
	// Sans rang, la priorité des détecteurs garde l'e-mail.
	if got := e.Scan(text); len(got) != 1 || got[0].Type != Email {
		t.Errorf("arbitrage par défaut : %v", got)
	}
}
