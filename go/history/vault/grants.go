// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/jsonstrict"
)

// MaxGrant é a validade máxima de uma concessão (BK-EV04).
const MaxGrant = 8 * time.Hour

// AccessTrailID é o id da trilha de acesso do cofre.
const AccessTrailID = "vault-access"

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// Grant é uma concessão com prazo: quem lê, quem concedeu, qual sessão ("*" = todas), de quando até quando.
type Grant struct {
	ID, To, By, Session, Reason string
	From, Until                 time.Time
}

// Check diz se a concessão vale para reader ler session em now: "ok" ou o motivo (self_grant, too_long, reader,
// scope, not_yet, expired).
func (g Grant) Check(reader, session string, now time.Time) string {
	switch {
	case g.By == g.To:
		return "self_grant"
	case g.Until.Sub(g.From) > MaxGrant || !g.Until.After(g.From):
		return "too_long"
	case reader != g.To:
		return "reader"
	case g.Session != "*" && g.Session != session:
		return "scope"
	case now.Before(g.From):
		return "not_yet"
	case !now.Before(g.Until):
		return "expired"
	}
	return "ok"
}

// NewGrant monta uma concessão que começa em now. Recusa nomes fora da gramática, a si mesmo e mais de 8 horas.
func NewGrant(id, to, by, session, reason string, now time.Time, d time.Duration) (Grant, error) {
	if !nameRe.MatchString(to) || !nameRe.MatchString(by) || (session != "*" && !ValidSession(session)) || strings.TrimSpace(reason) == "" {
		return Grant{}, errors.New("vault: grant needs -to, -by, -session and -reason")
	}
	g := Grant{ID: id, To: to, By: by, Session: session, Reason: reason, From: now, Until: now.Add(d)}
	if r := g.Check(to, session, now); r == "self_grant" || r == "too_long" {
		return Grant{}, errors.New("vault: grant refused: " + r)
	}
	return g, nil
}

// Fields são os campos da linha vault.grant.
func (g Grant) Fields() []audit.Field {
	return []audit.Field{{K: "id", V: g.ID}, {K: "to", V: g.To}, {K: "by", V: g.By}, {K: "session", V: g.Session},
		{K: "from", V: g.From.UTC().Format(time.RFC3339)}, {K: "until", V: g.Until.UTC().Format(time.RFC3339)}, {K: "reason", V: g.Reason}}
}

// AccessLines lê a trilha de acesso do cofre e confere cadeia e checkpoints; trilha quebrada não serve de base para
// concessão nenhuma.
func AccessLines(dir string, keys audit.Keys) ([]string, error) {
	paths, err := filepath.Glob(filepath.Join(dir, AccessTrailID+"-*.log"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return nil, nil
	}
	if rep := audit.VerifyFilesPQ(audit.Genesis(AccessTrailID), paths, keys, false); rep.BrokenAt != 0 {
		return nil, errors.New("vault: access trail does not verify: " + rep.Err)
	}
	var out []string
	for _, p := range paths {
		b, err := os.ReadFile(filepath.Clean(p)) // segmento da trilha de acesso, achado pelo glob
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
			if l != "" {
				out = append(out, l)
			}
		}
	}
	return out, nil
}

// FindGrant acha a concessão pelo id nas linhas da trilha de acesso.
func FindGrant(lines []string, id string) (Grant, bool) {
	for _, l := range lines {
		m, err := jsonstrict.ParseObject(l)
		if err != nil || m["type"] != "vault.grant" || m["id"] != id {
			continue
		}
		s := func(k string) string { v, _ := m[k].(string); return v }
		from, err1 := time.Parse(time.RFC3339, s("from"))
		until, err2 := time.Parse(time.RFC3339, s("until"))
		if err1 != nil || err2 != nil {
			return Grant{}, false
		}
		return Grant{ID: id, To: s("to"), By: s("by"), Session: s("session"), Reason: s("reason"), From: from, Until: until}, true
	}
	return Grant{}, false
}
