// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/keys"
)

// Signing keys (S-0045, BK-KM30..KM39). The console reads, read-only, the
// software-key risk acceptance (/etc/possessio/risk/software-risk.json) and
// the headers of the encrypted .softkms files. While any key lives in
// software, every screen shows a fixed banner. Choosing the virtual KMS here
// shows the full risk text, requires "I agree with the risk", records who and
// when in the console's signed trail and hands the admin the commands to run
// on the server (decision of 2026-12-01: the console checks and generates
// file and command; an admin applies them). The migration wizard builds the
// per-provider plan from go/keys; nothing here talks to a cloud or holds a key.
//
// Acceptances recorded on the server (installer or possessio-keys) are
// copied into the console's signed trail the first time the console sees
// them, with who and when, so the trail has every acceptance.

const keysSeenFile = "keys-seen"

type keysState struct {
	Configured bool               `json:"configured"`
	Software   bool               `json:"software"`
	Valid      bool               `json:"valid"`
	Problem    string             `json:"problem,omitempty"`
	Acceptance *keys.Acceptance   `json:"acceptance,omitempty"`
	Keys       []keys.SoftKeyInfo `json:"keys"`
}

// softwareKeys reads the acceptance and the key headers. A missing
// acceptance file means no key in software unless a .softkms file exists.
func (s *Server) softwareKeys() keysState {
	st := keysState{Configured: s.cfg.KeysRisk != "" || s.cfg.KeysDir != "", Keys: []keys.SoftKeyInfo{}}
	if s.cfg.KeysRisk != "" {
		a, err := keys.ReadAcceptance(s.cfg.KeysRisk)
		switch {
		case err == nil:
			st.Acceptance, st.Software, st.Valid = a, true, true
			for _, p := range a.Purposes {
				if err := a.Covers(p); err != nil {
					st.Valid, st.Problem = false, "risk_text_changed"
				}
			}
			s.recordAcceptance(a)
		case errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "no such file"):
		default:
			st.Software, st.Problem = true, "acceptance_unreadable"
		}
	}
	if s.cfg.KeysDir != "" {
		if ents, err := os.ReadDir(filepath.Clean(s.cfg.KeysDir)); err == nil {
			for _, e := range ents {
				if !strings.HasSuffix(e.Name(), ".softkms") {
					continue
				}
				if info, err := keys.InspectSoftKey(filepath.Join(s.cfg.KeysDir, e.Name())); err == nil {
					st.Keys = append(st.Keys, info)
					st.Software = true
					if st.Acceptance == nil {
						st.Problem = "no_acceptance"
					}
				}
			}
		}
	}
	sort.Slice(st.Keys, func(i, j int) bool { return st.Keys[i].Purpose < st.Keys[j].Purpose })
	return st
}

// recordAcceptance copies a server-side acceptance into the signed trail once.
func (s *Server) recordAcceptance(a *keys.Acceptance) {
	raw, _ := json.Marshal(a)
	h := sha256.Sum256(raw)
	id := hex.EncodeToString(h[:])
	seen := filepath.Join(s.cfg.StateDir, keysSeenFile)
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if b, err := os.ReadFile(filepath.Clean(seen)); err == nil && strings.Contains(string(b), id) { // estado da própria console
		return
	}
	fields := []audit.Field{{K: "result", V: "ok"}, {K: "accepted_by", V: a.AcceptedBy}, {K: "accepted_at", V: a.AcceptedAt},
		{K: "via", V: a.Via}, {K: "backend", V: a.Backend}, {K: "purposes", V: strings.Join(a.Purposes, ",")}, {K: "risk_sha256", V: a.RiskSHA256}}
	if _, err := s.trail.Append("console.keys_risk_recorded", fields); err != nil {
		return // tenta de novo na próxima leitura
	}
	fh, err := os.OpenFile(filepath.Clean(seen), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // estado da própria console
	if err == nil {
		_, _ = fh.Write([]byte(id + "\n"))
		_ = fh.Close()
	}
}

func (s *Server) keysView(w http.ResponseWriter, r *http.Request, _ string) {
	st := s.softwareKeys()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"state": st, "risk_title": keys.RiskTitle, "risk_text": keys.RiskText, "risk_sha256": keys.RiskTextSHA256(),
		"purposes": keys.Purposes, "providers": providersView(),
	})
}

func providersView() []map[string]interface{} {
	out := []map[string]interface{}{}
	for _, p := range keys.Providers {
		out = append(out, map[string]interface{}{"id": p.ID, "label": p.Label, "tiers": p.Tiers, "params": keys.PlanParamNames(p.ID)})
	}
	return out
}

// keysAccept: an admin marked "I agree with the risk" for the listed
// purposes. The console records it and returns the commands; it writes no
// file outside its own state.
func (s *Server) keysAccept(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	var in struct {
		Accepted   bool
		RiskSHA256 string
		Purposes   []string
		Backend    string
	}
	m, ok := strictBody(r, "accepted", "risk_sha256", "purposes", "backend")
	if ok {
		in.Accepted, _ = m["accepted"].(bool)
		in.RiskSHA256, _ = m["risk_sha256"].(string)
		in.Backend, _ = m["backend"].(string)
		in.Purposes, ok = strList(m["purposes"], 3)
	}
	if !ok {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if !in.Accepted {
		fail(w, http.StatusBadRequest, "not_accepted")
		return
	}
	if in.RiskSHA256 != keys.RiskTextSHA256() {
		fail(w, http.StatusConflict, "risk_text_changed")
		return
	}
	now := s.cfg.Now()
	ref := "console:" + now.UTC().Format("20060102T150405Z")
	a, err := keys.NewAcceptance(op, "console", in.Backend, in.Purposes, ref, now)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid")
		return
	}
	s.logMu.Lock()
	_, terr := s.trail.Append("console.keys_risk_accepted", []audit.Field{{K: "result", V: "ok"}, {K: "operator", V: op},
		{K: "backend", V: a.Backend}, {K: "purposes", V: strings.Join(a.Purposes, ",")}, {K: "risk_sha256", V: a.RiskSHA256}, {K: "ref", V: ref}})
	s.logMu.Unlock()
	if terr != nil {
		fail(w, http.StatusInternalServerError, "trail")
		return
	}
	img := "\"$POSSESSIO_GATE_IMAGE\""
	// Como root no servidor, sem rede; o gate (uid 65532) lê as chaves; o aceite (0644) vai para o diretório que
	// a console e o gate montam só leitura.
	run := "docker run --rm --network none --user 0:0 -v /etc/possessio/keys:/etc/possessio/keys -v /etc/possessio/risk:/etc/possessio/risk --entrypoint /possessio-keys " + img
	cmds := []string{"install -d -m 0755 /etc/possessio/risk"}
	if a.Backend == "softkms" {
		cmds = append(cmds, "install -d -m 0700 -o 65532 -g 65532 /etc/possessio/keys",
			"[ -f /etc/possessio/keys/softkms-pass ] || (umask 077; openssl rand -base64 36 > /etc/possessio/keys/softkms-pass)")
		for _, p := range a.Purposes {
			cmds = append(cmds, run+" generate --purpose "+p+" --out /etc/possessio/keys/"+p+".softkms --passphrase-file /etc/possessio/keys/softkms-pass")
		}
		cmds = append(cmds, "chown 65532:65532 /etc/possessio/keys/*.softkms /etc/possessio/keys/softkms-pass && chmod 0400 /etc/possessio/keys/*.softkms /etc/possessio/keys/softkms-pass")
		for _, p := range a.Purposes {
			if p == keys.PurposeGateAssertion {
				cmds = append(cmds, "grep -q '^POSSESSIO_GATE_ASSERTION_KEY=' /etc/possessio/host.env || echo 'POSSESSIO_GATE_ASSERTION_KEY=softkms:file=/etc/possessio/keys/gate-assertion.softkms;passphrase-file=/etc/possessio/keys/softkms-pass;risk=/etc/possessio/risk/software-risk.json' >> /etc/possessio/host.env")
			}
		}
	}
	cmds = append(cmds, run+" accept-risk --by "+op+" --via console --ref "+ref+" --backend "+a.Backend+" --purposes "+strings.Join(a.Purposes, ",")+
		" --out /etc/possessio/risk/software-risk.json --i-accept")
	writeJSON(w, http.StatusOK, map[string]interface{}{"recorded": true, "ref": ref, "accepted_by": op, "accepted_at": a.AcceptedAt, "commands": cmds})
}

// keysPlan builds one provider's migration plan for one key.
func (s *Server) keysPlan(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	var in struct {
		Provider, Tier, Purpose string
		Params                  map[string]string
	}
	m, ok := strictBody(r, "provider", "tier", "purpose", "params")
	if ok {
		in.Provider, _ = m["provider"].(string)
		in.Tier, _ = m["tier"].(string)
		in.Purpose, _ = m["purpose"].(string)
		in.Params = map[string]string{}
		if p, has := m["params"]; has {
			pm, isMap := p.(map[string]any)
			ok = isMap && len(pm) <= 16
			for k, v := range pm {
				sv, isStr := v.(string)
				ok = ok && isStr
				in.Params[k] = sv
			}
		}
	}
	if !ok {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	pl, err := keys.MigrationPlan(in.Provider, in.Tier, in.Purpose, keys.PlanParams(in.Params))
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid")
		return
	}
	s.audit("keys_migration_planned", op, "ok", in.Provider+"/"+in.Tier+"/"+in.Purpose)
	writeJSON(w, http.StatusOK, map[string]interface{}{"plan": pl, "text": keys.PlanText(pl),
		"file": "possessio-migracao-" + in.Purpose + "-" + in.Provider + "-" + in.Tier + ".sh"})
}

// strictBody lê o corpo (já limitado pelo guard) com jsonstrict: membro duplicado, sobra depois do objeto e
// membro desconhecido são recusados.
func strictBody(r *http.Request, allowed ...string) (map[string]any, bool) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, false
	}
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return nil, false
	}
	known := map[string]bool{}
	for _, k := range allowed {
		known[k] = true
	}
	for k := range m {
		if !known[k] {
			return nil, false
		}
	}
	return m, true
}

func strList(v any, max int) ([]string, bool) {
	l, ok := v.([]any)
	if !ok || len(l) > max {
		return nil, false
	}
	out := make([]string, 0, len(l))
	for _, e := range l {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}
