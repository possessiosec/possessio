// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"encoding/json"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/telemetry"
)

// Atributos obrigatórios do OCSF 1.10.0 por classe (BK-T91): comuns a toda classe e os de cada uma.
var ocsfRequired = map[int][]string{
	0:    {"activity_id", "category_uid", "class_uid", "metadata", "severity_id", "time", "type_uid"},
	2004: {"activity_id", "category_uid", "class_uid", "metadata", "severity_id", "time", "type_uid", "finding_info"},
	4002: {"activity_id", "category_uid", "class_uid", "metadata", "severity_id", "time", "type_uid"},
}

func ocsfOf(t *testing.T, e telemetry.Event) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(OCSF(e)), &m); err != nil {
		t.Fatalf("%s: OCSF não é JSON: %v", e.Type, err)
	}
	return m
}

func num(m map[string]any, k string) int { f, _ := m[k].(float64); return int(f) }

// BK-T90, BK-T91, BK-T92, BK-T93, BK-T94: todo tipo do catálogo sai num evento OCSF com os obrigatórios da classe, type_uid = class_uid × 100 +
// activity_id, metadata com produto e versão fixada (ST-889), e nenhum atributo do catálogo se perde (ST-887).
func TestOCSFEveryCatalogType(t *testing.T) {
	for typ, spec := range telemetry.Catalog {
		e := telemetry.Event{ID: "id-1", Tenant: "t", Source: spec.Source, Type: typ, TS: at, Severity: spec.Default,
			Outcome: "deny", Reason: "r.X", Host: "h1", Attrs: map[string]any{}}
		for k, kind := range spec.Attrs {
			switch kind {
			case telemetry.Int:
				e.Attrs[k] = int64(7)
			case telemetry.Bool:
				e.Attrs[k] = true
			default:
				e.Attrs[k] = "v-" + k
			}
		}
		m := ocsfOf(t, e)
		class := num(m, "class_uid")
		req, ok := ocsfRequired[class]
		if !ok {
			t.Fatalf("%s: classe %d fora das três usadas", typ, class)
		}
		for _, k := range req {
			if _, has := m[k]; !has {
				t.Errorf("%s: falta %s", typ, k)
			}
		}
		if num(m, "type_uid") != class*100+num(m, "activity_id") {
			t.Errorf("%s: type_uid %d", typ, num(m, "type_uid"))
		}
		if num(m, "time") != int(at.UnixMilli()) {
			t.Errorf("%s: time", typ)
		}
		md := m["metadata"].(map[string]any)
		p := md["product"].(map[string]any)
		if md["version"] != OCSFVersion || p["name"] != "Possessio" || p["version"] != ProductVersion || md["uid"] != "id-1" || md["tenant_uid"] != "t" {
			t.Errorf("%s: metadata %v", typ, md)
		}
		if class == 4002 && m["http_request"] == nil && m["http_response"] == nil {
			t.Errorf("%s: HTTP Activity sem http_request nem http_response", typ)
		}
		if class == 2004 {
			if fi, _ := m["finding_info"].(map[string]any); fi["uid"] == nil {
				t.Errorf("%s: finding_info sem uid", typ)
			}
		}
		// cada atributo do catálogo aparece em algum lugar do evento (mapeado ou em unmapped)
		raw := OCSF(e)
		for k, v := range e.Attrs {
			if s, ok := v.(string); ok && !strings.Contains(raw, s) {
				t.Errorf("%s: atributo %s sumiu", typ, k)
			}
		}
	}
}

// BK-T93: a decisão do gate vira HTTP Activity com o método, o status e a ação do perfil security_control; monitor-allow
// e desafio têm disposição própria e não se confundem com passagem limpa ou bloqueio (ST-888).
func TestOCSFGateDecision(t *testing.T) {
	cases := []struct {
		decision, method      string
		activity, action, dis int
		status                int
	}{
		{"allow", "GET", 3, 1, 1, 1},
		{"monitor-allow", "POST", 6, 1, 17, 2},
		{"deny", "PATCH", 9, 2, 2, 2},
		{"challenge", "PROPFIND", 99, 2, 23, 2},
	}
	for _, c := range cases {
		e := sample()
		e.Attrs = map[string]any{"decision": c.decision, "method": c.method, "status": int64(403), "rid": "r-1", "jkt": "p1:abc"}
		m := ocsfOf(t, e)
		if num(m, "class_uid") != 4002 || num(m, "category_uid") != 4 || num(m, "activity_id") != c.activity {
			t.Errorf("%s: classe %v atividade %v", c.decision, m["class_uid"], m["activity_id"])
		}
		if num(m, "action_id") != c.action || num(m, "disposition_id") != c.dis || num(m, "status_id") != c.status {
			t.Errorf("%s: action %v disposition %v status %v", c.decision, m["action_id"], m["disposition_id"], m["status_id"])
		}
		if r := m["http_response"].(map[string]any); num(r, "code") != 403 {
			t.Errorf("%s: code %v", c.decision, r["code"])
		}
		if u := m["unmapped"].(map[string]any); u["jkt"] != "p1:abc" {
			t.Errorf("%s: pseudônimo %v", c.decision, u["jkt"])
		}
		if p, _ := m["metadata"].(map[string]any)["profiles"].([]any); len(p) != 1 || p[0] != "security_control" {
			t.Errorf("%s: profiles %v", c.decision, p)
		}
	}
}

// O WAF que interrompe vira achado bloqueado; o que só observa, detectado. A severidade segue a do syslog.
func TestOCSFWafAndSeverity(t *testing.T) {
	e := telemetry.Event{ID: "w", Source: "waf", Type: "waf.match", TS: at, Severity: telemetry.Warning,
		Attrs: map[string]any{"interrupted": true, "rules": "942100", "client_ip": "p1:ip"}}
	m := ocsfOf(t, e)
	if num(m, "class_uid") != 2004 || num(m, "disposition_id") != 2 || num(m, "severity_id") != 3 || m["is_alert"] != true {
		t.Fatalf("waf interrompido: %v", m)
	}
	if a := m["finding_info"].(map[string]any)["analytic"].(map[string]any); a["uid"] != "942100" {
		t.Fatalf("analytic %v", a)
	}
	e.Attrs["interrupted"] = false
	if m := ocsfOf(t, e); num(m, "disposition_id") != 15 || num(m, "action_id") != 3 {
		t.Fatalf("waf observado: %v", m)
	}
	for sev, want := range map[telemetry.Severity]int{telemetry.Emergency: 6, telemetry.Alert: 5, telemetry.Critical: 5,
		telemetry.Error: 4, telemetry.Warning: 3, telemetry.Notice: 2, telemetry.Info: 1, telemetry.Debug: 1} {
		e.Severity = sev
		if got := num(ocsfOf(t, e), "severity_id"); got != want {
			t.Errorf("severidade %v: %d, esperado %d", sev, got, want)
		}
	}
}
