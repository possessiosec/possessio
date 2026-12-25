// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/server"
	"possessiosec.com/possessio/go/telemetry"
)

// OCSFVersion é a versão do esquema OCSF que o formato "ocsf" segue (BK-T90): v1.10.0.
const OCSFVersion = "1.10.0"

// Classes OCSF usadas (BK-T91).
const (
	ocsfBase      = 0    // Base Event, categoria 0
	ocsfDetection = 2004 // Detection Finding, categoria 2 (Findings)
	ocsfHTTP      = 4002 // HTTP Activity, categoria 4 (Network Activity)
)

// ocsfClassOf escolhe a classe pelo tipo: a decisão do gate é atividade HTTP; casamento do WAF, alarmes e quebras de
// cadeia são achados de detecção; o resto (mudança de modo, checkpoints, sync, painel) sai como Base Event, sem
// inventar uma classe que o evento não preenche.
func ocsfClassOf(t string) int {
	switch t {
	case "gate.decision":
		return ocsfHTTP
	case "waf.match", "waf.alarm", "sensor.bypass_detected", "sensor.alarm", "fence.alarm", "tetragon.process_kprobe",
		"audit.chain_broken", "history.source_chain_broken", "history.purge_failed", "egress.finding":
		return ocsfDetection
	}
	return ocsfBase
}

// ocsfSeverity leva 0..7 do syslog para severity_id do OCSF (1 Informational a 6 Fatal).
func ocsfSeverity(s telemetry.Severity) (int, string) {
	switch {
	case s <= telemetry.Emergency:
		return 6, "Fatal"
	case s <= telemetry.Critical:
		return 5, "Critical"
	case s == telemetry.Error:
		return 4, "High"
	case s == telemetry.Warning:
		return 3, "Medium"
	case s == telemetry.Notice:
		return 2, "Low"
	}
	return 1, "Informational"
}

// httpMethods é o activity_id da HTTP Activity pelo método.
var httpMethods = map[string]int{"CONNECT": 1, "DELETE": 2, "GET": 3, "HEAD": 4, "OPTIONS": 5, "POST": 6, "PUT": 7, "TRACE": 8, "PATCH": 9}

// ojson escreve um objeto JSON com membros na ordem em que entram; valores já vêm escapados.
type ojson struct {
	b     strings.Builder
	first []bool
}

func (o *ojson) open() { o.b.WriteByte('{'); o.first = append(o.first, true) }
func (o *ojson) close() {
	o.b.WriteByte('}')
	o.first = o.first[:len(o.first)-1]
}
func (o *ojson) key(k string) {
	if !o.first[len(o.first)-1] {
		o.b.WriteByte(',')
	}
	o.first[len(o.first)-1] = false
	o.b.WriteString(server.Quote(k))
	o.b.WriteByte(':')
}
func (o *ojson) str(k, v string) {
	if v == "" {
		return
	}
	o.key(k)
	o.b.WriteString(server.Quote(v))
}
func (o *ojson) num(k string, v int64) { o.key(k); o.b.WriteString(strconv.FormatInt(v, 10)) }
func (o *ojson) boolean(k string, v bool) {
	o.key(k)
	o.b.WriteString(strconv.FormatBool(v))
}
func (o *ojson) obj(k string) { o.key(k); o.open() }
func (o *ojson) any(k string, v any) {
	switch x := v.(type) {
	case string:
		o.key(k)
		o.b.WriteString(server.Quote(x))
	case int64:
		o.num(k, x)
	case bool:
		o.boolean(k, x)
	}
}

// OCSF é o evento no esquema OCSF 1.10.0, numa linha (BK-T90..T94). Os atributos do catálogo que não têm lugar na
// classe vão para unmapped com o nome do catálogo; os pseudônimos continuam pseudônimos (BK-T22). Nada entra aqui que
// não esteja no evento limpo.
func OCSF(e telemetry.Event) string {
	class := ocsfClassOf(e.Type)
	sevID, sevName := ocsfSeverity(e.Severity)
	used := map[string]bool{}
	attr := func(k string) (any, bool) {
		v, ok := e.Attrs[k]
		if ok {
			used[k] = true
		}
		return v, ok
	}
	attrStr := func(k string) string {
		v, _ := attr(k)
		s, _ := v.(string)
		return s
	}
	o := &ojson{}
	o.open()
	var category, activity int
	var categoryName, className, activityName string
	security := false
	var actionID, dispositionID int
	switch class {
	case ocsfHTTP:
		category, categoryName, className = 4, "Network Activity", "HTTP Activity"
		m := strings.ToUpper(attrStr("method"))
		activity = httpMethods[m]
		activityName = "Unknown"
		if activity == 0 && m != "" {
			activity, activityName = 99, "Other"
		} else if activity != 0 {
			activityName = strings.ToUpper(m[:1]) + strings.ToLower(m[1:])
		}
		security = true
		// decision desconhecida não some: fica em unmapped
		dec, _ := e.Attrs["decision"].(string)
		switch dec {
		case "allow", "respond":
			actionID, dispositionID = 1, 1 // Allowed, Allowed
		case "monitor-allow":
			actionID, dispositionID = 1, 17 // Allowed, Logged: passou em monitor com checagem recusada
		case "challenge":
			actionID, dispositionID = 2, 23 // Denied, Challenge
		case "deny":
			actionID, dispositionID = 2, 2 // Denied, Blocked
		}
		if actionID != 0 {
			used["decision"] = true
		}
	case ocsfDetection:
		category, categoryName, className = 2, "Findings", "Detection Finding"
		activity, activityName = 1, "Create"
		if e.Type == "waf.match" {
			security = true
			if v, _ := attr("interrupted"); v == true {
				actionID, dispositionID = 2, 2 // Denied, Blocked
			} else {
				actionID, dispositionID = 3, 15 // Observed, Detected
			}
		}
	default:
		category, categoryName, className = 0, "Uncategorized", "Base Event"
		activity, activityName = 99, "Other"
	}
	o.num("class_uid", int64(class))
	o.str("class_name", className)
	o.num("category_uid", int64(category))
	o.str("category_name", categoryName)
	o.num("activity_id", int64(activity))
	o.str("activity_name", activityName)
	o.num("type_uid", int64(class*100+activity))
	o.str("type_name", className+": "+activityName)
	o.num("time", e.TS.UnixMilli())
	o.num("severity_id", int64(sevID))
	o.str("severity", sevName)
	statusID, status := 0, "Unknown"
	switch e.Outcome {
	case "success", "allow", "allowed", "ok":
		statusID, status = 1, "Success"
	case "failure", "deny", "denied", "error", "refused":
		statusID, status = 2, "Failure"
	case "":
	default:
		statusID, status = 99, "Other"
	}
	if class == ocsfHTTP {
		dec, _ := e.Attrs["decision"].(string)
		switch dec {
		case "allow", "respond":
			statusID, status = 1, "Success"
		case "deny", "challenge", "monitor-allow":
			statusID, status = 2, "Failure"
		}
	}
	o.num("status_id", int64(statusID))
	o.str("status", status)
	o.str("status_detail", e.Reason)
	o.str("message", e.Type)
	o.obj("metadata")
	o.str("version", OCSFVersion)
	o.obj("product")
	o.str("name", "Possessio")
	o.str("vendor_name", "Possessio")
	o.str("version", ProductVersion)
	if e.Source != "" {
		o.obj("feature")
		o.str("name", e.Source)
		o.close()
	}
	o.close()
	o.str("uid", e.ID)
	o.str("event_code", e.Type)
	o.str("log_name", "possessio.telemetry")
	o.str("tenant_uid", e.Tenant)
	if security {
		o.key("profiles")
		o.b.WriteString(`["security_control"]`)
	}
	o.close()
	if security && actionID != 0 {
		o.num("action_id", int64(actionID))
		o.str("action", [...]string{"Unknown", "Allowed", "Denied", "Observed"}[actionID])
		o.num("disposition_id", int64(dispositionID))
		o.str("disposition", map[int]string{1: "Allowed", 2: "Blocked", 15: "Detected", 17: "Logged", 23: "Challenge"}[dispositionID])
	}
	if e.Host != "" {
		o.obj("device")
		o.str("hostname", e.Host)
		o.num("type_id", 0)
		o.close()
	}
	switch class {
	case ocsfHTTP:
		if m, rid := attrStr("method"), attrStr("rid"); m != "" || rid != "" {
			o.obj("http_request")
			o.str("http_method", m) // o gate já grava o método em maiúsculas
			o.str("uid", rid)
			o.close()
		}
		o.obj("http_response")
		code, _ := attr("status")
		c, _ := code.(int64)
		o.num("code", c)
		o.close()
	case ocsfDetection:
		o.obj("finding_info")
		o.str("uid", e.ID)
		title := e.Type
		if e.Reason != "" {
			title += ": " + e.Reason
		}
		o.str("title", title)
		o.key("types")
		o.b.WriteString("[" + server.Quote(e.Type) + "]")
		if rules := attrStr("rules"); rules != "" {
			o.obj("analytic")
			o.str("uid", rules)
			o.num("type_id", 1) // Rule
			o.str("type", "Rule")
			o.close()
		}
		o.close()
		if e.Type == "waf.match" {
			o.boolean("is_alert", true)
		}
	}
	// o que o OCSF não tem campo para guardar sai em unmapped, com os nomes do evento possessio.telemetry/1
	rest := []string{}
	for _, k := range e.AttrKeys() {
		if !used[k] {
			rest = append(rest, k)
		}
	}
	if len(rest) > 0 || e.Component != "" || e.Outcome != "" {
		o.obj("unmapped")
		o.str("component", e.Component)
		o.str("outcome", e.Outcome)
		for _, k := range rest {
			o.any(k, e.Attrs[k])
		}
		o.close()
	}
	o.close()
	return o.b.String()
}
