// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/reonboard"
)

func reonboardFixture(t *testing.T, conf string, lab bool, extra map[string]string) (func(string) (string, bool), string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "reonboard.json")
	conf = strings.ReplaceAll(conf, "$DIR", dir)
	if err := os.WriteFile(cfgPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	env := map[string]string{"POSSESSIO_REONBOARD_CONFIG": cfgPath}
	for _, n := range []string{"PSEUDONYM", "CODE", "DBSC"} {
		f := filepath.Join(dir, strings.ToLower(n)+".key")
		_ = os.WriteFile(f, []byte(key+"\n"), 0o600)
		env["POSSESSIO_REONBOARD_"+n+"_KEY_FILE"] = f
	}
	for k, v := range extra {
		if v == "" {
			delete(env, k)
		} else {
			env[k] = v
		}
	}
	return func(k string) (string, bool) { v, ok := env[k]; return v, ok }, dir
}

const enrollConf = `{"appName":"Portal","officialAddress":"portal.example.com","rpId":"portal.example.com",
 "origins":["https://portal.example.com"],"loginPath":"/login","sessionCookie":"JSESSIONID",
 "loginField":{"name":"j_username","fold":true,"trim":true},"passwordField":"j_password","enroll":"password",
 "loginPoints":[{"path":"/api/login","field":{"name":"email","format":"json"}}],
 "brand":{"accent":"#123456"},"upstream":{"url":"http://127.0.0.1:1"},"store":{"file":"$DIR/store.json"}}`

func TestReonboardSetupPasswordMode(t *testing.T) {
	lookup, _ := reonboardFixture(t, enrollConf, false, nil)
	var buf bytes.Buffer
	audit := gate.NewJSONDecisionLog(&buf, 16, "")
	defer audit.Close()
	rt, err := reonboardSetup(lookup, false, time.Now, audit)
	if err != nil || rt == nil {
		t.Fatalf("%v", err)
	}
	if !reonboardEnabled(lookup) || rt.host.Requirement() != "reonboard" {
		t.Fatal("módulo não ligado")
	}
	h := http.Header{}
	h.Set("Accept-Language", "pt-BR")
	r := rt.engine.Handle(context.Background(), reonboard.Request{Method: "GET", Path: reonboard.OnboardPrefix + "/start", Header: h, DBSC: "jkt-1"})
	body := string(r.Body)
	if !strings.Contains(body, `name="j_username"`) || !strings.Contains(body, `name="j_password"`) || !strings.Contains(body, "Portal") {
		t.Fatalf("página: %d %s", r.Status, body)
	}
	r = rt.engine.Handle(context.Background(), reonboard.Request{Method: "GET", Path: reonboard.AssetPrefix + "theme.css", Header: http.Header{}})
	if !strings.Contains(string(r.Body), "#123456") {
		t.Fatalf("tema: %s", r.Body)
	}
	if !rt.engine.Answers("POST", "/api/login") {
		t.Fatal("ponto de login declarado não chegou ao motor")
	}
}

func TestReonboardSetupRefusals(t *testing.T) {
	cases := map[string]struct {
		conf  string
		lab   bool
		extra map[string]string
	}{
		"membro desconhecido": {strings.Replace(enrollConf, `"enroll"`, `"enrol":"x","enroll"`, 1), false, nil},
		"memória fora do lab": {strings.Replace(enrollConf, `{"file":"$DIR/store.json"}`, `{"memory":true}`, 1), false, nil},
		"e-mail sem relay":    {strings.Replace(enrollConf, `"enroll":"password"`, `"enroll":"email"`, 1), false, nil},
		"chave no ambiente": {enrollConf, false, map[string]string{"POSSESSIO_REONBOARD_CODE_KEY_FILE": "",
			"POSSESSIO_REONBOARD_CODE_KEY": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))}},
		"chave curta":       {enrollConf, true, map[string]string{"POSSESSIO_REONBOARD_CODE_KEY_FILE": "", "POSSESSIO_REONBOARD_CODE_KEY": "abc"}},
		"diretório em http": {strings.Replace(enrollConf, `"store"`, `"directory":{"url":"http://dir.example/x"},"store"`, 1), false, nil},
		"cor inválida":      {strings.Replace(enrollConf, `#123456`, `red`, 1), false, nil},
		"tipo errado":       {strings.Replace(enrollConf, `"origins":["https://portal.example.com"]`, `"origins":"https://portal.example.com"`, 1), false, nil},
	}
	for name, c := range cases {
		lookup, _ := reonboardFixture(t, c.conf, c.lab, c.extra)
		audit := gate.NewJSONDecisionLog(io.Discard, 16, "")
		if rt, err := reonboardSetup(lookup, c.lab, time.Now, audit); err == nil || rt != nil {
			t.Errorf("%s: aceito", name)
		}
		audit.Close()
	}
	// sem a variável: desligado, sem erro
	if rt, err := reonboardSetup(func(string) (string, bool) { return "", false }, false, time.Now, nil); rt != nil || err != nil {
		t.Fatal("ligou sem configuração")
	}
	// memória no laboratório
	lookup, _ := reonboardFixture(t, strings.Replace(enrollConf, `{"file":"$DIR/store.json"}`, `{"memory":true}`, 1), true, nil)
	audit := gate.NewJSONDecisionLog(io.Discard, 16, "")
	defer audit.Close()
	if _, err := reonboardSetup(lookup, true, time.Now, audit); err != nil {
		t.Fatalf("laboratório: %v", err)
	}
}

func TestReonboardPostureFile(t *testing.T) {
	conf := strings.Replace(enrollConf, `"store"`, `"postureFile":"$DIR/posture.json","store"`, 1)
	lookup, dir := reonboardFixture(t, conf, false, nil)
	review := time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)
	_ = os.WriteFile(filepath.Join(dir, "posture.json"), []byte(`{"posture":"paranoia","owner":"ops","reviewBy":"`+review+`"}`), 0o600)
	audit := gate.NewJSONDecisionLog(io.Discard, 16, "")
	defer audit.Close()
	rt, err := reonboardSetup(lookup, false, time.Now, audit)
	if err != nil {
		t.Fatal(err)
	}
	if !rt.engine.Posture().Paranoid() {
		t.Fatal("postura do arquivo não aplicada")
	}
}

// BK-O95, ST-1111: o modo senha só liga explicitamente, e ao ligar deixa o aviso de risco Alto no log e na trilha.
func TestReonboardPasswordModeRiskWarning(t *testing.T) {
	for _, mode := range []string{"", reonboard.EnrollEmail} {
		if w := enrollRiskWarning(mode); w != "" {
			t.Fatalf("aviso sem o modo senha (%q): %s", mode, w)
		}
	}
	if w := enrollRiskWarning(reonboard.EnrollPassword); !strings.Contains(w, "risco Alto") || !strings.Contains(w, "ST-1111") {
		t.Fatalf("aviso: %q", w)
	}
	var logBuf, auditBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)
	lookup, _ := reonboardFixture(t, enrollConf, false, nil)
	audit := gate.NewJSONDecisionLog(&auditBuf, 16, "")
	if _, err := reonboardSetup(lookup, false, time.Now, audit); err != nil {
		t.Fatal(err)
	}
	audit.Close()
	if !strings.Contains(logBuf.String(), "risco Alto (ST-1111)") || !strings.Contains(auditBuf.String(), "enroll_password_on") {
		t.Fatalf("log %q trilha %q", logBuf.String(), auditBuf.String())
	}
	// sem "enroll" na configuração o padrão é o e-mail: sem aviso
	logBuf.Reset()
	lookup, _ = reonboardFixture(t, strings.Replace(enrollConf, `"enroll":"password",`, "", 1), false, nil)
	audit = gate.NewJSONDecisionLog(io.Discard, 16, "")
	defer audit.Close()
	_, _ = reonboardSetup(lookup, false, time.Now, audit)
	if strings.Contains(logBuf.String(), "risco Alto") {
		t.Fatalf("aviso no padrão: %s", logBuf.String())
	}
}
