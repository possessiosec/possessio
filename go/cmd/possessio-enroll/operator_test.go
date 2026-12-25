// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const cliID = "-Zk3v9Qp_7sT1aBcD2eF4g" // o id é base64url: pode começar com hífen

// BK-CD82; ST-1196, ST-1197: um pedido só, com aparelho, ação, operador e pedido; só a confirmação do serviço para
// este aparelho e esta ação conta como feito.
func TestOperatorCommand(t *testing.T) {
	var path, body string
	reply, status := "", 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		path, body = r.Method+" "+r.URL.Path, string(b)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	run := func(addr string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		return operatorCommand(args, addr, &out, &errOut), out.String(), errOut.String()
	}
	args := []string{"revoke", "-device=" + cliID, "-by=ana", "-request=cli-1"}

	reply = `{"device_id":"` + cliID + `","action":"revoke"}`
	if rc, out, _ := run(addr, args...); rc != 0 || out != "ok revoke "+cliID+"\n" {
		t.Fatalf("%d %q", rc, out)
	}
	if path != "POST /v1/operator/devices/"+cliID+"/revoke" || body != `{"actor":"ana","request_id":"cli-1"}` {
		t.Fatalf("%s %s", path, body)
	}
	for name, c := range map[string]struct {
		status int
		reply  string
		want   string
	}{
		"desconhecido":     {404, `{"error":"enrollment_refused","reason":"DEVICE_UNKNOWN"}`, "refused DEVICE_UNKNOWN\n"},
		"estado":           {409, `{"error":"enrollment_refused","reason":"DEVICE_NOT_ACTIVE"}`, "refused DEVICE_NOT_ACTIVE\n"},
		"outro aparelho":   {200, `{"device_id":"outro","action":"revoke"}`, "refused unavailable.HTTP_200\n"},
		"outra ação":       {200, `{"device_id":"` + cliID + `","action":"resume"}`, "refused unavailable.HTTP_200\n"},
		"não é JSON":       {200, "ok", "refused unavailable.HTTP_200\n"},
		"texto na recusa":  {503, `{"reason":"a\nok revoke"}`, "refused unavailable.HTTP_503\n"},
		"redirecionamento": {302, `{}`, "refused unavailable.HTTP_302\n"},
	} {
		status, reply = c.status, c.reply
		if rc, out, errOut := run(addr, args...); rc != 1 || out != "" || errOut != c.want {
			t.Errorf("%s: %d %q %q", name, rc, out, errOut)
		}
	}

	path = ""
	for name, a := range map[string][]string{
		"sem ação":         {},
		"ação de fora":     {"enroll", "-device=" + cliID, "-by=ana", "-request=r"},
		"id curto":         {"revoke", "-device=abc", "-by=ana", "-request=r"},
		"id com caminho":   {"revoke", "-device=../../v1/devices/aaaaaaaa", "-by=ana", "-request=r"},
		"sem operador":     {"revoke", "-device=" + cliID, "-request=r"},
		"argumento a mais": {"revoke", "-device=" + cliID, "-by=ana", "-request=r", "outro"},
	} {
		if rc, _, _ := run(addr, a...); rc != 2 || path != "" {
			t.Errorf("%s: %d %q", name, rc, path)
		}
	}
	if rc, _, _ := run("192.0.2.1:9444", args...); rc != 2 {
		t.Errorf("fora do loopback: %d", rc)
	}
	srv.Close()
	if rc, _, errOut := run(addr, args...); rc != 1 || errOut != "refused unavailable.SERVICE\n" {
		t.Errorf("serviço fora do ar: %d %q", rc, errOut)
	}
}
