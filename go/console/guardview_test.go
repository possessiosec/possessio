// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/console/traffic"
	"possessiosec.com/possessio/go/guard"
)

const dvwaContract = `{"format":"possessio-guard/1","application":"dvwa","release":"1.0","contract_set":"partial",
"routes":[{"method":"GET","path":"/items","query":{"page":{"type":"integer","minimum":1,"maximum":99}}}]}`

type guardOut struct {
	Configured bool               `json:"configured"`
	File       string             `json:"file"`
	Sequence   int64              `json:"sequence"`
	InForce    bool               `json:"in_force"`
	Alarm      *traffic.GuardFile `json:"alarm"`
	Apps       []guardApp         `json:"apps"`
}

type guardPreviewOut struct {
	Command, Rollback, Error, Detail, Name string
	Wider                                  []string
	LeavesEnforce                          bool `json:"leaves_enforce"`
}

type guardRig struct {
	*rig
	ck  *http.Cookie
	dir string
	key *ecdsa.PrivateKey
}

func newGuardRig(t *testing.T) *guardRig {
	t.Helper()
	r, ck := newAppsRig(t)
	g := &guardRig{rig: r, ck: ck, dir: t.TempDir()}
	var err error
	if g.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&g.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	g.put(guard.LocalPublicKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	r.srv.cfg.GuardDir = g.dir
	return g
}

func (g *guardRig) put(name string, b []byte) {
	g.t.Helper()
	if err := os.WriteFile(filepath.Join(g.dir, name), b, 0o600); err != nil {
		g.t.Fatal(err)
	}
}

func (g *guardRig) sign(f *guard.LocalFile) {
	g.t.Helper()
	h := sha256.Sum256(f.Bytes())
	sig, err := ecdsa.SignASN1(rand.Reader, g.key, h[:])
	if err != nil {
		g.t.Fatal(err)
	}
	g.put(guard.LocalContracts, f.Bytes())
	g.put(guard.LocalSignature, []byte(base64.StdEncoding.EncodeToString(sig)))
}

func (g *guardRig) view() guardOut {
	g.t.Helper()
	var v guardOut
	if res := g.do("GET", "/api/guard", nil, g.ck, nil); res.code != 200 || json.Unmarshal(res.body, &v) != nil {
		g.t.Fatalf("%d %s", res.code, res.body)
	}
	return v
}

func (g *guardRig) preview(ck *http.Cookie, body map[string]string) (int, guardPreviewOut) {
	g.t.Helper()
	var v guardPreviewOut
	res := g.do("POST", guardPreviewPath, body, ck, nil)
	if err := json.Unmarshal(res.body, &v); err != nil {
		g.t.Fatalf("%d %s", res.code, res.body)
	}
	return res.code, v
}

func contracts(t *testing.T, text string) *guard.ContractSet {
	t.Helper()
	c, err := guard.CompileContracts([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// BK-CO48, ST-1267: the screen shows the signature check, the contract in force and only what the log says.
func TestGuardView(t *testing.T) {
	g := newGuardRig(t)
	if res := g.do("GET", "/api/guard", nil, nil, nil); res.code != 401 {
		t.Fatalf("no session: %d", res.code)
	}
	if v := g.view(); !v.Configured || v.File != "absent" || len(v.Apps) != 2 || v.Apps[0].Contract {
		t.Fatalf("%+v", v)
	}
	var none *guard.LocalFile
	f := none.With("dvwa", guard.Monitor, contracts(t, dvwaContract)).With("gone", guard.Enforce, contracts(t, strings.Replace(dvwaContract, `"dvwa"`, `"gone"`, 1)))
	g.sign(f)
	st := traffic.New(true, false)
	g.srv.cfg.Traffic = st
	hit := `{"v":1,"seq":1,"ts":"2026-12-01T11:00:00Z","route":"dvwa","mode":"enforce","decision":"allow","status":200,"contract_action":"would_deny","contract_type":"additional_field","contract_field":"/page"}`
	st.GateLine(hit)
	st.GateLine(`{"v":1,"seq":2,"ts":"2026-12-01T11:01:00Z","event":"guard-loaded","digest":"` + f.Digest + `","version":"2","diff":"dvwa: added in monitor; gone: added in enforce","loosening":"false"}`)
	st.GateLine(hit)
	st.GateLine(`{"v":1,"seq":4,"ts":"2026-12-01T11:02:00Z","route":"dvwa","mode":"enforce","decision":"allow","status":200}`)
	st.GateLine(`{"v":1,"seq":5,"ts":"2026-12-01T11:02:30Z","event":"guard-off","reason":"guard.off"}`) // a restart with POSSESSIO_GUARD=off: no alarm
	v := g.view()
	if v.File != "ok" || v.Sequence != 2 || !v.InForce || v.Alarm != nil || len(v.Apps) != 3 {
		t.Fatalf("%+v", v)
	}
	a := v.Apps[0]
	if a.Name != "dvwa" || a.Mode != "monitor" || a.Requests != 2 || a.WouldRefuse != 1 || len(a.Findings) != 1 || a.Findings[0] != (guardFinding{"additional_field", "/page", 1}) || len(a.Routes) != 1 {
		t.Fatalf("%+v", a)
	}
	if o := v.Apps[2]; o.Name != "gone" || o.InApps || o.Mode != "enforce" {
		t.Fatalf("%+v", o)
	}
	// signed, but not yet in the gate; then refused by the gate; then changed without the key
	g.sign(f.With("dvwa", guard.Enforce, contracts(t, dvwaContract)))
	if v = g.view(); v.InForce {
		t.Fatalf("%+v", v)
	}
	st.GateLine(`{"v":1,"seq":5,"ts":"2026-12-01T11:03:00Z","event":"guard-refused","reason":"guard.file_signature","severity":"alarm","in_force":"true"}`)
	g.put(guard.LocalContracts, f.Bytes())
	if v = g.view(); v.File != "signature" || v.Alarm == nil || v.Alarm.Reason != "signature" || v.Sequence != 0 || v.Apps[0].Contract {
		t.Fatalf("a file with a bad signature is not shown as a contract: %+v", v)
	}
	g.srv.cfg.GuardDir = ""
	if v = g.view(); v.Configured {
		t.Fatalf("%+v", v)
	}
}

// BK-CO48, ST-1267: the console checks and prepares; nothing it answers comes from a name that is not known, and it writes nothing.
func TestGuardPreview(t *testing.T) {
	g := newGuardRig(t)
	const cmd = "sudo /opt/possessio/current/deploy/container/guard.sh "
	code, p := g.preview(g.ck, map[string]string{"action": "apply", "contract": dvwaContract})
	if code != 200 || p.Command != cmd+"apply dvwa.guard.json" || p.Rollback != cmd+"undo" || p.Name != "dvwa.guard.json" {
		t.Fatalf("%d %+v", code, p)
	}
	if e, err := os.ReadDir(g.dir); err != nil || len(e) != 1 {
		t.Fatal("the console wrote in the folder of the contracts", e, err)
	}
	big := strings.Replace(dvwaContract, `"1.0"`, `"1.0"`+strings.Repeat(" ", 100<<10), 1)
	if code, p = g.preview(g.ck, map[string]string{"action": "apply", "contract": big}); code != 200 {
		t.Fatalf("a contract above the ordinary body limit: %d %+v", code, p)
	}
	var none *guard.LocalFile
	g.sign(none.With("dvwa", guard.Enforce, contracts(t, dvwaContract)))
	code, p = g.preview(g.ck, map[string]string{"action": "apply", "contract": strings.Replace(dvwaContract, "99", "999", 1)})
	if code != 200 || !p.LeavesEnforce || len(p.Wider) == 0 {
		t.Fatalf("%d %+v", code, p)
	}
	for action, verb := range map[string]string{"enforce": "promote", "monitor": "demote", "remove": "remove"} {
		if code, p = g.preview(g.ck, map[string]string{"action": action, "app": "dvwa"}); code != 200 || p.Command != cmd+verb+" dvwa" {
			t.Fatalf("%s: %d %+v", action, code, p)
		}
	}
	for _, c := range []struct {
		code int
		err  string
		body map[string]string
	}{
		{422, "contract", map[string]string{"action": "apply", "contract": "{}"}},
		{422, "application", map[string]string{"action": "apply", "contract": strings.Replace(dvwaContract, `"dvwa"`, `"x;id"`, 1)}},
		{404, "not_found", map[string]string{"action": "enforce", "app": "api"}},
		{404, "not_found", map[string]string{"action": "remove", "app": "dvwa;id"}},
		{400, "action", map[string]string{"action": "x"}},
	} {
		if code, p = g.preview(g.ck, c.body); code != c.code || p.Error != c.err || p.Command != "" {
			t.Errorf("%v: %d %+v", c.body, code, p)
		}
	}
	if res := g.do("GET", guardPreviewPath, nil, g.ck, nil); res.code != 405 {
		t.Fatal(res.code)
	}
	if res := g.do("POST", guardPreviewPath, map[string]string{"action": "enforce", "app": "dvwa"}, nil, nil); res.code != 401 {
		t.Fatal(res.code)
	}
	g.srv.ops.list[0].Role = RoleApprover
	if code, p = g.preview(g.ck, map[string]string{"action": "enforce", "app": "dvwa"}); code != 403 || p.Command != "" {
		t.Fatalf("not an admin: %d %+v", code, p)
	}
	g.srv.ops.list[0].Role = RoleAdmin
	g.put(guard.LocalSignature, nil)
	if code, p = g.preview(g.ck, map[string]string{"action": "enforce", "app": "dvwa"}); code != 409 || p.Error != "file" {
		t.Fatalf("%d %+v", code, p)
	}
}
