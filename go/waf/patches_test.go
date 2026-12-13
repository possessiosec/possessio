// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/waf/vpatch"
)

// Patch virtual com o Coraza real (BK-EX55, BK-EX58, BK-EX59): entra depois do CRS, em motor à parte; monitor só loga, enforce
// bloqueia; vencido é descarregado; nada no patch afrouxa o CRS.

var vpNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

const probeRule = `SecRule REQUEST_HEADERS:X-Edge-Probe "@streq boom" "id:9500001,phase:1,t:none,deny,status:403,log,msg:'CVE-2026-0001'"`

type patchKit struct {
	priv ed25519.PrivateKey
	keys vpatch.Keys
}

func newKit(t *testing.T) patchKit {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return patchKit{priv: priv, keys: vpatch.Keys{"vpatch-test-1": pub}}
}

// pkg monta um pacote assinado; o JSON do teste é entrada confiável (encoding/json só aqui).
func (k patchKit) pkg(id string, serial int, expires string, rules ...string) []byte {
	m := map[string]any{
		"format": vpatch.Format, "id": id, "serial": serial,
		"issuedAt": "2026-11-29T10:00:00Z", "expiresAt": expires,
		"cves": []string{"CVE-2026-0001"}, "components": []string{"envoy"},
		"canary": map[string]any{"monitorMinutes": 30, "maxFalsePositiveRate": 0.001},
		"rules":  rules,
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(m)
	return vpatch.Seal(k.priv, "vpatch-test-1", bytes.TrimSpace(b.Bytes()))
}

func (k patchKit) active(t *testing.T, mode Mode, rules ...string) []ActivePatch {
	t.Helper()
	p, err := vpatch.Verify(k.pkg("vp-1", 1, "2026-12-01T00:00:00Z", rules...), k.keys, vpNow, nil)
	if err != nil {
		t.Fatal(err)
	}
	return []ActivePatch{{Pkg: p, Mode: mode}}
}

func patched(t *testing.T, crs Mode, patches []ActivePatch) (*Inspector, *logSink) {
	t.Helper()
	sink := &logSink{}
	in, err := NewInspectorWithPatches(Default(crs), sink, patches)
	if err != nil {
		t.Fatalf("NewInspectorWithPatches: %v", err)
	}
	return in, sink
}

var probe = get("/v1/accounts/1", [2]string{"x-edge-probe", "boom"})

func TestProbeIsCleanForCRS(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	if v := in.Inspect(probe); v.Block || v.WouldBlock {
		t.Fatalf("o pedido de exemplo precisa passar pelo CRS sozinho: %+v", v)
	}
}

func TestEnforcePatchBlocks(t *testing.T) {
	k := newKit(t)
	in, sink := patched(t, ModeEnforce, k.active(t, ModeEnforce, probeRule))
	v := in.Inspect(probe)
	if !v.Block || v.Status != 403 || v.Rule != 9500001 {
		t.Fatalf("got %+v", v)
	}
	if !strings.Contains(sink.all(), `possessio-vpatch id="vp-1" serial=1 mode=enforce rule=9500001`) {
		t.Fatalf("log:\n%s", sink.all())
	}
	if v := in.Inspect(get("/v1/accounts/1", [2]string{"x-edge-probe", "calm"})); v.Block {
		t.Fatalf("pedido limpo bloqueado: %+v", v)
	}
}

func TestEnforcePatchBlocksEvenWhileCRSMonitors(t *testing.T) {
	k := newKit(t)
	in, _ := patched(t, ModeMonitor, k.active(t, ModeEnforce, probeRule))
	if v := in.Inspect(probe); !v.Block {
		t.Fatalf("patch em enforce precisa bloquear com o CRS em monitor: %+v", v)
	}
}

func TestMonitorPatchOnlyLogs(t *testing.T) {
	k := newKit(t)
	in, sink := patched(t, ModeEnforce, k.active(t, ModeMonitor, probeRule))
	if v := in.Inspect(probe); v.Block || v.WouldBlock {
		t.Fatalf("patch em monitor não muda o veredito: %+v", v)
	}
	logs := sink.all()
	if !strings.Contains(logs, `possessio-vpatch id="vp-1" serial=1 mode=monitor rule=9500001`) || !strings.Contains(logs, `tx="req-1"`) {
		t.Fatalf("log:\n%s", logs)
	}
	// A linha do patch não entra na conta de prontidão do CRS (BK-WAF31).
	for _, l := range sink.lines {
		if strings.Contains(l, "possessio-vpatch") {
			if _, ok := ParseWAFLine(l); ok {
				t.Fatalf("linha de patch lida como match do CRS: %s", l)
			}
		}
	}
}

func TestPatchBodyRuleAndBlockAction(t *testing.T) {
	k := newKit(t)
	in, _ := patched(t, ModeEnforce, k.active(t, ModeEnforce,
		`SecRule ARGS:json.cmd "@contains boom-body" "id:9500002,phase:2,t:none,block"`))
	if v := in.Inspect(post("/v1/jobs", "application/json", `{"cmd":"x boom-body"}`)); !v.Block || v.Rule != 9500002 {
		t.Fatalf("regra de corpo JSON com block: %+v", v)
	}
	if v := in.Inspect(post("/v1/jobs", "application/json", `{"cmd":"ok"}`)); v.Block {
		t.Fatalf("corpo limpo bloqueado: %+v", v)
	}
}

func TestCRSBlockSurvivesPatches(t *testing.T) {
	k := newKit(t)
	sqli := get("/v1/accounts?id=1%27%20OR%20%271%27=%271")
	for _, mode := range []Mode{ModeMonitor, ModeEnforce} {
		in, _ := patched(t, ModeEnforce, k.active(t, mode, probeRule))
		if v := in.Inspect(sqli); !v.Block {
			t.Fatalf("CRS deixou de bloquear com patch em %s: %+v", mode, v)
		}
	}
	// Pacotes que tentam afrouxar são recusados antes de chegar ao Coraza.
	sink := &logSink{}
	l := NewPatchLoader(k.keys, sink)
	active := l.Load(map[string][]byte{
		"a.json": k.pkg("vp-allow", 1, "2026-12-01T00:00:00Z", `SecRule ARGS "@rx ." "id:9500010,phase:1,allow"`),
		"b.json": k.pkg("vp-ctl", 1, "2026-12-01T00:00:00Z", `SecRule ARGS "@rx ." "id:9500011,phase:1,deny,ctl:ruleEngine=Off"`),
		"c.json": k.pkg("vp-remove", 1, "2026-12-01T00:00:00Z", `SecRuleRemoveById 949110`),
		"d.json": k.pkg("vp-engine", 1, "2026-12-01T00:00:00Z", `SecRuleEngine Off`),
		"e.json": k.pkg("vp-setvar", 1, "2026-12-01T00:00:00Z", `SecRule ARGS "@rx ." "id:9500012,phase:1,deny,setvar:tx.inbound_anomaly_score_threshold=10000"`),
	}, nil, vpNow)
	if len(active) != 0 {
		t.Fatalf("carregou pacote que afrouxa: %+v", active)
	}
	for _, want := range []string{
		`file="a.json" refused reason=vpatch.FORBIDDEN_ACTION`, `file="b.json" refused reason=vpatch.FORBIDDEN_ACTION`,
		`file="c.json" refused reason=vpatch.FORBIDDEN_DIRECTIVE`, `file="d.json" refused reason=vpatch.FORBIDDEN_DIRECTIVE`,
		`file="e.json" refused reason=vpatch.FORBIDDEN_ACTION`,
	} {
		if !strings.Contains(sink.all(), want) {
			t.Fatalf("falta %q em:\n%s", want, sink.all())
		}
	}
	in, _ := patched(t, ModeEnforce, active)
	if v := in.Inspect(sqli); !v.Block {
		t.Fatalf("CRS deixou de bloquear: %+v", v)
	}
}

func TestExpiredPatchIsUnloadedOnNextTick(t *testing.T) {
	k := newKit(t)
	sink := &logSink{}
	l := NewPatchLoader(k.keys, sink)
	files := map[string][]byte{"vp-1.json": k.pkg("vp-1", 1, "2026-11-30T00:00:00Z", probeRule)}
	modes := map[string]Mode{"vp-1": ModeEnforce}
	first := l.Load(files, modes, vpNow)
	if len(first) != 1 || first[0].Mode != ModeEnforce {
		t.Fatalf("%+v", first)
	}
	in, _ := patched(t, ModeEnforce, first)
	if v := in.Inspect(probe); !v.Block {
		t.Fatalf("%+v", v)
	}
	if Fingerprint(l.Load(files, modes, vpNow.Add(time.Minute))) != Fingerprint(first) {
		t.Fatal("releitura do mesmo pacote mudou o conjunto")
	}
	later := l.Load(files, modes, time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC))
	if len(later) != 0 || Fingerprint(later) == Fingerprint(first) {
		t.Fatalf("pacote vencido continuou: %+v", later)
	}
	if !strings.Contains(sink.all(), `possessio-waf: vpatch id="vp-1" serial=1 unloaded reason=vpatch.EXPIRED`) {
		t.Fatalf("log:\n%s", sink.all())
	}
	in, _ = patched(t, ModeEnforce, later)
	if v := in.Inspect(probe); v.Block {
		t.Fatalf("patch vencido ainda bloqueia: %+v", v)
	}
}

func TestPatchCorazaRefusesIsDroppedAlone(t *testing.T) {
	k := newKit(t)
	sink := &logSink{}
	got := NewPatchLoader(k.keys, sink).Load(map[string][]byte{
		"a.json": k.pkg("vp-a", 1, "2026-12-01T00:00:00Z", probeRule),
		"b.json": k.pkg("vp-b", 1, "2026-12-01T00:00:00Z", `SecRule ARGS "@rx (" "id:9500020,phase:1,deny"`),
	}, nil, vpNow)
	if len(got) != 1 || got[0].Pkg.ID != "vp-a" || !strings.Contains(sink.all(), `file="b.json" refused reason=vpatch.COMPILE`) {
		t.Fatalf("%+v\n%s", got, sink.all())
	}
}

func TestLoaderRollbackDefaultModeAndCollisions(t *testing.T) {
	k := newKit(t)
	sink := &logSink{}
	l := NewPatchLoader(k.keys, sink)
	got := l.Load(map[string][]byte{"vp-1.json": k.pkg("vp-1", 3, "2026-12-01T00:00:00Z", probeRule)}, nil, vpNow)
	if len(got) != 1 || got[0].Mode != ModeMonitor {
		t.Fatalf("sem arquivo de modo o patch começa em monitor: %+v", got)
	}
	got = l.Load(map[string][]byte{"vp-1.json": k.pkg("vp-1", 2, "2026-12-01T00:00:00Z", probeRule)}, nil, vpNow)
	if len(got) != 0 || !strings.Contains(sink.all(), "reason=vpatch.ROLLBACK") {
		t.Fatalf("serial menor aceito: %+v\n%s", got, sink.all())
	}
	got = l.Load(map[string][]byte{
		"a.json": k.pkg("vp-a", 1, "2026-12-01T00:00:00Z", probeRule),
		"b.json": k.pkg("vp-b", 1, "2026-12-01T00:00:00Z", strings.Replace(probeRule, "boom", "bang", 1)),
	}, nil, vpNow)
	if len(got) != 1 || got[0].Pkg.ID != "vp-a" || !strings.Contains(sink.all(), `file="b.json" refused reason=vpatch.DUPLICATE_ID`) {
		t.Fatalf("colisão de id entre patches: %+v\n%s", got, sink.all())
	}
}

// Mesmo serial com outro conteúdo: recusado com alarme, e o pacote aceito antes continua em vigor; a releitura do
// mesmo conteúdo segue passando, e o serial seguinte troca o conteúdo.
func TestLoaderSameSerialOtherContent(t *testing.T) {
	k := newKit(t)
	sink := &logSink{}
	l := NewPatchLoader(k.keys, sink)
	modes := map[string]Mode{"vp-1": ModeEnforce}
	first := l.Load(map[string][]byte{"vp-1.json": k.pkg("vp-1", 3, "2026-12-01T00:00:00Z", probeRule)}, modes, vpNow)
	if len(first) != 1 {
		t.Fatalf("%+v\n%s", first, sink.all())
	}
	loose := strings.Replace(probeRule, "boom", "bang", 1)
	got := l.Load(map[string][]byte{"vp-1.json": k.pkg("vp-1", 3, "2026-12-01T00:00:00Z", loose)}, modes, vpNow)
	if Fingerprint(got) != Fingerprint(first) || got[0].Pkg.Digest != first[0].Pkg.Digest {
		t.Fatalf("o conteúdo novo com o mesmo serial entrou ou o aceito saiu: %+v\n%s", got, sink.all())
	}
	for _, want := range []string{`file="vp-1.json" refused reason=vpatch.SERIAL_CONFLICT`,
		`ALARM vpatch file="vp-1.json" reason=vpatch.SERIAL_CONFLICT same serial, different content; file kept its accepted package=true`} {
		if !strings.Contains(sink.all(), want) {
			t.Fatalf("falta %q no log:\n%s", want, sink.all())
		}
	}
	if strings.Contains(sink.all(), "unloaded") {
		t.Fatalf("o aceito foi descarregado:\n%s", sink.all())
	}
	in, _ := patched(t, ModeEnforce, got)
	if v := in.Inspect(probe); !v.Block {
		t.Fatalf("a regra aceita deixou de bloquear: %+v", v)
	}
	if again := l.Load(map[string][]byte{"vp-1.json": k.pkg("vp-1", 3, "2026-12-01T00:00:00Z", probeRule)}, modes, vpNow); Fingerprint(again) != Fingerprint(first) {
		t.Fatalf("releitura do mesmo conteúdo recusada: %+v\n%s", again, sink.all())
	}
	next := l.Load(map[string][]byte{"vp-1.json": k.pkg("vp-1", 4, "2026-12-01T00:00:00Z", loose)}, modes, vpNow)
	if len(next) != 1 || next[0].Pkg.Serial != 4 {
		t.Fatalf("serial seguinte recusado: %+v\n%s", next, sink.all())
	}
	// Arquivo novo com o id e o serial do aceito e outro conteúdo: recusado, o arquivo aceito continua.
	both := l.Load(map[string][]byte{"vp-1.json": k.pkg("vp-1", 4, "2026-12-01T00:00:00Z", loose),
		"vp-1b.json": k.pkg("vp-1", 4, "2026-12-01T00:00:00Z", probeRule)}, modes, vpNow)
	if len(both) != 1 || both[0].Pkg.Digest != next[0].Pkg.Digest || !strings.Contains(sink.all(), `ALARM vpatch file="vp-1b.json" reason=vpatch.SERIAL_CONFLICT`) {
		t.Fatalf("%+v\n%s", both, sink.all())
	}
}

// Corpo acima do limite com patch virtual (BK-WAF16 com BK-EX55): em enforce o CRS recusa com 413 e a regra 18003
// antes dos patches; em monitor o 413 fica como would-block e um patch em enforce ainda pode recusar pelo cabeçalho.
func TestBodyLimitWithPatches(t *testing.T) {
	k := newKit(t)
	limit := Default(ModeEnforce).BodyLimit
	big := post("/up", "application/x-www-form-urlencoded", "a="+strings.Repeat("a", limit))
	big.Headers = append(big.Headers, [2]string{"x-edge-probe", "boom"})

	in, sink := patched(t, ModeEnforce, k.active(t, ModeEnforce, probeRule))
	if v := in.Inspect(big); !v.Block || v.Status != 413 || v.Rule != RuleBodyLimit {
		t.Fatalf("enforce: %+v", v)
	}
	if !strings.Contains(sink.all(), "possessio-waf rule=18003") {
		t.Fatalf("log:\n%s", sink.all())
	}

	in, _ = patched(t, ModeMonitor, k.active(t, ModeEnforce, probeRule))
	if v := in.Inspect(big); !v.Block || v.Status != 403 || v.Rule != 9500001 {
		t.Fatalf("monitor com patch em enforce: %+v", v)
	}
	in, _ = patched(t, ModeMonitor, k.active(t, ModeMonitor, probeRule))
	if v := in.Inspect(big); v.Block || !v.WouldBlock || v.Status != 413 || v.Rule != RuleBodyLimit {
		t.Fatalf("monitor com patch em monitor: %+v", v)
	}
}
