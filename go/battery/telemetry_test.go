// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

// Frente telemetria e auditoria (telemetry.md, S-0019, ST-142..ST-154): adulteração da cadeia de hash do log de
// decisão do gate e da trilha de auditoria com checkpoints Ed25519, injeção nos formatos do SIEM (RFC 5424 com corpo
// JSON, CEF, LEEF 2.0), segredos que não podem chegar ao SIEM, linhas hostis no ingestor e pseudônimos HMAC.
// Todo ataque roda contra a API pública dos pacotes; nada da lógica é reimplementado aqui.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/ingest"
	"possessiosec.com/possessio/go/telemetry/source"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

// ---------------------------------------------------------------- helpers (prefixo tel)

var telAt = time.Date(2027, 1, 15, 8, 0, 0, 123456789, time.UTC)

var telPseudoKey = []byte("0123456789abcdef0123456789abcdef")

func telKey(seed byte) ed25519.PrivateKey {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return ed25519.NewKeyFromSeed(s)
}

func telKeys() map[string]ed25519.PublicKey {
	return map[string]ed25519.PublicKey{"k1": telKey(1).Public().(ed25519.PublicKey)}
}

type telClock struct{ t time.Time }

func (c *telClock) now() time.Time { return c.t }

func telOpen(t *testing.T, dir string, every int, maxSeg int64, clk *telClock, onCP func(audit.Checkpoint)) *audit.Trail {
	t.Helper()
	tr, err := audit.Open(dir, audit.Options{ID: "t1", Signer: audit.NewEd25519Signer("k1", telKey(1)), CheckpointEvery: every,
		CheckpointInterval: time.Hour, MaxSegmentBytes: maxSeg, Clock: clk.now, OnCheckpoint: onCP})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func telReadLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func telSegments(t *testing.T, dir string) []string {
	t.Helper()
	fs, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	sort.Strings(fs)
	return fs
}

// telTrail grava segmento, três linhas e o checkpoint do Close; devolve as linhas e a âncora que o SIEM recebeu.
func telTrail(t *testing.T) ([]string, audit.Checkpoint) {
	t.Helper()
	dir := t.TempDir()
	clk := &telClock{time.Unix(1_800_000_000, 0).UTC()}
	var anchor audit.Checkpoint
	tr := telOpen(t, dir, 1000, 1<<20, clk, func(c audit.Checkpoint) { anchor = c })
	for _, k := range []string{"a", "b", "c"} {
		if _, err := tr.Append("deceive.mode_change", []audit.Field{{K: "route", V: k}, {K: "actor", V: "op-" + k}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	return telReadLines(t, telSegments(t, dir)[0]), anchor
}

var (
	telSeqRe    = regexp.MustCompile(`^\{"v":1,"seq":[0-9]+`)
	telAtSeqRe  = regexp.MustCompile(`"at_seq":[0-9]+`)
	telAtHashRe = regexp.MustCompile(`"at_hash":"[^"]*"`)
)

// telRechain é o atacante sem chave: refaz prev e hash de todas as linhas com o audit.Hash público. renumber refaz
// os seq (1, 2, ...); fixCP reescreve at_seq e at_hash dos checkpoints para cobrir a linha anterior forjada.
func telRechain(start string, lines []string, renumber, fixCP bool) []string {
	out := make([]string, 0, len(lines))
	prev := start
	for i, ln := range lines {
		core := ln[:strings.LastIndex(ln, `,"hash":"`)]
		core = core[:strings.LastIndex(core, `,"prev":`)]
		if renumber {
			core = telSeqRe.ReplaceAllString(core, `{"v":1,"seq":`+strconv.Itoa(i+1))
		}
		if fixCP && strings.Contains(core, `"type":"audit.checkpoint"`) {
			core = telAtSeqRe.ReplaceAllString(core, `"at_seq":`+strconv.Itoa(i))
			core = telAtHashRe.ReplaceAllString(core, `"at_hash":"`+prev+`"`)
		}
		body := core + `,"prev":"` + prev + `"`
		h := audit.Hash(prev, body)
		out = append(out, body+`,"hash":"`+h+`"}`)
		prev = h
	}
	return out
}

func telGateLog(t *testing.T) []string {
	t.Helper()
	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 16, "cfg-hash")
	at := time.Unix(1_800_000_000, 0)
	l.Record(gate.DecisionRecord{At: at, RID: "r1", Route: "pix", Mode: "enforce", Decision: "deny", Status: 401, Reason: "proof.MISSING"})
	l.Event(gate.Event{At: at, Kind: "cpsync.applied", Fields: map[string]string{"version": "7", "prev_version": "6",
		"signers": "control:k1,local:k2", "loosening": "true", "diff": "routes: pix mode enforce->monitor"}})
	l.Record(gate.DecisionRecord{At: at, RID: "r2", Route: "pix", Mode: "monitor", Decision: "monitor-allow", Status: 200})
	l.Event(gate.Event{At: at, Kind: "cpsync.refused", Fields: map[string]string{"reason": "rollback.VERSION", "version": "5"}})
	l.Close()
	return strings.Split(strings.TrimSpace(buf.String()), "\n")
}

func telIngestTypes(t *testing.T, genesis string, lines []string) []string {
	t.Helper()
	g := &ingest.GateLog{Genesis: genesis}
	var types []string
	for _, ln := range lines {
		rs, err := g.Parse(ln)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			types = append(types, r.Type)
		}
	}
	return types
}

func telSan(t *testing.T) (*telemetry.Sanitizer, *telemetry.Drops) {
	t.Helper()
	d := &telemetry.Drops{}
	s, err := telemetry.NewSanitizer("tenant-a", telPseudoKey, "telemetry-1.example.com", d)
	if err != nil {
		t.Fatal(err)
	}
	return s, d
}

func telDest(format string) syslog.Destination {
	d := syslog.Destination{ID: "d1", Transport: "tls", Host: "siem.example.com", Port: 6514, Format: format}
	d.Defaults()
	return d
}

var telFormats = []string{"json", "cef", "leef"}

// telSplitUnescaped corta s em sep sem contar os escapados com '\', no máximo n cortes (n < 0: todos).
func telSplitUnescaped(s string, sep byte, n int) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (n < 0 || len(out) < n) {
			cur.WriteByte(s[i])
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == sep && (n < 0 || len(out) < n) {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	return append(out, cur.String())
}

// telCountUnescaped conta sep fora de escape.
func telCountUnescaped(s string, sep byte) int {
	return len(telSplitUnescaped(s, sep, -1)) - 1
}

// telShape lê a mensagem como um receptor: cabeçalho RFC 5424, um SD-ELEMENT e o corpo, e devolve a "forma" (o
// número de registros, de parâmetros e de campos) para comparar com a de um evento benigno. Erro = estrutura quebrada.
func telShape(msg []byte, format string) (string, error) {
	s := string(msg)
	if strings.ContainsAny(s, "\n\r\x00") {
		return "", fmt.Errorf("quebra de linha ou NUL cru")
	}
	parts := strings.SplitN(s, " ", 7)
	if len(parts) != 7 || !strings.HasPrefix(parts[6], "[possessio@") {
		return "", fmt.Errorf("cabeçalho RFC 5424 com %d campos", len(parts))
	}
	sd := parts[6]
	// SD-ELEMENT: SD-ID e parâmetros k="v" com \" \\ \] escapados; termina no primeiro ']' fora de aspas.
	i := strings.IndexByte(sd, ' ')
	params, inQ := 0, false
	end := -1
	for i < len(sd) && end < 0 {
		c := sd[i]
		switch {
		case inQ && c == '\\':
			i++
		case inQ && c == '"':
			inQ = false
		case !inQ && c == '"':
			inQ = true
			params++
		case !inQ && c == ']':
			end = i
		}
		i++
	}
	if end < 0 || params != 6 || !strings.HasPrefix(sd[end:], "] ") {
		return "", fmt.Errorf("SD com %d parâmetros", params)
	}
	body := sd[end+2:]
	switch format {
	case "json":
		dec := json.NewDecoder(strings.NewReader(body))
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			return "", fmt.Errorf("JSON: %v", err)
		}
		if dec.More() {
			return "", fmt.Errorf("JSON com mais de um valor")
		}
		attrs, _ := m["attrs"].(map[string]any)
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		for k := range attrs {
			ks = append(ks, "attrs."+k)
		}
		sort.Strings(ks)
		return "json:" + strings.Join(ks, ","), nil
	case "cef":
		f := telSplitUnescaped(body, '|', 7)
		if len(f) != 8 || f[0] != "CEF:0" {
			return "", fmt.Errorf("CEF com %d campos de cabeçalho", len(f))
		}
		return "cef:" + strconv.Itoa(telCountUnescaped(f[7], '=')), nil
	case "leef":
		f := telSplitUnescaped(body, '|', 6)
		if len(f) != 7 || f[0] != "LEEF:2.0" || f[5] != "x09" {
			return "", fmt.Errorf("LEEF com %d campos de cabeçalho", len(f))
		}
		kvs := strings.Split(f[6], "\t")
		var ks []string
		for _, kv := range kvs {
			k, _, ok := strings.Cut(kv, "=")
			if !ok {
				return "", fmt.Errorf("LEEF com par sem '='")
			}
			ks = append(ks, k)
		}
		return "leef:" + strings.Join(ks, ","), nil
	}
	return "", fmt.Errorf("formato %s", format)
}

func telGuardEvent(detail, reason, host string) telemetry.Event {
	return telemetry.Event{ID: "AAAAAAAAAAAAAAAAAAAAAA", Tenant: "tenant-a", Source: "guard", Type: "guard.event", TS: telAt,
		Severity: telemetry.Notice, Outcome: "alert", Reason: reason, Component: "guard", Host: host,
		Attrs: map[string]any{"detail": detail, "path": "/v1/" + detail, "kind": "tamper"}}
}

var telHostile = []string{
	"a\nFORGED: <13>1 2027-01-15T08:00:00Z h app - - - x",
	"a\rFORGED",
	"a\r\nFORGED",
	`a"] [x@1 forged="1"] FORGED`,
	`a|FORGED|9|`,
	`a act=allow FORGED=1`,
	`a\`,
	`\"\]\|\=`,
	"a\tFORGED=1\tcat=allow",
	"a\x00FORGED",
	"a\x1b[31mFORGED\x07",
	"a\x0bFORGED\x0c",
	"a\u0085FORGED",
	"a FORGED",
	"a FORGED",
	"a\xffFORGED",
}

// ---------------------------------------------------------------- trilha de auditoria (ST-145, BK-T40..T43)

func telAuditCases() []Case {
	g := audit.Genesis("t1")
	return []Case{
		{ID: "BAT-TEL-01", Module: "audit", Threat: "ST-145",
			Attack:   "alterar um campo de uma linha da trilha (route b -> x) sem refazer o hash",
			Expected: "VerifyLines quebra na linha alterada (chain)",
			Run: func(t *testing.T) (string, bool) {
				ls, _ := telTrail(t)
				ls[2] = strings.Replace(ls[2], `"route":"b"`, `"route":"x"`, 1)
				r := audit.VerifyLines(g, ls, telKeys())
				return fmt.Sprintf("BrokenAt=%d Err=%s", r.BrokenAt, r.Err), r.BrokenAt == 3 && r.Err == "chain"
			}},
		{ID: "BAT-TEL-02", Module: "audit", Threat: "ST-145",
			Attack:   "remover uma linha do meio da trilha",
			Expected: "quebra na linha seguinte à removida",
			Run: func(t *testing.T) (string, bool) {
				ls, _ := telTrail(t)
				cut := append(append([]string{}, ls[:2]...), ls[3:]...)
				r := audit.VerifyLines(g, cut, telKeys())
				return fmt.Sprintf("BrokenAt=%d Err=%s", r.BrokenAt, r.Err), r.BrokenAt == 3
			}},
		{ID: "BAT-TEL-03", Module: "audit", Threat: "ST-145",
			Attack:   "trocar a ordem de duas linhas",
			Expected: "quebra na primeira linha fora de ordem",
			Run: func(t *testing.T) (string, bool) {
				ls, _ := telTrail(t)
				ls[1], ls[2] = ls[2], ls[1]
				r := audit.VerifyLines(g, ls, telKeys())
				return fmt.Sprintf("BrokenAt=%d Err=%s", r.BrokenAt, r.Err), r.BrokenAt == 2
			}},
		{ID: "BAT-TEL-04", Module: "audit", Threat: "ST-145",
			Attack:   "truncar o fim da trilha levando o último checkpoint junto",
			Expected: "detectado pela âncora do SIEM: LastCheckpointSeq < at_seq do último audit.checkpoint exportado (BK-T42)",
			Run: func(t *testing.T) (string, bool) {
				ls, anchor := telTrail(t)
				cut := ls[:len(ls)-2] // última linha de dados e o checkpoint
				r := audit.VerifyLines(g, cut, telKeys())
				anchorOK := anchor.Verify(telKey(1).Public().(ed25519.PublicKey))
				detected := anchorOK && r.LastCheckpointSeq < anchor.AtSeq && r.LastHash != anchor.AtHash
				return fmt.Sprintf("verify sozinho BrokenAt=%d; trilha LastCheckpointSeq=%d, âncora at_seq=%d assinada=%v",
					r.BrokenAt, r.LastCheckpointSeq, anchor.AtSeq, anchorOK), detected
			}},
		{ID: "BAT-TEL-05", Module: "audit", Threat: "ST-145",
			Attack:   "inserir linha forjada antes do checkpoint e refazer seq, prev e hash de tudo com o audit.Hash público (sem a chave)",
			Expected: "o checkpoint não cobre (at_seq/at_hash) ou, reescrito, a assinatura Ed25519 falha",
			Run: func(t *testing.T) (string, bool) {
				ls, _ := telTrail(t)
				forged := strings.Replace(ls[2], `"route":"b"`, `"route":"forjada"`, 1)
				ins := append(append(append([]string{}, ls[:3]...), forged), ls[3:]...)
				a := audit.VerifyLines(g, telRechain(g, ins, true, false), telKeys())
				b := audit.VerifyLines(g, telRechain(g, ins, true, true), telKeys())
				cp := len(ins) // o checkpoint é a última linha
				ok := a.BrokenAt == cp && strings.Contains(a.Err, "does not cover") && b.BrokenAt == cp && strings.Contains(b.Err, "signature")
				return fmt.Sprintf("sem reescrever cp: %d %q; reescrevendo cp: %d %q", a.BrokenAt, a.Err, b.BrokenAt, b.Err), ok
			}},
		{ID: "BAT-TEL-06", Module: "audit", Threat: "ST-145",
			Attack:   "editar uma linha e assinar um checkpoint novo com chave própria, sob o key id k1 e sob um key id novo",
			Expected: "assinatura recusada (k1) e chave desconhecida (id novo)",
			Run: func(t *testing.T) (string, bool) {
				ls, _ := telTrail(t)
				ls[2] = strings.Replace(ls[2], `"route":"b"`, `"route":"x"`, 1)
				re := telRechain(g, ls, false, true)
				// o atacante assina com a própria chave a mensagem exata do checkpoint
				m := map[string]string{}
				for _, k := range []string{"at_seq", "at_hash", "cp_ts"} {
					mm := regexp.MustCompile(`"` + k + `":"?([^",]*)"?`).FindStringSubmatch(re[len(re)-1])
					m[k] = mm[1]
				}
				seq, _ := strconv.ParseUint(m["at_seq"], 10, 64)
				c := audit.Checkpoint{Trail: "t1", AtSeq: seq, AtHash: m["at_hash"], TS: m["cp_ts"]}
				sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(telKey(9), c.Message()))
				sigRe := regexp.MustCompile(`"sig":"[^"]*"`)
				last := sigRe.ReplaceAllString(re[len(re)-1], `"sig":"`+sig+`"`)
				own := telRechain(g, append(append([]string{}, re[:len(re)-1]...), last), false, false)
				ra := audit.VerifyLines(g, own, telKeys())
				newID := strings.Replace(own[len(own)-1], `"key":"k1"`, `"key":"k9"`, 1)
				rb := audit.VerifyLines(g, telRechain(g, append(append([]string{}, own[:len(own)-1]...), newID), false, false), telKeys())
				ok := strings.Contains(ra.Err, "signature") && strings.Contains(rb.Err, "unknown key")
				return fmt.Sprintf("k1 forjado: %d %q; k9: %d %q", ra.BrokenAt, ra.Err, rb.BrokenAt, rb.Err), ok
			}},
		{ID: "BAT-TEL-07", Module: "audit", Threat: "ST-145",
			Attack:   "adulterar o segmento e reabrir a trilha para o próximo checkpoint esconder a quebra",
			Expected: "audit.Open recusa continuar a trilha quebrada",
			Run: func(t *testing.T) (string, bool) {
				dir := t.TempDir()
				clk := &telClock{time.Unix(1_800_000_000, 0).UTC()}
				tr := telOpen(t, dir, 1000, 1<<20, clk, nil)
				if _, err := tr.Append("panel.siem_test", []audit.Field{{K: "result", V: "ok"}}); err != nil {
					t.Fatal(err)
				}
				if err := tr.Close(); err != nil {
					t.Fatal(err)
				}
				tamperFile(t, dir, filepath.Base(telSegments(t, dir)[0]), `"result":"ok"`, `"result":"no"`)
				_, err := audit.Open(dir, audit.Options{ID: "t1", Signer: audit.NewEd25519Signer("k1", telKey(1)), Clock: clk.now})
				return fmt.Sprintf("Open err=%v", err), err != nil
			}},
		{ID: "BAT-TEL-08", Module: "audit", Threat: "ST-155, ST-145",
			Attack: "apagar os segmentos mais antigos (ainda dentro da retenção) e acrescentar no fim uma linha audit.retention forjada " +
				"com hash recalculado, sem checkpoint que a cubra",
			Expected: "VerifyFiles recusa: retenção só vale coberta por checkpoint assinado (BK-T43)",
			Run: func(t *testing.T) (string, bool) {
				dir := t.TempDir()
				clk := &telClock{time.Unix(1_800_000_000, 0).UTC()}
				tr := telOpen(t, dir, 2, 700, clk, nil)
				for i := 0; i < 10; i++ {
					if _, err := tr.Append("fence.command", []audit.Field{{K: "action", V: strings.Repeat("y", 40)}, {K: "port", V: int64(i)}}); err != nil {
						t.Fatal(err)
					}
				}
				if err := tr.Close(); err != nil {
					t.Fatal(err)
				}
				segs := telSegments(t, dir)
				if len(segs) < 3 {
					t.Fatalf("esperava 3+ segmentos, há %d", len(segs))
				}
				if r := audit.VerifyFiles(g, segs, telKeys()); r.BrokenAt != 0 {
					t.Fatalf("trilha íntegra: %+v", r)
				}
				first := telReadLines(t, segs[1])[0]
				var fm map[string]any
				if err := json.Unmarshal([]byte(first), &fm); err != nil {
					t.Fatal(err)
				}
				start := fm["prev"].(string)
				firstSeq := int64(fm["seq"].(float64))
				if err := os.Remove(segs[0]); err != nil {
					t.Fatal(err)
				} // ataque: segmento jovem, sem retenção registrada
				lastSeg := segs[len(segs)-1]
				ls := telReadLines(t, lastSeg)
				var lm map[string]any
				if err := json.Unmarshal([]byte(ls[len(ls)-1]), &lm); err != nil {
					t.Fatal(err)
				}
				prev := lm["hash"].(string)
				seq := int64(lm["seq"].(float64)) + 1
				body := `{"v":1,"seq":` + strconv.FormatInt(seq, 10) + `,"ts":"2027-01-15T08:00:00.000Z","type":"audit.retention",` +
					`"removed":"t1-000001.log","through_seq":` + strconv.FormatInt(firstSeq-1, 10) + `,"through_hash":"` + start +
					`","keep_days":400,"prev":"` + prev + `"`
				line := body + `,"hash":"` + audit.Hash(prev, body) + `"}`
				f, _ := os.OpenFile(filepath.Clean(lastSeg), os.O_APPEND|os.O_WRONLY, 0o600)
				if _, err := f.WriteString(line + "\n"); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				r := audit.VerifyFiles(g, segs[1:], telKeys())
				return fmt.Sprintf("BrokenAt=%d Err=%q StartsAfterRetention=%v (segmento 1 apagado sem rastro)", r.BrokenAt, r.Err,
					r.StartsAfterRetention), r.BrokenAt != 0
			}},
		{ID: "BAT-TEL-09", Module: "audit", Threat: "ST-145",
			Attack: "acrescentar linha forjada depois do último checkpoint (hash recalculado) e deixar a trilha reabrir; " +
				"limite documentado: só o corte da cauda é prometido (BK-T42)",
			Expected: "limite: verify aceita e o próximo checkpoint passa a cobri-la; o SIEM não tem esse evento",
			Run: func(t *testing.T) (string, bool) {
				dir := t.TempDir()
				clk := &telClock{time.Unix(1_800_000_000, 0).UTC()}
				tr := telOpen(t, dir, 1000, 1<<20, clk, nil)
				if _, err := tr.Append("panel.siem_test", []audit.Field{{K: "result", V: "ok"}}); err != nil {
					t.Fatal(err)
				}
				if err := tr.Close(); err != nil {
					t.Fatal(err)
				}
				p := telSegments(t, dir)[0]
				ls := telReadLines(t, p)
				var lm map[string]any
				if err := json.Unmarshal([]byte(ls[len(ls)-1]), &lm); err != nil {
					t.Fatal(err)
				}
				prev := lm["hash"].(string)
				body := `{"v":1,"seq":` + strconv.Itoa(int(lm["seq"].(float64))+1) + `,"ts":"2027-01-15T08:00:00.000Z",` +
					`"type":"panel.siem_destination_changed","actor":"forjado","prev":"` + prev + `"`
				f, _ := os.OpenFile(filepath.Clean(p), os.O_APPEND|os.O_WRONLY, 0o600)
				if _, err := f.WriteString(body + `,"hash":"` + audit.Hash(prev, body) + `"}` + "\n"); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				tr2 := telOpen(t, dir, 1000, 1<<20, clk, nil)
				if _, err := tr2.Append("panel.siem_test", []audit.Field{{K: "result", V: "ok"}}); err != nil {
					t.Fatal(err)
				}
				if err := tr2.Close(); err != nil {
					t.Fatal(err)
				}
				r := audit.VerifyFiles(g, telSegments(t, dir), telKeys())
				all, _ := os.ReadFile(filepath.Clean(p))
				covered := r.BrokenAt == 0 && strings.Contains(string(all), `"actor":"forjado"`) && r.LastCheckpointSeq > uint64(lm["seq"].(float64))
				return fmt.Sprintf("BrokenAt=%d, linha forjada presente e coberta pelo checkpoint seq %d", r.BrokenAt, r.LastCheckpointSeq), covered
			}},
	}
}

// ---------------------------------------------------------------- log de decisão do gate e eventos do sync (BK-T44, BK-R15)

func telGateCases() []Case {
	return []Case{
		{ID: "BAT-TEL-10", Module: "audit", Threat: "ST-145",
			Attack:   "trocar deny por allow numa linha do log de decisão do gate",
			Expected: "gate.VerifyChain quebra na linha e a ingestão emite audit.chain_broken",
			Run: func(t *testing.T) (string, bool) {
				ls := telGateLog(t)
				ls[0] = strings.Replace(ls[0], `"decision":"deny"`, `"decision":"allow"`, 1)
				n := gate.VerifyChain("cfg-hash", ls)
				types := strings.Join(telIngestTypes(t, "cfg-hash", ls), ",")
				return fmt.Sprintf("VerifyChain=%d ingest=%s", n, types), n == 1 && strings.HasPrefix(types, "audit.chain_broken,gate.decision")
			}},
		{ID: "BAT-TEL-11", Module: "audit", Threat: "ST-145",
			Attack:   "evento cpsync.applied adulterado (loosening true -> false, versão 7 -> 9), removido ou trocado de ordem",
			Expected: "cada adulteração quebra a cadeia e gera audit.chain_broken na ingestão",
			Run: func(t *testing.T) (string, bool) {
				muts := []struct {
					name string
					f    func([]string) []string
				}{
					{"afrouxamento escondido", func(l []string) []string {
						l[1] = strings.Replace(l[1], `"loosening":"true"`, `"loosening":"false"`, 1)
						return l
					}},
					{"versão", func(l []string) []string { l[1] = strings.Replace(l[1], `"version":"7"`, `"version":"9"`, 1); return l }},
					{"removido", func(l []string) []string { return append(l[:1:1], l[2:]...) }},
					{"reordenado", func(l []string) []string { l[1], l[3] = l[3], l[1]; return l }},
				}
				var got []string
				ok := true
				for _, m := range muts {
					ls := m.f(telGateLog(t))
					n := gate.VerifyChain("cfg-hash", ls)
					alert := strings.Contains(strings.Join(telIngestTypes(t, "cfg-hash", ls), ","), "audit.chain_broken")
					got = append(got, fmt.Sprintf("%s:%d/%v", m.name, n, alert))
					ok = ok && n != 0 && alert
				}
				return strings.Join(got, " "), ok
			}},
		{ID: "BAT-TEL-12", Module: "audit", Threat: "ST-145",
			Attack: "reescrever o log do gate inteiro escondendo o afrouxamento e recalculando toda a cadeia (sem chave nenhuma); " +
				"limite de projeto: cpsync.* não vai para a trilha assinada (Q3, TT-22)",
			Expected: "limite: a cadeia sem chave aceita; só o SIEM (que leu o original) mostra a diferença",
			Run: func(t *testing.T) (string, bool) {
				ls := telGateLog(t)
				ls[1] = strings.Replace(ls[1], `"loosening":"true"`, `"loosening":"false"`, 1)
				re := telRechain("cfg-hash", ls, false, false)
				n := gate.VerifyChain("cfg-hash", re)
				types := strings.Join(telIngestTypes(t, "cfg-hash", re), ",")
				return fmt.Sprintf("VerifyChain=%d ingest=%s", n, types), n == 0 && !strings.Contains(types, "chain_broken")
			}},
		{ID: "BAT-TEL-13", Module: "audit", Threat: "ST-142",
			Attack:   `gate.Event com campos "prev"/"hash" e valor com ,"hash":" e aspas para forjar elo ou membro`,
			Expected: "campos da linha não são sobrescritos, a cadeia confere e o valor sai literal num membro só",
			Run: func(t *testing.T) (string, bool) {
				var buf bytes.Buffer
				l := gate.NewJSONDecisionLog(&buf, 4, "cfg-hash")
				inj := `x","hash":"forjado","prev":"forjado`
				l.Event(gate.Event{At: telAt, Kind: "cpsync.applied", Fields: map[string]string{"prev": "forjado", "hash": "forjado",
					"seq": "999", "diff": inj, `k"ey`: "v\nFORGED"}})
				l.Close()
				ls := strings.Split(strings.TrimSpace(buf.String()), "\n")
				n := gate.VerifyChain("cfg-hash", ls)
				var m map[string]any
				err := json.Unmarshal([]byte(ls[0]), &m)
				ok := len(ls) == 1 && n == 0 && err == nil && m["diff"] == inj && m["prev"] == "cfg-hash" && m["hash"] != "forjado" &&
					m["seq"] == float64(1)
				return fmt.Sprintf("linhas=%d VerifyChain=%d prev=%v seq=%v diff literal=%v", len(ls), n, m["prev"], m["seq"], m["diff"] == inj), ok
			}},
	}
}

// ---------------------------------------------------------------- injeção nos formatos do SIEM (ST-142, BK-T50, BK-T51)

func telFormatCases() []Case {
	return []Case{
		{ID: "BAT-TEL-14", Module: "telemetry", Threat: "ST-142",
			Attack: "texto do atacante com LF, CR, ], |, =, \\, tab, ESC, NUL, VT/FF, NEL, U+2028, U+2029 e UTF-8 inválido em " +
				"detail, path, reason e host, direto no formatador (sem o Sanitizer, defesa em profundidade)",
			Expected: "nos três formatos: uma mensagem, sem LF/CR/NUL, SD com 6 parâmetros, mesmo número de campos que o evento benigno",
			Run: func(t *testing.T) (string, bool) {
				var bad []string
				for _, f := range telFormats {
					want, err := telShape(telFormat(t, telGuardEvent("benigno", "guard.TAMPER", "h1.example.com"), f), f)
					if err != nil {
						t.Fatalf("benigno %s: %v", f, err)
					}
					for _, v := range telHostile {
						msg := telFormat(t, telGuardEvent(v, "guard."+v, "h"+v), f)
						got, err := telShape(msg, f)
						if err != nil || got != want {
							bad = append(bad, fmt.Sprintf("%s %q: %v %s", f, v, err, got))
						}
					}
				}
				if len(bad) > 0 {
					return strings.Join(bad, "; "), false
				}
				return fmt.Sprintf("%d entradas x 3 formatos: um registro, campos iguais ao benigno", len(telHostile)), true
			}},
		{ID: "BAT-TEL-15", Module: "telemetry", Threat: "ST-142",
			Attack:   "U+2028, U+2029 e U+0085 (separadores Unicode de linha) num valor, direto no formatador",
			Expected: "nenhum separador Unicode cru em nenhum formato (receptores que quebram linha neles não veem duas)",
			Run: func(t *testing.T) (string, bool) {
				var bad []string
				for _, f := range telFormats {
					for _, sep := range []string{" ", " ", "\u0085"} {
						msg := telFormat(t, telGuardEvent("a"+sep+"FORGED", "guard.TAMPER", "h1.example.com"), f)
						if bytes.Contains(msg, []byte(sep)) {
							bad = append(bad, fmt.Sprintf("%s cru em %s", strconv.QuoteToASCII(sep), f))
						}
					}
				}
				if len(bad) > 0 {
					return strings.Join(bad, ", "), false
				}
				return "nenhum separador cru", true
			}},
		{ID: "BAT-TEL-16", Module: "telemetry", Threat: "ST-142",
			Attack: "os mesmos textos hostis pelo caminho real (Raw -> Sanitizer.Clean -> Format) em guard.event detail, path e subject",
			Expected: "com controle, separador Unicode ou UTF-8 inválido: recusado e contado (cause value); só metacaracteres " +
				"imprimíveis: mantido, escapado, e a mensagem tem a forma do evento benigno nos três formatos",
			Run: func(t *testing.T) (string, bool) {
				san, d := telSan(t)
				var bad []string
				dropped := 0
				for _, f := range telFormats {
					be, _ := san.Clean(telemetry.Raw{Source: "guard", Type: "guard.event", Outcome: "alert", Reason: "guard.TAMPER", At: telAt,
						Attrs: map[string]any{"detail": "ok", "path": "/v1/ok", "subject": "ok", "kind": "tamper"}})
					want, _ := telShape(telFormat(t, be, f), f)
					for _, v := range telHostile {
						e, ok := san.Clean(telemetry.Raw{Source: "guard", Type: "guard.event", Outcome: "alert", Reason: "guard.TAMPER", At: telAt,
							Attrs: map[string]any{"detail": v, "path": "/v1/" + v, "subject": v, "kind": "tamper"}})
						if !ok {
							t.Fatal("evento inteiro recusado")
						}
						_, kept := e.Attrs["detail"]
						if kept != !telHasControl(v) {
							bad = append(bad, fmt.Sprintf("%q mantido=%v", v, kept))
						}
						if !kept {
							dropped++
							continue
						}
						if got, err := telShape(telFormat(t, e, f), f); err != nil || got != want {
							bad = append(bad, fmt.Sprintf("%s %q: %v", f, v, err))
						}
					}
				}
				n := d.Snapshot()["guard/value"]
				return fmt.Sprintf("recusados=%d (guard/value=%d), problemas=%v", dropped, n, bad), len(bad) == 0 && n == uint64(3*dropped)
			}},
		{ID: "BAT-TEL-17", Module: "telemetry", Threat: "ST-142",
			Attack: "transação Coraza com URI, cabeçalho Cookie, corpo, matched data e mensagem de regra contendo LF, um " +
				"cabeçalho CEF falso e um token canário; tags com LF",
			Expected: "Coraza -> Clean -> Format não leva nada disso a nenhum formato",
			Run: func(t *testing.T) (string, bool) {
				evil := "x\nFORGED CEF:0|Possessio|x|1|y|z|10| act=allow CANARYtok"
				line, _ := json.Marshal(map[string]any{
					"transaction": map[string]any{"id": "tx-1", "client_ip": "198.51.100.7", "unix_timestamp": 1800000000, "is_interrupted": true,
						"request":  map[string]any{"method": "POST", "uri": "/login?" + evil, "headers": map[string]any{"cookie": []string{"session=CANARYck"}}, "body": evil},
						"response": map[string]any{"status": 403}, "producer": map[string]any{"rule_engine": "On"}},
					"messages": []any{map[string]any{"message": evil, "data": map[string]any{"id": 942100, "msg": evil, "data": "Matched Data: " + evil,
						"severity": 2, "tags": []string{"attack-sqli", "FORGED\nx", "FORGED x"}}}},
				})
				rs, err := (ingest.Coraza{}).Parse(string(line))
				if err != nil || len(rs) != 1 {
					t.Fatalf("parse: %v %d", err, len(rs))
				}
				san, _ := telSan(t)
				e, _ := san.Clean(rs[0])
				var bad []string
				for _, f := range telFormats {
					msg := telFormat(t, e, f)
					for _, mk := range []string{"FORGED", "CANARY", "hunter", "login?"} {
						if bytes.Contains(msg, []byte(mk)) {
							bad = append(bad, f+":"+mk)
						}
					}
				}
				return fmt.Sprintf("marcadores na saída: %v (tags: %v)", bad, e.Attrs["tags"]), len(bad) == 0
			}},
		{ID: "BAT-TEL-18", Module: "telemetry", Threat: "ST-142",
			Attack: "linha do log do possessio-waf fora do formato de match (path com espaço e acima do teto) carregando o texto " +
				"'possessio-waf: ALARM mode file unreadable, keeping mode=monitor:' e 'possessio-waf: mode=monitor rule_set='",
			Expected: "ingestor ignora e conta; nenhum waf.alarm forjado e o modo corrente (enforce) não muda",
			Run: func(t *testing.T) (string, bool) {
				w := &ingest.WAF{}
				if _, err := w.Parse("2026/11/29 00:40:00 possessio-waf: mode=enforce rule_set=coreruleset-v4.20.0"); err != nil {
					t.Fatal(err)
				}
				pad := strings.Repeat("a", 240)
				evil := []string{
					`2026/11/29 00:40:01 possessio-waf rule=942100 severity=critical disruptive=false tx="r1" path="/` + pad +
						` possessio-waf: ALARM mode file unreadable, keeping mode=monitor: x"`,
					`2026/11/29 00:40:01 possessio-waf rule=942100 severity=critical disruptive=false tx="r1" path="/` + pad +
						` possessio-waf: mode=monitor rule_set=x"`,
				}
				var forged []string
				for _, l := range evil {
					rs, _ := w.Parse(l)
					for _, r := range rs {
						forged = append(forged, r.Type+"/"+r.Reason)
					}
				}
				rs, _ := w.Parse(`2026/11/29 00:40:02 possessio-waf rule=949110 severity=emergency disruptive=true tx="r2" path="/v1/login"`)
				mode := ""
				if len(rs) == 1 {
					mode, _ = rs[0].Attrs["engine"].(string)
				}
				return fmt.Sprintf("eventos forjados=%v; modo do match seguinte=%s", forged, mode), len(forged) == 0 && mode == "enforce"
			}},
	}
}

// telHasControl diz se o valor tem o que o Sanitizer recusa por forma (BK-T21): controle, separador Unicode, UTF-8 inválido.
func telHasControl(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

func telFormat(t *testing.T, e telemetry.Event, f string) []byte {
	t.Helper()
	msg, err := syslog.Format(e, telDest(f), "-")
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// ---------------------------------------------------------------- segredos (ST-144, BK-T20, BK-T21)

var telCanaries = []string{
	"Bearer CANARYbearer0123456789",
	"bearer CANARYlower0123456789",
	"DPoP eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2In0.eyJodG0iOiJQT1NUIn0.CANARYsig",
	"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJDQU5BUlkifQ.CANARYjws",
	"Cookie: session=CANARYcookie",
	"set-cookie: id=CANARYsetcookie",
	"Authorization: Basic CANARYbasic",
	"-----BEGIN EC PRIVATE KEY-----CANARYpem",
	`{"kty":"EC","crv":"P-256","d":"CANARYjwkd"}`,
	"access_token=CANARYaccess",
	"refresh_token=CANARYrefresh",
	"password=CANARYpw",
}

func telSecretCases() []Case {
	return []Case{
		{ID: "BAT-TEL-19", Module: "telemetry", Threat: "ST-144",
			Attack:   "canários (Bearer, proof DPoP, JWS, Cookie, Set-Cookie, Authorization, PEM, JWK com d, access_token=...) em todo atributo de texto de todo tipo do catálogo",
			Expected: "nenhum canário chega à mensagem em nenhum dos três formatos",
			Run: func(t *testing.T) (string, bool) {
				san, _ := telSan(t)
				var leaks []string
				n := 0
				for typ, spec := range telemetry.Catalog {
					for k, kind := range spec.Attrs {
						if kind == telemetry.Int || kind == telemetry.Bool {
							continue
						}
						for _, c := range telCanaries {
							v := c
							if kind == telemetry.Path {
								v = "/" + c
							}
							e, ok := san.Clean(telemetry.Raw{Source: spec.Source, Type: typ, Outcome: "info", Reason: "telemetry.TEST", At: telAt,
								Attrs: map[string]any{k: v}})
							if !ok {
								continue
							}
							for _, f := range telFormats {
								n++
								if bytes.Contains(telFormat(t, e, f), []byte("CANARY")) {
									leaks = append(leaks, typ+"."+k+"/"+f)
								}
							}
						}
					}
				}
				if len(leaks) > 0 {
					return fmt.Sprintf("%d vazamentos: %v", len(leaks), leaks[:min(5, len(leaks))]), false
				}
				return fmt.Sprintf("%d mensagens, nenhum canário", n), true
			}},
		{ID: "BAT-TEL-20", Module: "telemetry", Threat: "ST-144",
			Attack:   "proof DPoP compacto cujo cabeçalho e payload JSON têm espaço depois da chave ({ \"typ\"...) e por isso não começam com eyJ, num campo de texto (guard.event detail)",
			Expected: "recusado como segredo (BK-T21: JWS ou JWT compacto)",
			Run: func(t *testing.T) (string, bool) {
				b := base64.RawURLEncoding.EncodeToString
				jws := b([]byte(`{ "typ":"dpop+jwt","alg":"ES256"}`)) + "." + b([]byte(`{ "htm":"POST","htu":"https://api.example.com/x","jti":"CANARY"}`)) +
					"." + b(bytes.Repeat([]byte{7}, 64))
				return telOneValue(t, "detail", jws)
			}},
		{ID: "BAT-TEL-21", Module: "telemetry", Threat: "ST-144",
			Attack:   "valor de cookie de sessão sem o prefixo Cookie: (JSESSIONID=..., PHPSESSID=...) num campo de texto",
			Expected: "recusado (BK-T20: cookies nunca saem)",
			Run: func(t *testing.T) (string, bool) {
				o1, ok1 := telOneValue(t, "detail", "JSESSIONID=CANARY0123456789ABCDEF")
				o2, ok2 := telOneValue(t, "detail", "PHPSESSID=CANARY0123456789abcdef")
				return "JSESSIONID: " + o1 + "; PHPSESSID: " + o2, ok1 && ok2
			}},
		{ID: "BAT-TEL-22", Module: "telemetry", Threat: "ST-144",
			Attack:   "argumentos de processo com token e cwd no export do Tetragon",
			Expected: "nunca chegam ao evento nem à mensagem",
			Run: func(t *testing.T) (string, bool) {
				// cabeçalho à parte: a linha de comando com curl e Authorization literal é lida como segredo pelo gitleaks
				const canaryBearer = "Authorization: Bearer CANARYarg"
				line := `{"process_exec":{"process":{"binary":"/bin/sh","arguments":"-c curl -H '` + canaryBearer + `'","cwd":"/tmp/CANARYcwd",` +
					`"pod":{"namespace":"possessio","name":"gate-1","container":{"name":"gate"},"pod_labels":{"possessio.component":"gate"}}}},` +
					`"node_name":"node-1","time":"2027-01-15T08:00:00Z"}`
				rs, err := (&ingest.Tetragon{}).Parse(line)
				if err != nil || len(rs) != 1 {
					t.Fatalf("parse: %v %d", err, len(rs))
				}
				san, _ := telSan(t)
				e, _ := san.Clean(rs[0])
				for _, f := range telFormats {
					if bytes.Contains(telFormat(t, e, f), []byte("CANARY")) {
						return "canário em " + f, false
					}
				}
				return "nenhum canário", true
			}},
	}
}

// telOneValue manda v no atributo k de guard.event e diz se ele foi recusado e não chegou a nenhum formato.
func telOneValue(t *testing.T, k, v string) (string, bool) {
	san, d := telSan(t)
	e, _ := san.Clean(telemetry.Raw{Source: "guard", Type: "guard.event", Outcome: "alert", Reason: "guard.TAMPER", At: telAt,
		Attrs: map[string]any{k: v}})
	_, kept := e.Attrs[k]
	var in []string
	for _, f := range telFormats {
		if bytes.Contains(telFormat(t, e, f), []byte("CANARY")) {
			in = append(in, f)
		}
	}
	return fmt.Sprintf("atributo mantido=%v, em %v, guard/secret=%d", kept, in, d.Snapshot()["guard/secret"]), !kept && len(in) == 0
}

// ---------------------------------------------------------------- ingestor (ST-152, BK-T76)

func telIngestCases() []Case {
	return []Case{
		{ID: "BAT-TEL-23", Module: "telemetry", Threat: "ST-152",
			Attack: "linha gigante (> 256 KiB), aninhamento 40, chave duplicada (inclusive hash duplicado no log do gate), " +
				"dados depois do valor e não-JSON contra os ingestores Tetragon, Coraza, coletor e log do gate",
			Expected: "ErrLine sem ecoar a entrada; nenhum evento",
			Run: func(t *testing.T) (string, bool) {
				lines := map[string]string{
					"gigante":       `{"x":"` + strings.Repeat("CANARY", ingest.MaxLine/6+1) + `"}`,
					"profunda":      strings.Repeat(`{"a":`, 40) + `"CANARY"` + strings.Repeat("}", 40),
					"duplicada":     `{"a":"CANARY","a":2}`,
					"hash-dup":      `{"v":1,"seq":1,"decision":"deny","prev":"cfg-hash","hash":"CANARY","hash":"b"}`,
					"lixo-depois":   `{"a":1} {"CANARY":2}`,
					"não-json":      "CANARY not json",
					"utf8-inválido": "{\"a\":\"CANARY\xff\"}",
				}
				var bad []string
				for _, p := range []ingest.Parser{&ingest.Tetragon{}, ingest.Coraza{}, &ingest.Collector{}, &ingest.GateLog{Genesis: "cfg-hash"}} {
					for name, l := range lines {
						rs, err := p.Parse(l)
						if err != ingest.ErrLine || len(rs) != 0 || (err != nil && strings.Contains(err.Error(), "CANARY")) {
							bad = append(bad, fmt.Sprintf("%T/%s: err=%v eventos=%d", p, name, err, len(rs)))
						}
					}
				}
				if _, err := (&ingest.WAF{}).Parse(lines["gigante"]); err != ingest.ErrLine {
					bad = append(bad, "WAF/gigante aceito")
				}
				if len(bad) > 0 {
					return strings.Join(bad, "; "), false
				}
				return fmt.Sprintf("%d linhas x 4 parsers + WAF: todas ErrLine, nada ecoado", len(lines)), true
			}},
		{ID: "BAT-TEL-24", Module: "telemetry", Threat: "ST-152",
			Attack:   "arquivo seguido com linha de 256 KiB + 10 sem LF por perto, seguida de uma linha boa",
			Expected: "Tail pula e conta a gigante (Oversized=1), entrega só a boa",
			Run: func(t *testing.T) (string, bool) {
				p := filepath.Join(t.TempDir(), "x.log")
				if err := os.WriteFile(p, []byte(strings.Repeat("x", ingest.MaxLine+10)+"\nok\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				tl := ingest.NewTail(p, false)
				defer tl.Close()
				got := tl.Poll()
				return fmt.Sprintf("linhas=%v Oversized=%d", got, tl.Oversized), len(got) == 1 && got[0] == "ok" && tl.Oversized == 1
			}},
	}
}

// ---------------------------------------------------------------- pseudônimos (ST-149, BK-T22)

func telPseudoCases() []Case {
	return []Case{
		{ID: "BAT-TEL-25", Module: "telemetry", Threat: "ST-149",
			Attack: "enumerar um espaço pequeno de identificadores (20 000 números de 11 dígitos) contra o pseudônimo de sub, " +
				"com SHA-256 sem chave, HMAC com chave vazia e chaves adivinhadas",
			Expected: "sem a chave nada casa; com a chave do tenant casa (a chave é o único segredo); sub e device diferem",
			Run: func(t *testing.T) (string, bool) {
				san, _ := telSan(t)
				secret := "00000012345"
				target := san.Pseudonym("sub", secret)
				guesses := [][]byte{nil, make([]byte, 32), []byte("tenant-a"), bytes.Repeat([]byte("a"), 32)}
				hitsNoKey := 0
				hitKey := ""
				for i := 0; i < 20000; i++ {
					v := fmt.Sprintf("%011d", i)
					s := sha256.Sum256([]byte(v))
					if "p1:"+base64.RawURLEncoding.EncodeToString(s[:16]) == target {
						hitsNoKey++
					}
					for _, k := range guesses {
						if telemetry.Pseudonym(k, "sub", v) == target {
							hitsNoKey++
						}
					}
					if telemetry.Pseudonym(telPseudoKey, "sub", v) == target {
						hitKey = v
					}
				}
				sep := telemetry.Pseudonym(telPseudoKey, "sub", secret) != telemetry.Pseudonym(telPseudoKey, "device", secret)
				return fmt.Sprintf("acertos sem chave=%d, com chave achou=%v, domínios separados=%v", hitsNoKey, hitKey == secret, sep),
					hitsNoKey == 0 && hitKey == secret && sep && !strings.Contains(target, secret)
			}},
		{ID: "BAT-TEL-26", Module: "telemetry", Threat: "ST-149",
			Attack:   "fazer o sub_hash sem chave do gate (reversível por enumeração) sair para o SIEM, em processo (source.Gate) e pela ingestão do log",
			Expected: "o sub_hash nunca aparece; sai só o pseudônimo HMAC p1: dele",
			Run: func(t *testing.T) (string, bool) {
				subHash := "UNKEYEDsubhash0123456789abcdefABCDEF_-xyz"
				rec := gate.DecisionRecord{At: telAt, RID: "r1", Route: "pix", Mode: "enforce", Decision: "deny", Status: 401,
					Reason: "proof.MISSING", SubHash: subHash, JKT: "jktRAW0123456789"}
				var raws []telemetry.Raw
				source.Gate{Emit: func(r telemetry.Raw) { raws = append(raws, r) }}.Record(rec)
				var buf bytes.Buffer
				l := gate.NewJSONDecisionLog(&buf, 4, "cfg-hash")
				l.Record(rec)
				l.Close()
				rs, err := (&ingest.GateLog{Genesis: "cfg-hash"}).Parse(strings.TrimSpace(buf.String()))
				if err != nil {
					t.Fatal(err)
				}
				raws = append(raws, rs...)
				san, _ := telSan(t)
				want := telemetry.Pseudonym(telPseudoKey, "sub", subHash)
				var bad []string
				for i, r := range raws {
					e, _ := san.Clean(r)
					if e.Attrs["sub"] != want {
						bad = append(bad, fmt.Sprintf("#%d sub=%v", i, e.Attrs["sub"]))
					}
					for _, f := range telFormats {
						msg := telFormat(t, e, f)
						if bytes.Contains(msg, []byte(subHash)) || bytes.Contains(msg, []byte("jktRAW")) {
							bad = append(bad, fmt.Sprintf("#%d cru em %s", i, f))
						}
					}
				}
				return fmt.Sprintf("caminhos=%d problemas=%v", len(raws), bad), len(raws) == 2 && len(bad) == 0
			}},
	}
}

func init() {
	register(telAuditCases()...)
	register(telGateCases()...)
	register(telFormatCases()...)
	register(telSecretCases()...)
	register(telIngestCases()...)
	register(telPseudoCases()...)
}

// tamperFile troca a primeira ocorrência de old por new no arquivo name de dir, lido e gravado por os.Root:
// a adulteração que o teste faz fica presa ao diretório temporário dele.
func tamperFile(t *testing.T, dir, name, old, new string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(name, []byte(strings.Replace(string(b), old, new, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}
