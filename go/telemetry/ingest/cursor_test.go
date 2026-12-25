// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// restart grava o cursor de tl, fecha e devolve outro seguidor que continua dele, como num reinício do processo.
func restart(t *testing.T, tl *Tail, fromEnd bool) *Tail {
	t.Helper()
	c, ok := tl.Cursor()
	if !ok {
		t.Fatal("sem cursor")
	}
	tl.Close()
	f := filepath.Join(t.TempDir(), "cursors.json")
	if err := SaveCursors(f, map[string]Cursor{"x": c}); err != nil {
		t.Fatal(err)
	}
	m, err := LoadCursors(f)
	if err != nil {
		t.Fatal(err)
	}
	n := NewTail(tl.path, fromEnd)
	n.Resume(m["x"])
	return n
}

func want(t *testing.T, what string, tl *Tail, lines string) {
	t.Helper()
	if got := strings.Join(tl.Poll(), ","); got != lines {
		t.Fatalf("%s: %q, quero %q", what, got, lines)
	}
}

// BK-T85, ST-1144: reiniciar não repete nem pula linha; rotação e truncamento com a telemetria parada são percebidos.
func TestTailResumesAcrossRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "decisions.log")
	put(t, p, "a\nb\npar")
	tl := NewTail(p, false)
	want(t, "início", tl, "a,b")
	tl = restart(t, tl, false)
	want(t, "reinício sem nada novo", tl, "")
	tl = restart(t, tl, false)
	put(t, p, "a\nb\npartial\nc\n")
	want(t, "a linha que estava pela metade sai inteira", tl, "partial,c")

	tl = restart(t, tl, false)
	put(t, p, "a\nb\npartial\nc\nd\n")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	put(t, p, "new-1\nnew-2\nnew-3\nnew-4\nnew-5\n") // maior que a posição guardada
	want(t, "girado: o resto do antigo e o novo desde o começo", tl, "d,new-1,new-2,new-3,new-4,new-5")

	tl = restart(t, tl, false)
	put(t, p, "t\n") // truncado e reescrito no mesmo inode
	want(t, "truncado", tl, "t")
	tl = restart(t, tl, false)
	put(t, p, "outro começo, maior que antes\n")
	want(t, "truncado e já maior que a posição", tl, "outro começo, maior que antes")
	tl.Close()
}

// O Tetragon começa do fim só na primeira vez; depois segue de onde parou, e arquivo que nasce depois é lido inteiro.
func TestTailFromEndOnlyOnFirstStart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tetragon.log")
	put(t, p, "old\n")
	tl := NewTail(p, true)
	want(t, "primeira partida", tl, "")
	tl = restart(t, tl, true)
	put(t, p, "old\nwhile-down\n")
	want(t, "escrito com a telemetria parada", tl, "while-down")
	tl.Close()
	q := filepath.Join(t.TempDir(), "tetragon.log")
	tl = NewTail(q, true)
	want(t, "ainda não existe", tl, "")
	put(t, q, "first\n")
	want(t, "nasceu depois", tl, "first")
	tl.Close()
}

// BK-T85: o fim é o da partida, não o do primeiro Poll. Linha escrita nesse intervalo (posições ilegíveis, telemetria
// subindo devagar) é nova e sai; antes, o primeiro Poll pulava para o fim e ela se perdia.
func TestTailFromEndIsTheEndAtStart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "decisions.log")
	put(t, p, "old\n")
	tl := NewTail(p, true)
	f, err := os.OpenFile(filepath.Clean(p), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("between\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	want(t, "escrito antes do primeiro Poll", tl, "between")
	tl.Close()

	tl = NewTail(p, true)
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	put(t, p, "rotated-1\n")
	want(t, "girado antes do primeiro Poll: o arquivo novo é todo novo", tl, "rotated-1")
	tl.Close()

	tl = NewTail(p, true)
	put(t, p, "t\n") // truncado e reescrito no mesmo inode antes do primeiro Poll
	want(t, "truncado antes do primeiro Poll", tl, "t")
	tl.Close()
}

func TestCursorsRefuseGarbageAndOtherPath(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "cursors.json")
	if m, err := LoadCursors(f); err != nil || len(m) != 0 {
		t.Fatalf("ausente: %v %v", m, err)
	}
	put(t, f, "{lixo")
	if m, err := LoadCursors(f); err == nil || len(m) != 0 {
		t.Fatalf("lixo: %v %v", m, err)
	}
	p := filepath.Join(d, "a.log")
	put(t, p, "a\nb\n")
	for _, c := range []Cursor{{Path: "/outro", Offset: 2, HeadLen: 2}, {Path: p, Offset: -1}, {Path: p, Offset: 2, HeadLen: 1 << 40}, {Path: p, Offset: 2, HeadLen: 2, Head: "x"}} {
		tl := NewTail(p, false)
		tl.Resume(c)
		want(t, "cursor que não serve lê do começo", tl, "a,b")
		tl.Close()
	}
}

// A cadeia do gate e o modo do WAF continuam valendo depois do reinício.
func TestParserStateSurvivesRestart(t *testing.T) {
	g := &GateLog{}
	must(t)(g.Parse(`{"seq":1,"prev":"g","hash":"h1"}`))
	h := &GateLog{}
	h.Restore(g.State())
	rs := must(t)(h.Parse(`{"seq":9,"prev":"h8","hash":"h9","decision":"allow"}`))
	if len(rs) != 2 || rs[0].Type != "audit.chain_broken" || rs[0].Attrs["line"] != int64(2) {
		t.Fatalf("linha removida com a telemetria parada: %+v", rs)
	}
	w := &WAF{}
	must(t)(w.Parse(`2027/01/15 08:00:00 possessio-waf: mode=enforce rule_set=possessio-6`))
	x := &WAF{}
	x.Restore(w.State())
	if x.mode != "enforce" {
		t.Fatalf("modo: %q", x.mode)
	}
	x.Restore(map[string]string{"mode": "off"})
	if x.mode != "enforce" {
		t.Fatal("modo inválido aceito")
	}
}

// --- Tetragon instalado no servidor, sem Kubernetes (BK-T86) ---

// Formato do export (tetragon.proto: process.docker em vez de process.pod) com as políticas de tetragon/standalone.
const (
	hostKprobe = `{"process_kprobe":{"process":{"exec_id":"aG9zdDox","pid":4242,"uid":65532,"cwd":"/","binary":"/possessio-gate","arguments":"--token=s3cr3t","flags":"execve rootcwd clone","start_time":"2027-01-15T08:00:00.000000000Z","auid":4294967295,"docker":"551e161c47d8ff0","parent_exec_id":"aG9zdDoy","tid":4242},"parent":{"exec_id":"aG9zdDoy","pid":4200,"uid":0,"binary":"/usr/bin/containerd-shim-runc-v2"},"function_name":"security_socket_connect","args":[{"sock_arg":{"family":"AF_INET","daddr":"203.0.113.50","dport":4444}}],"action":"KPROBE_ACTION_POST","policy_name":"possessio-gate-egress-monitor","return_action":"KPROBE_ACTION_POST"},"node_name":"server-1","time":"2027-01-15T08:00:01.000000000Z"}`
	hostExec   = `{"process_exec":{"process":{"exec_id":"aG9zdDoz","pid":4300,"uid":65532,"cwd":"/tmp/secret-dir","binary":"/bin/sh","arguments":"-c id","flags":"execve clone","docker":"551e161c47d8ff0","parent_exec_id":"aG9zdDox"},"parent":{"exec_id":"aG9zdDox","pid":4242,"binary":"/usr/local/bin/envoy","docker":"551e161c47d8ff0"}},"node_name":"server-1","time":"2027-01-15T08:00:02Z"}`
)

func TestTetragonOnTheHostWithoutKubernetes(t *testing.T) {
	tg := &Tetragon{}
	rs := must(t)(tg.Parse(hostKprobe))
	if len(rs) != 1 || rs[0].Component != "gate" || rs[0].Reason != "tetragon.gate-egress-monitor" || rs[0].Attrs["binary"] != "/possessio-gate" ||
		rs[0].Attrs["container"] != "551e161c47d8ff0" || rs[0].Attrs["node"] != "server-1" || rs[0].Attrs["dst_ip"] != "203.0.113.50" {
		t.Fatalf("kprobe: %+v", rs)
	}
	if _, ok := rs[0].Attrs["pod"]; ok {
		t.Fatalf("pod num evento sem pod: %v", rs[0].Attrs)
	}
	rs = must(t)(tg.Parse(hostExec))
	if len(rs) != 1 || rs[0].Component != "envoy" || rs[0].Attrs["binary"] != "/bin/sh" {
		t.Fatalf("shell aberto pelo envoy: %+v", rs)
	}
	for _, v := range rs[0].Attrs {
		if s, _ := v.(string); strings.Contains(s, "secret-dir") || strings.Contains(s, "-c id") {
			t.Fatalf("argumento ou cwd saiu: %v", rs[0].Attrs)
		}
	}
	for what, l := range map[string]string{
		"processo comum do servidor": strings.Replace(hostExec, "/usr/local/bin/envoy", "/usr/sbin/sshd", 1),
		"healthcheck pelo runtime":   strings.Replace(strings.Replace(hostExec, "/usr/local/bin/envoy", "/usr/bin/runc", 1), "/bin/sh", "/possessio-gate", 1),
		"serviço que se reexecuta":   strings.Replace(hostExec, "/bin/sh", "/usr/local/bin/envoy", 1),
		"postgres fora da pilha":     strings.ReplaceAll(hostExec, `,"docker":"551e161c47d8ff0"`, ""),
		"pai fora de contêiner":      strings.Replace(hostExec, `"/usr/local/bin/envoy","docker":"551e161c47d8ff0"`, `"/tmp/possessio-x"`, 1),
		"pai em outro contêiner":     strings.Replace(hostExec, `"/usr/local/bin/envoy","docker":"551e161c47d8ff0"`, `"/usr/local/bin/envoy","docker":"9999"`, 1),
		"filho fora de contêiner":    strings.Replace(hostExec, `"flags":"execve clone","docker":"551e161c47d8ff0",`, `"flags":"execve clone",`, 1),
		"política de outro":          strings.Replace(hostKprobe, "possessio-gate-egress-monitor", "outra", 1),
		"pod sem o rótulo":           strings.Replace(hostKprobe, `"docker":"551e161c47d8ff0"`, `"pod":{"name":"x"}`, 1),
		"evento sem processo":        `{"process_kprobe":{"policy_name":"possessio-gate-exec-monitor"}}`,
	} {
		if rs := must(t)(tg.Parse(l)); len(rs) != 0 {
			t.Fatalf("%s: %+v", what, rs)
		}
	}
	for in, want := range map[string]string{"/possessio-waf": "waf", "/usr/local/bin/envoy": "envoy", "/x/A b\"": "a-b-", "/x/9": "unknown", "": "unknown"} {
		if got := binaryName(in); got != want {
			t.Fatalf("binaryName(%q)=%q, quero %q", in, got, want)
		}
	}
}
