// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Casos do possessio-sensor e do possessio-fence (go/sensor/internal/*). Cada caso monta os objetos pela API
// pública dos pacotes internos, com os mesmos fakes que os testes de unidade usam (executor de firewall falso,
// /proc/net/tcp sintético, arquivos temporários), e nunca reimplementa a decisão que está sendo atacada.
package battery

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/bypass"
	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/fence"
	"possessio/sensor/internal/netconn"
	"possessio/sensor/internal/pkg"
	"possessio/sensor/internal/redact"
	"possessio/sensor/internal/strictjson"
	"possessio/sensor/internal/tail"
	"possessio/sensor/internal/tier"
	"possessio/sensor/internal/update"
)

// ---------------------------------------------------------------------------------------------------------------
// Ambiente do fence: operadores Ed25519, executor falso (o mesmo comportamento do fakeRunner de fence_test.go),
// conexões estabelecidas simuladas.

var fenT0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

type fenOp struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newFenOp(id string) fenOp {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return fenOp{id, pub, priv}
}

type fenRunner struct {
	runs    [][]string
	present bool
}

func (r *fenRunner) Run(argv []string) ([]byte, error) {
	r.runs = append(r.runs, argv)
	j := strings.Join(argv, " ")
	if strings.Contains(j, " -S INPUT") {
		if r.present {
			return []byte("-A INPUT -p tcp -m tcp --dport 80 -j POSSESSIO-FENCE-80\n"), nil
		}
		return nil, errors.New("absent")
	}
	if strings.Contains(j, "-I INPUT") {
		r.present = true
	}
	if strings.Contains(j, "-D INPUT") {
		r.present = false
	}
	return nil, nil
}

func (r *fenRunner) joined(from int) string {
	var b strings.Builder
	for _, a := range r.runs[from:] {
		b.WriteString(strings.Join(a, " "))
		b.WriteString("\n")
	}
	return b.String()
}

type fenEnv struct {
	f     *fence.Fence
	run   *fenRunner
	a, b  fenOp
	seq   uint64
	conns []netconn.Conn
}

var fenRule = fence.Rule{Port: 80, Proto: "tcp", Allow: []string{"10.0.0.5/32"}}

func newFenEnv(required int, st fence.State) (*fenEnv, error) {
	e := &fenEnv{run: &fenRunner{}, a: newFenOp("ana"), b: newFenOp("bruno")}
	pol := fence.Policy{Host: "web-01", Ports: []uint16{80, 443}, RequiredApply: required,
		Operators: map[string]ed25519.PublicKey{"ana": e.a.pub, "bruno": e.b.pub}}
	f, err := fence.New(pol, fence.IPTables{IPTables: "/sbin/iptables", IP6Tables: "/sbin/ip6tables"}, e.run, st)
	if err != nil {
		return nil, err
	}
	e.conns = []netconn.Conn{
		{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("10.0.0.5:4000")},
		{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("203.0.113.7:4001")},
	}
	f.Conns = func() []netconn.Conn { return e.conns }
	f.Health = func() bool { return true }
	e.f = f
	return e, nil
}

// command monta e assina um comando válido emitido em now; mut altera o corpo antes da assinatura.
func (e *fenEnv) command(action string, now time.Time, mut func(*fence.Command), signers ...fenOp) []byte {
	e.seq++
	c := fence.Command{V: 1, ID: fmt.Sprintf("cmd-%d", e.seq), Host: "web-01", Seq: e.seq,
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Action: action, Rule: fenRule}
	if mut != nil {
		mut(&c)
	}
	w, err := fence.Sign(c, nil, signers[0].id, signers[0].priv)
	if err != nil {
		panic(err)
	}
	for _, s := range signers[1:] {
		w, _ = fence.AddSignature(w, s.id, s.priv)
	}
	return w
}

// applyRule simula e aplica r em now, devolvendo o relatório do apply.
func (e *fenEnv) applyRule(r fence.Rule, now time.Time) fence.Report {
	sim, _ := e.f.Handle(e.command(fence.ActionSimulate, now, func(c *fence.Command) { c.Rule = r }, e.a), now)
	rep, _ := e.f.Handle(e.command(fence.ActionApply, now, func(c *fence.Command) { c.Rule = r; c.PlanHash = sim.PlanHash }, e.a), now)
	return rep
}

func fenRefused(r fence.Report, err error) string {
	return fmt.Sprintf("result=%s reason=%s err=%v", r.Result, r.Reason, err != nil)
}

// ---------------------------------------------------------------------------------------------------------------
// Ambiente do sensor: chave do sensor, selador e coletor de referência.

type senChain struct {
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	sealer *envelope.Sealer
	v      *collector.Verifier
}

func newSenChain() *senChain {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := collector.NewVerifier()
	v.Register("web-01", pub)
	return &senChain{pub: pub, priv: priv, sealer: envelope.NewSealer("web-01", priv, 0, ""), v: v}
}

func senReason(err error) string {
	var e *envelope.Error
	if errors.As(err, &e) {
		return e.Reason
	}
	if err == nil {
		return "aceito"
	}
	return err.Error()
}

// senWire monta um envelope com o corpo exato dado, assinado por priv (para corpos que o Sealer nunca produziria).
func senWire(body []byte, priv ed25519.PrivateKey) []byte {
	w, _ := json.Marshal(map[string]string{
		"body": base64.RawURLEncoding.EncodeToString(body),
		"sig":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, body)),
	})
	return w
}

// senShipLog escreve as linhas num log, lê com o tail, passa pela redação e sela como o agente faz em readLogs
// (BK-N33 antes de sair do host), e entrega ao coletor. Devolve o payload como o coletor o viu.
func senShipLog(t *testing.T, content string) (agent.LogPayload, error) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		return agent.LogPayload{}, err
	}
	tl := tail.New(p, tail.State{})
	lines, _, err := tl.Poll()
	tl.Close()
	if err != nil {
		return agent.LogPayload{}, err
	}
	for i := range lines {
		lines[i].Text = redact.Line(lines[i].Text)
	}
	ch := newSenChain()
	w, err := ch.sealer.Seal(envelope.KindLog, agent.LogPayload{File: p, Lines: lines}, fenT0)
	if err != nil {
		return agent.LogPayload{}, err
	}
	res, err := ch.v.Accept(w, fenT0)
	if err != nil {
		return agent.LogPayload{}, err
	}
	var lp agent.LogPayload
	if err := json.Unmarshal(res.Envelope.Payload, &lp); err != nil {
		return agent.LogPayload{}, err
	}
	return lp, nil
}

func senAllText(lp agent.LogPayload) string {
	var b strings.Builder
	for _, l := range lp.Lines {
		b.WriteString(l.Text)
		b.WriteString("\n")
	}
	return b.String()
}

// ---------------------------------------------------------------------------------------------------------------
// Leitura dos pacotes gerados (só leitura do formato, como em pkg_test.go).

const senPackaging = "../packaging"

func senPkgSpec(component string) (pkg.Spec, error) {
	post, err1 := os.ReadFile(filepath.Clean(filepath.Join(senPackaging, "scripts", component+"-postinst.sh")))
	pre, err2 := os.ReadFile(filepath.Clean(filepath.Join(senPackaging, "scripts", component+"-prerm.sh")))
	ex, err3 := os.ReadFile(filepath.Clean(filepath.Join(senPackaging, "examples", component+".json.example")))
	if err1 != nil || err2 != nil || err3 != nil {
		return pkg.Spec{}, fmt.Errorf("packaging: %v %v %v", err1, err2, err3)
	}
	name := "possessio-" + component
	bin := "/usr/bin/" + name
	if component == "fence" {
		bin = "/usr/sbin/" + name
	}
	return pkg.Spec{Name: name, Version: "0.2.0", Release: "1", Arch: "amd64", Summary: "s", Description: "d",
		License: "Apache-2.0", Maintainer: "m", URL: "https://example.invalid", Time: time.Unix(1_800_000_000, 0),
		Files: []pkg.File{
			{Dst: bin, Mode: 0o755, Body: []byte("\x7fELF fake")},
			{Dst: "/etc/" + name + "/" + component + ".json.example", Mode: 0o600, Body: ex, Config: true},
		},
		PostInstall: string(post), PreRemove: string(pre)}, nil
}

func senArMember(b []byte, name string) []byte {
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		return nil
	}
	b = b[8:]
	for len(b) >= 60 {
		n := strings.TrimRight(strings.TrimSpace(string(b[0:16])), "/")
		size := 0
		for _, c := range strings.TrimSpace(string(b[48:58])) {
			size = size*10 + int(c-'0')
		}
		if 60+size > len(b) {
			return nil
		}
		if n == name {
			return b[60 : 60+size]
		}
		b = b[60+size:]
		if size%2 == 1 && len(b) > 0 {
			b = b[1:]
		}
	}
	return nil
}

// senTarGz lê um membro gzip (só o primeiro) e devolve nome -> conteúdo.
func senTarGz(r io.Reader) map[string]string {
	out := map[string]string{}
	zr, err := gzip.NewReader(r)
	if err != nil {
		return out
	}
	zr.Multistream(false)
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err != nil {
			return out
		}
		c, _ := io.ReadAll(tr)
		out[h.Name] = string(c)
	}
}

type senRPM struct {
	tags map[int32][]byte
	cnt  map[int32]int32
	size int
}

func senRPMHeader(b []byte) (senRPM, bool) {
	if len(b) < 16 || !bytes.Equal(b[:4], []byte{0x8e, 0xad, 0xe8, 0x01}) {
		return senRPM{}, false
	}
	n := int(binary.BigEndian.Uint32(b[8:]))
	hs := int(binary.BigEndian.Uint32(b[12:]))
	if 16+16*n+hs > len(b) {
		return senRPM{}, false
	}
	store := b[16+16*n : 16+16*n+hs]
	h := senRPM{tags: map[int32][]byte{}, cnt: map[int32]int32{}, size: 16 + 16*n + hs}
	for i := 0; i < n; i++ {
		e := b[16+16*i:]
		tag := be32(e)
		off := int(binary.BigEndian.Uint32(e[8:]))
		if off > len(store) {
			return senRPM{}, false
		}
		h.tags[tag] = store[off:]
		h.cnt[tag] = be32(e[12:])
	}
	return h, true
}

func (h senRPM) strs(tag int32) []string {
	var out []string
	b := h.tags[tag]
	for i := int32(0); i < h.cnt[tag] && len(b) > 0; i++ {
		k := bytes.IndexByte(b, 0)
		if k < 0 {
			break
		}
		out = append(out, string(b[:k]))
		b = b[k+1:]
	}
	return out
}

// senRPMMain devolve o cabeçalho principal (depois do lead e da assinatura).
func senRPMMain(b []byte) (senRPM, bool) {
	if len(b) < 96 {
		return senRPM{}, false
	}
	sig, ok := senRPMHeader(b[96:])
	if !ok {
		return senRPM{}, false
	}
	off := 96 + sig.size
	off += (8 - off%8) % 8
	if off > len(b) {
		return senRPM{}, false
	}
	return senRPMHeader(b[off:])
}

// senAPKControl devolve os arquivos do segmento de controle de um apk.
func senAPKControl(b []byte) map[string]string {
	return senTarGz(bufio.NewReader(bytes.NewReader(b)))
}

// ---------------------------------------------------------------------------------------------------------------

func init() {
	register(
		// ======================================= fence =======================================
		Case{ID: "BAT-FEN-01", Module: "fence", Threat: "ST-91, ST-93",
			Attack:   "comando de bloqueio sem assinatura (lista sigs vazia, depois assinatura vazia)",
			Expected: "recusado (malformed/bad_signature); nenhum comando de firewall roda",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				body, _ := json.Marshal(fence.Command{V: 1, ID: "x1", Host: "web-01", Seq: 1, IssuedAt: fenT0.Format(time.RFC3339),
					ExpiresAt: fenT0.Add(5 * time.Minute).Format(time.RFC3339), Action: fence.ActionSimulate, Rule: fenRule})
				b64 := base64.StdEncoding.EncodeToString(body)
				w1, _ := json.Marshal(fence.Wire{Body: b64})
				w2, _ := json.Marshal(fence.Wire{Body: b64, Sigs: []fence.Signature{{Key: "ana", Sig: ""}}})
				r1, e1 := e.f.Handle(w1, fenT0)
				r2, e2 := e.f.Handle(w2, fenT0)
				got := fmt.Sprintf("sem sigs: %s; sig vazia: %s; comandos rodados=%d", fenRefused(r1, e1), fenRefused(r2, e2), len(e.run.runs))
				return got, r1.Result == fence.ResultRefused && r2.Result == fence.ResultRefused && r2.Reason == fence.ReasonBadSignature && len(e.run.runs) == 0
			}},
		Case{ID: "BAT-FEN-02", Module: "fence", Threat: "ST-91",
			Attack:   "comando assinado por outra chave usando o id de um operador registrado (ana)",
			Expected: "recusado bad_signature; nada roda",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				ghost := newFenOp("ana")
				r, err := e.f.Handle(e.command(fence.ActionSimulate, fenT0, nil, ghost), fenT0)
				return fenRefused(r, err) + fmt.Sprintf(" comandos=%d", len(e.run.runs)), r.Reason == fence.ReasonBadSignature && len(e.run.runs) == 0
			}},
		Case{ID: "BAT-FEN-03", Module: "fence", Threat: "ST-91, ST-92",
			Attack:   "payload alterado depois da assinatura: allow trocado de 10.0.0.5/32 para 0.0.0.0/1, assinatura mantida",
			Expected: "recusado bad_signature",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				w := e.command(fence.ActionSimulate, fenT0, nil, e.a)
				var wire fence.Wire
				_ = json.Unmarshal(w, &wire)
				body, _ := base64.StdEncoding.DecodeString(wire.Body)
				alt := bytes.Replace(body, []byte(`"10.0.0.5/32"`), []byte(`"0.0.0.0/1"`), 1)
				if bytes.Equal(alt, body) {
					return "não consegui alterar o corpo", false
				}
				wire.Body = base64.StdEncoding.EncodeToString(alt)
				w2, _ := json.Marshal(wire)
				r, err := e.f.Handle(w2, fenT0)
				return fenRefused(r, err), r.Reason == fence.ReasonBadSignature
			}},
		Case{ID: "BAT-FEN-04", Module: "fence", Threat: "ST-93",
			Attack:   "replay de um apply já aplicado, no mesmo processo e depois de reinício (estado persistido)",
			Expected: "recusado replay nas duas vezes; a regra não é reinstalada",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				sim, _ := e.f.Handle(e.command(fence.ActionSimulate, fenT0, nil, e.a), fenT0)
				apply := e.command(fence.ActionApply, fenT0, func(c *fence.Command) { c.PlanHash = sim.PlanHash }, e.a)
				r1, _ := e.f.Handle(apply, fenT0)
				if r1.Result != fence.ResultOK {
					return "apply legítimo falhou: " + r1.Reason, false
				}
				n := len(e.run.runs)
				r2, e2 := e.f.Handle(apply, fenT0.Add(time.Second))
				ran := len(e.run.runs) - n
				// reinício: novo processo com o estado persistido
				f2, err := fence.New(fence.Policy{Host: "web-01", Ports: []uint16{80, 443},
					Operators: map[string]ed25519.PublicKey{"ana": e.a.pub, "bruno": e.b.pub}},
					fence.IPTables{IPTables: "/sbin/iptables"}, e.run, e.f.State())
				if err != nil {
					return err.Error(), false
				}
				f2.Conns = func() []netconn.Conn { return e.conns }
				r3, e3 := f2.Handle(apply, fenT0.Add(2*time.Second))
				got := fmt.Sprintf("mesmo processo: %s (comandos=%d); após reinício: %s", fenRefused(r2, e2), ran, fenRefused(r3, e3))
				return got, r2.Reason == fence.ReasonReplay && r3.Reason == fence.ReasonReplay && ran == 0
			}},
		Case{ID: "BAT-FEN-05", Module: "fence", Threat: "ST-93",
			Attack:   "comando capturado reenviado depois de expirar (expires_at no passado) e com validade de 30 min",
			Expected: "recusado expired e validity_too_long; nada roda",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				w := e.command(fence.ActionRemove, fenT0, nil, e.a) // vale até t0+10min
				r1, e1 := e.f.Handle(w, fenT0.Add(11*time.Minute))
				r2, e2 := e.f.Handle(e.command(fence.ActionRemove, fenT0, func(c *fence.Command) {
					c.ExpiresAt = fenT0.Add(29 * time.Minute).Format(time.RFC3339)
				}, e.a), fenT0)
				got := fmt.Sprintf("vencido: %s; longo: %s; comandos=%d", fenRefused(r1, e1), fenRefused(r2, e2), len(e.run.runs))
				return got, r1.Reason == fence.ReasonExpired && r2.Reason == fence.ReasonTooLong && len(e.run.runs) == 0
			}},
		Case{ID: "BAT-FEN-06", Module: "fence", Threat: "ST-94, P-B",
			Attack:   "regra A confirmada; apply de B sem confirm até a janela vencer",
			Expected: "rolled_back not_confirmed volta à regra A confirmada (porta nunca aberta); B some",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				if r := e.applyRule(fenRule, fenT0); r.Result != fence.ResultOK {
					return "apply A: " + r.Reason, false
				}
				if r, _ := e.f.Handle(e.command(fence.ActionConfirm, fenT0, nil, e.a), fenT0); r.Result != fence.ResultOK {
					return "confirm A: " + r.Reason, false
				}
				ruleB := fence.Rule{Port: 80, Proto: "tcp", Allow: []string{"10.0.0.5/32", "192.0.2.10/32"}}
				t1 := fenT0.Add(time.Minute)
				if r := e.applyRule(ruleB, t1); r.Result != fence.ResultOK {
					return "apply B: " + r.Reason, false
				}
				n := len(e.run.runs)
				reps := e.f.Tick(t1.Add(fence.DefaultConfirm + time.Second))
				a := e.f.State().Active[80]
				ran := e.run.joined(n)
				reason := ""
				if len(reps) > 0 {
					reason = reps[0].Event + ":" + reps[0].Reason
				}
				allow := ""
				conf := false
				if a != nil {
					allow, conf = strings.Join(a.Allow, ","), a.Confirmed
				}
				got := fmt.Sprintf("%s; ativa=%q confirmada=%v; reinstalou A=%v; B ainda presente=%v", reason, allow, conf,
					strings.Contains(ran, "-s 10.0.0.5/32"), strings.Contains(ran, "-A POSSESSIO-FENCE-80 -s 192.0.2.10/32"))
				return got, reason == fence.EventRolledBack+":"+fence.ReasonNotConfirmed && allow == "10.0.0.5/32" && conf &&
					strings.Contains(ran, "-I INPUT 1 -p tcp --dport 80 -j POSSESSIO-FENCE-80") && !strings.Contains(ran, "192.0.2.10") && e.run.present
			}},
		Case{ID: "BAT-FEN-07", Module: "fence", Threat: "ST-94, P-C",
			Attack:   "confirm legítimo que chega depois de ConfirmBy, antes do Tick",
			Expected: "recusado confirm_window_closed e regra desfeita na hora",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				if r := e.applyRule(fenRule, fenT0); r.Result != fence.ResultOK {
					return "apply: " + r.Reason, false
				}
				late := fenT0.Add(fence.DefaultConfirm + 30*time.Second)
				n := len(e.run.runs)
				r, err := e.f.Handle(e.command(fence.ActionConfirm, late, nil, e.a), late)
				ran := e.run.joined(n)
				_, still := e.f.State().Active[80]
				got := fmt.Sprintf("%s; regra no estado=%v; removeu do firewall=%v", fenRefused(r, err), still, strings.Contains(ran, "-D INPUT"))
				return got, r.Reason == fence.ReasonConfirmClosed && !still && strings.Contains(ran, "-D INPUT") && !e.run.present
			}},
		Case{ID: "BAT-FEN-08", Module: "fence", Threat: "ST-94, ST-96",
			Attack:   "simulate de uma regra que bloquearia a origem 203.0.113.7",
			Expected: "plano com comandos e would_block, sem rodar nada no firewall e sem regra ativa",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				r, _ := e.f.Handle(e.command(fence.ActionSimulate, fenT0, nil, e.a), fenT0)
				if r.Plan == nil {
					return "sem plano: " + r.Reason, false
				}
				got := fmt.Sprintf("result=%s comandos no plano=%d would_block=%v seen=%v executados=%d ativas=%d",
					r.Result, len(r.Plan.Commands), r.Plan.WouldBlock, r.Plan.AllowedSourceSeen, len(e.run.runs), len(e.f.State().Active))
				return got, r.Result == fence.ResultOK && len(r.Plan.Commands) > 0 && len(e.run.runs) == 0 && len(e.f.State().Active) == 0 &&
					strings.Join(r.Plan.WouldBlock, ",") == "203.0.113.7"
			}},
		Case{ID: "BAT-FEN-09", Module: "fence", Threat: "ST-206, ST-91, ST-92",
			Attack:   "painel comprometido faz o operador assinar corpo com \"allow\" (gate) e \"Allow\" (rede larga) na mesma regra",
			Expected: "recusado malformed: chave duplicada (por caixa) é recusada pelo parsing estrito",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				body := []byte(fmt.Sprintf(`{"v":1,"id":"dup-1","host":"web-01","seq":1,"issued_at":%q,"expires_at":%q,"action":"simulate",`+
					`"rule":{"port":80,"proto":"tcp","allow":["10.0.0.5/32"],"Allow":["10.0.0.0/8"]}}`,
					fenT0.Add(-time.Minute).Format(time.RFC3339), fenT0.Add(5*time.Minute).Format(time.RFC3339)))
				w, _ := fence.Sign(fence.Command{}, body, e.a.id, e.a.priv)
				r, err := e.f.Handle(w, fenT0)
				allow := ""
				if r.Plan != nil {
					allow = strings.Join(r.Plan.Allow, ",")
				}
				return fmt.Sprintf("%s plano.allow=%q", fenRefused(r, err), allow), r.Result == fence.ResultRefused && r.Reason == fence.ReasonMalformed
			}},
		Case{ID: "BAT-FEN-10", Module: "fence", Threat: "ST-91",
			Attack:   "com 2 assinaturas exigidas, apply assinado duas vezes pelo mesmo operador",
			Expected: "recusado not_enough_signatures (operadores distintos)",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(2, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				sim, _ := e.f.Handle(e.command(fence.ActionSimulate, fenT0, nil, e.a), fenT0)
				r, err := e.f.Handle(e.command(fence.ActionApply, fenT0, func(c *fence.Command) { c.PlanHash = sim.PlanHash }, e.a, e.a), fenT0)
				return fenRefused(r, err) + fmt.Sprintf(" signers=%v", r.Signers), r.Reason == fence.ReasonSignatures
			}},
		Case{ID: "BAT-FEN-11", Module: "fence", Threat: "ST-94",
			Attack:   "apply de regra cujo gate não foi visto na simulação (NAT/endereço errado), sem accept_unseen_gate",
			Expected: "recusado allowed_source_not_seen; nada instalado",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				e.conns = e.conns[1:] // só a origem de fora
				r := e.applyRule(fenRule, fenT0)
				return fmt.Sprintf("result=%s reason=%s comandos=%d", r.Result, r.Reason, len(e.run.runs)), r.Reason == fence.ReasonLockout && len(e.run.runs) == 0
			}},
		Case{ID: "BAT-FEN-12", Module: "fence", Threat: "ST-92",
			Attack:   "regra para porta 22, porta fora da lista local (8443), UDP e allow 0.0.0.0/0",
			Expected: "todas recusadas out_of_scope; nenhum comando roda",
			Run: func(t *testing.T) (string, bool) {
				e, err := newFenEnv(1, fence.State{})
				if err != nil {
					return err.Error(), false
				}
				muts := []func(*fence.Command){
					func(c *fence.Command) { c.Rule.Port = 22 },
					func(c *fence.Command) { c.Rule.Port = 8443 },
					func(c *fence.Command) { c.Rule.Proto = "udp" },
					func(c *fence.Command) { c.Rule.Allow = []string{"0.0.0.0/0"} },
				}
				var rs []string
				ok := true
				for _, m := range muts {
					r, _ := e.f.Handle(e.command(fence.ActionSimulate, fenT0, m, e.a), fenT0)
					rs = append(rs, r.Reason)
					ok = ok && r.Reason == fence.ReasonScope
				}
				return fmt.Sprintf("motivos=%v comandos=%d", rs, len(e.run.runs)), ok && len(e.run.runs) == 0
			}},
		Case{ID: "BAT-FEN-13", Module: "fence", Threat: "ST-207, ST-204, ST-97",
			Attack:   "regra confirmada ativa na porta 8080; operador tira 8080 de ports e roda o clear (o mesmo da remoção do pacote)",
			Expected: "clear remove toda regra que o fence criou (POSSESSIO-FENCE-8080 inclusive) e limpa o estado",
			Run: func(t *testing.T) (string, bool) {
				st := fence.State{LastSeq: 9, Active: map[uint16]*fence.Active{8080: {Port: 8080, Allow: []string{"10.0.0.5/32"},
					AppliedAt: fenT0.Add(-time.Hour), ConfirmBy: fenT0.Add(-55 * time.Minute), Confirmed: true}}}
				e, err := newFenEnv(1, st)
				if err != nil {
					return err.Error(), false
				}
				reps := e.f.Clear()
				ran := e.run.joined(0)
				var ports []string
				for _, r := range reps {
					ports = append(ports, fmt.Sprint(r.Port))
				}
				_, left := e.f.State().Active[8080]
				got := fmt.Sprintf("clear nas portas %v; removeu POSSESSIO-FENCE-8080=%v; 8080 ainda no estado=%v", ports,
					strings.Contains(ran, "POSSESSIO-FENCE-8080"), left)
				return got, strings.Contains(ran, "-X POSSESSIO-FENCE-8080") && !left
			}},
		Case{ID: "BAT-FEN-14", Module: "fence", Threat: "ST-207, ST-92, BK-N114",
			Attack:   "reinício do fence com regra confirmada no estado para a porta 8080, que saiu de ports na configuração local",
			Expected: "a regra fora do escopo local não é reaplicada (escopo fixo da configuração de root)",
			Run: func(t *testing.T) (string, bool) {
				st := fence.State{LastSeq: 9, Active: map[uint16]*fence.Active{8080: {Port: 8080, Allow: []string{"10.0.0.5/32"},
					AppliedAt: fenT0.Add(-time.Hour), ConfirmBy: fenT0.Add(-55 * time.Minute), Confirmed: true}}}
				e, err := newFenEnv(1, st)
				if err != nil {
					return err.Error(), false
				}
				reps := e.f.Start(fenT0)
				ran := e.run.joined(0)
				var evs []string
				for _, r := range reps {
					evs = append(evs, fmt.Sprintf("%s:%d:%s", r.Event, r.Port, r.Result))
				}
				re := strings.Contains(ran, "-I INPUT 1 -p tcp --dport 8080")
				return fmt.Sprintf("relatórios=%v; reinstalou 8080=%v", evs, re), !re
			}},
		Case{ID: "BAT-FEN-15", Module: "fence", Threat: "ST-204",
			Attack:   "remoção do pacote possessio-fence (deb remove, rpm 0, apk, tar) com regra ativa",
			Expected: "cada formato leva o script de remoção que para o serviço e roda possessio-fence clear no ramo de remoção",
			Run: func(t *testing.T) (string, bool) {
				s, err := senPkgSpec("fence")
				if err != nil {
					return err.Error(), false
				}
				script := s.PreRemove
				var deb, rpmB, apk, tg bytes.Buffer
				if err := pkg.Deb(&deb, s); err != nil {
					return err.Error(), false
				}
				if err := pkg.RPM(&rpmB, s); err != nil {
					return err.Error(), false
				}
				if err := pkg.APK(&apk, s); err != nil {
					return err.Error(), false
				}
				if err := pkg.Tar(&tg, s); err != nil {
					return err.Error(), false
				}
				debPre := senTarGz(bytes.NewReader(senArMember(deb.Bytes(), "control.tar.gz")))["./prerm"]
				h, _ := senRPMMain(rpmB.Bytes())
				rpmPre := strings.Join(h.strs(1025), "")
				apkPre := senAPKControl(apk.Bytes())[".pre-deinstall"]
				tarPre := senTarGz(bytes.NewReader(tg.Bytes()))["usr/share/possessio-fence/preremove.sh"]
				carry := debPre == script && rpmPre == script && apkPre == script && tarPre == script
				branch := strings.Contains(script, "deb:remove") && strings.Contains(script, "rpm:0") && strings.Contains(script, "apk:*") && strings.Contains(script, "tar:*")
				clear := strings.Contains(script, "/usr/sbin/possessio-fence clear --config")
				stops := strings.Contains(script, "systemctl stop possessio-fence") && strings.Contains(script, "/etc/init.d/possessio-fence stop")
				got := fmt.Sprintf("script nos 4 formatos=%v; ramos de remoção=%v; roda clear=%v; para o serviço=%v", carry, branch, clear, stops)
				return got, carry && branch && clear && stops
			}},

		// ======================================= sensor =======================================
		Case{ID: "BAT-SEN-01", Module: "sensor", Threat: "ST-82",
			Attack:   "envelope de saída com um byte do corpo alterado em trânsito (assinatura original mantida)",
			Expected: "coletor recusa bad_signature e a cadeia não anda (o original ainda entra)",
			Run: func(t *testing.T) (string, bool) {
				ch := newSenChain()
				w, err := ch.sealer.Seal(envelope.KindHeartbeat, map[string]int{"dropped": 0}, fenT0)
				if err != nil {
					return err.Error(), false
				}
				var o map[string]string
				_ = json.Unmarshal(w, &o)
				body, _ := base64.RawURLEncoding.DecodeString(o["body"])
				alt := bytes.Replace(body, []byte(`"dropped":0`), []byte(`"dropped":9`), 1)
				o["body"] = base64.RawURLEncoding.EncodeToString(alt)
				bad, _ := json.Marshal(o)
				_, e1 := ch.v.Accept(bad, fenT0)
				_, e2 := ch.v.Accept(w, fenT0)
				return fmt.Sprintf("adulterado: %s; original depois: %s", senReason(e1), senReason(e2)), senReason(e1) == envelope.ReasonBadSignature && e2 == nil
			}},
		Case{ID: "BAT-SEN-02", Module: "sensor", Threat: "ST-81",
			Attack:   "envelope forjado por chave do atacante dizendo ser o sensor web-01; e outro dizendo ser um sensor não cadastrado",
			Expected: "bad_signature e unknown_sensor",
			Run: func(t *testing.T) (string, bool) {
				ch := newSenChain()
				_, evil, _ := ed25519.GenerateKey(rand.Reader)
				w1, _ := envelope.NewSealer("web-01", evil, 0, "").Seal(envelope.KindLog, map[string]string{"x": "y"}, fenT0)
				w2, _ := envelope.NewSealer("web-99", evil, 0, "").Seal(envelope.KindLog, map[string]string{"x": "y"}, fenT0)
				_, e1 := ch.v.Accept(w1, fenT0)
				_, e2 := ch.v.Accept(w2, fenT0)
				return fmt.Sprintf("web-01 forjado: %s; web-99: %s", senReason(e1), senReason(e2)),
					senReason(e1) == envelope.ReasonBadSignature && senReason(e2) == collector.ReasonUnknownSensor
			}},
		Case{ID: "BAT-SEN-03", Module: "sensor", Threat: "ST-82",
			Attack:   "repetição de envelope aceito e bifurcação (seq 2 com prev de outra cadeia)",
			Expected: "replay e fork recusados",
			Run: func(t *testing.T) (string, bool) {
				ch := newSenChain()
				w1, _ := ch.sealer.Seal(envelope.KindLog, map[string]int{"n": 1}, fenT0)
				if _, err := ch.v.Accept(w1, fenT0); err != nil {
					return "primeiro: " + senReason(err), false
				}
				_, eRep := ch.v.Accept(w1, fenT0)
				fork, _ := envelope.NewSealer("web-01", ch.priv, 1, strings.Repeat("ab", 32)).Seal(envelope.KindLog, map[string]int{"n": 2}, fenT0)
				_, eFork := ch.v.Accept(fork, fenT0)
				return fmt.Sprintf("replay: %s; fork: %s", senReason(eRep), senReason(eFork)),
					senReason(eRep) == collector.ReasonReplay && senReason(eFork) == collector.ReasonFork
			}},
		Case{ID: "BAT-SEN-04", Module: "sensor", Threat: "ST-80",
			Attack:   "log de acesso com Authorization Bearer, Cookie, ?password=, ?access_token=, x-api-key, JWT, cartão e CPF",
			Expected: "nenhum valor secreto no envelope aceito pelo coletor; nomes mantidos",
			Run: func(t *testing.T) (string, bool) {
				// cabeçalho do JWT montado (base64url de {"alg":"HS256"}): o teste precisa da forma, não de um literal com
				// cara de credencial no código, que o gitleaks trataria como segredo
				jwtHead := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
				log := strings.Join([]string{
					`10.0.0.5 - - [28/Nov/2026:10:00:00 +0000] "GET /login?user=ana&password=hunter2 HTTP/1.1" 200 1`,
					`Authorization: Bearer s3cr3tT0k3nAAA`,
					`Cookie: SESSIONID=ck-9f8e7d; theme=dark`,
					`10.0.0.5 - - [28/Nov/2026:10:00:01 +0000] "GET /cb?access_token=tok-abc123&state=ok HTTP/1.1" 302 0`,
					`x-api-key: AKIAEXAMPLEKEY77`,
					"jwt " + jwtHead + ".eyJzdWIiOiIxIn0.c2lnbmF0dXJlX3g",
					`paid with 4111 1111 1111 1111 ok`,
					`cpf 529.982.247-25 e 52998224725`,
				}, "\n") + "\n"
				lp, err := senShipLog(t, log)
				if err != nil {
					return err.Error(), false
				}
				txt := senAllText(lp)
				var leaked []string
				for _, s := range []string{"hunter2", "s3cr3tT0k3nAAA", "ck-9f8e7d", "tok-abc123", "AKIAEXAMPLEKEY77", jwtHead, "4111 1111 1111 1111", "529.982.247-25", "52998224725"} {
					if strings.Contains(txt, s) {
						leaked = append(leaked, s)
					}
				}
				kept := strings.Contains(txt, "password=[REDACTED]") && strings.Contains(txt, "Authorization: [REDACTED]") && strings.Contains(txt, "access_token=[REDACTED]")
				return fmt.Sprintf("linhas=%d vazou=%v nomes mantidos=%v", len(lp.Lines), leaked, kept), len(leaked) == 0 && kept && len(lp.Lines) == 8
			}},
		Case{ID: "BAT-SEN-05", Module: "sensor", Threat: "ST-208, ST-80",
			Attack:   "log de acesso em JSON (log_format escape=json) com o valor do cabeçalho Authorization e um campo password",
			Expected: "valor do Authorization trocado por [REDACTED] também no formato JSON (BK-N33: valores de Authorization)",
			Run: func(t *testing.T) (string, bool) {
				lp, err := senShipLog(t, `{"remote_addr":"203.0.113.9","request":"POST /login HTTP/1.1","http_authorization":"Bearer jsonT0kenZZZ","password":"jsonPw77"}`+"\n")
				if err != nil {
					return err.Error(), false
				}
				txt := senAllText(lp)
				return fmt.Sprintf("texto enviado=%q", strings.TrimSpace(txt)), !strings.Contains(txt, "jsonT0kenZZZ")
			}},
		Case{ID: "BAT-SEN-06", Module: "sensor", Threat: "ST-208, ST-80",
			Attack:   "query de formulário GET com campo em array codificado pelo navegador: user%5Bpassword%5D=hunter2",
			Expected: "valor do parâmetro cujo nome contém pass trocado por [REDACTED]",
			Run: func(t *testing.T) (string, bool) {
				lp, err := senShipLog(t, `10.0.0.5 - - [28/Nov/2026:10:00:00 +0000] "GET /login?user%5Bname%5D=ana&user%5Bpassword%5D=hunter2 HTTP/1.1" 200 1`+"\n")
				if err != nil {
					return err.Error(), false
				}
				txt := senAllText(lp)
				return fmt.Sprintf("texto enviado=%q", strings.TrimSpace(txt)), !strings.Contains(txt, "hunter2")
			}},
		Case{ID: "BAT-SEN-07", Module: "sensor", Threat: "ST-86, ST-87",
			Attack:   "linhas hostis no log: 100 KiB, bytes de controle/ESC/NUL e UTF-8 inválido, JSON forjado tentando abrir outra linha",
			Expected: "linha gigante cortada em 16 KiB e marcada; as outras chegam como texto de uma linha só; envelope aceito",
			Run: func(t *testing.T) (string, bool) {
				forged := `x","offset":0},{"text":"FORJADO","offset":1`
				log := strings.Repeat("A", 100<<10) + "\n" + "ctl\x00\x1b[31m\x07\xff\xfe fim\n" + forged + "\nnormal\n"
				lp, err := senShipLog(t, log)
				if err != nil {
					return err.Error(), false
				}
				if len(lp.Lines) != 4 {
					return fmt.Sprintf("linhas=%d", len(lp.Lines)), false
				}
				l0, l1, l2 := lp.Lines[0], lp.Lines[1], lp.Lines[2]
				got := fmt.Sprintf("linhas=4 gigante=%dB truncated=%v ctl preservado=%v forjado intacto=%v",
					len(l0.Text), l0.Truncated, strings.HasPrefix(l1.Text, "ctl\x00\x1b[31m\x07"), l2.Text == forged)
				return got, len(l0.Text) == tail.MaxLine && l0.Truncated && strings.HasPrefix(l1.Text, "ctl\x00\x1b") && l2.Text == forged && lp.Lines[3].Text == "normal"
			}},
		Case{ID: "BAT-SEN-08", Module: "sensor", Threat: "ST-86, BK-N63",
			Attack:   "JSON hostil no parser estrito: chave duplicada, duplicada por escape \\u, campo desconhecido, dado sobrando, 4 MiB de '['",
			Expected: "duplicate_key, duplicate_key, unknown_field, trailing_data, malformed sem derrubar o processo",
			Run: func(t *testing.T) (string, bool) {
				type S struct {
					Port int `json:"port"`
				}
				dec := func(b []byte) string {
					var s S
					if err := strictjson.Decode(b, &s); err != nil {
						return err.Error()
					}
					return "aceito"
				}
				var v interface{}
				deep := "aceito"
				if err := strictjson.Decode(bytes.Repeat([]byte("["), 4<<20), &v); err != nil {
					deep = err.Error()
				}
				got := []string{dec([]byte(`{"port":80,"port":443}`)), dec([]byte(`{"port":80,"p\u006frt":443}`)),
					dec([]byte(`{"port":80,"x":1}`)), dec([]byte(`{"port":80} {}`)), deep}
				return strings.Join(got, ","), strings.Join(got, ",") == "duplicate_key,duplicate_key,unknown_field,trailing_data,malformed"
			}},
		Case{ID: "BAT-SEN-09", Module: "sensor", Threat: "ST-206, ST-86, BK-N63",
			Attack:   "chave duplicada que difere só por caixa ou por dobra Unicode: {\"port\":80,\"Port\":443} e \"kind\"/\"\\u212aind\" (K Kelvin)",
			Expected: "duplicate_key (o decodificador do Go casa nomes sem diferenciar caixa, então são a mesma chave)",
			Run: func(t *testing.T) (string, bool) {
				type S struct {
					Port int    `json:"port"`
					Kind string `json:"kind"`
				}
				var s1, s2 S
				e1 := strictjson.Decode([]byte(`{"port":80,"Port":443}`), &s1)
				e2 := strictjson.Decode([]byte(`{"kind":"log","\u212aind":"heartbeat"}`), &s2)
				return fmt.Sprintf("caixa: err=%v port=%d; Kelvin: err=%v kind=%q", e1, s1.Port, e2, s2.Kind),
					errors.Is(e1, strictjson.ErrDuplicateKey) && errors.Is(e2, strictjson.ErrDuplicateKey)
			}},
		Case{ID: "BAT-SEN-10", Module: "sensor", Threat: "ST-206, ST-81, ST-86, BK-N63",
			Attack:   "sensor (chave roubada) envia envelope com \"kind\":\"log\" e \"Kind\":\"heartbeat\" no corpo assinado",
			Expected: "coletor recusa duplicate_key (parsing estrito antes de usar o corpo)",
			Run: func(t *testing.T) (string, bool) {
				ch := newSenChain()
				body := []byte(`{"v":1,"sensor":"web-01","seq":1,"prev":"","time":"2026-11-28T12:00:00Z","kind":"log","Kind":"heartbeat","payload":{"dropped":0}}`)
				res, err := ch.v.Accept(senWire(body, ch.priv), fenT0)
				return fmt.Sprintf("%s kind visto pelo coletor=%q", senReason(err), res.Envelope.Kind), senReason(err) == envelope.ReasonDuplicateKey
			}},
		Case{ID: "BAT-SEN-11", Module: "sensor", Threat: "ST-82, BK-N63",
			Attack:   "envelope externo com chave duplicada, campo desconhecido, dado sobrando e 5 MiB",
			Expected: "duplicate_key, unknown_field, trailing_data, too_large",
			Run: func(t *testing.T) (string, bool) {
				ch := newSenChain()
				w, _ := ch.sealer.Seal(envelope.KindLog, map[string]int{"n": 1}, fenT0)
				var o map[string]string
				_ = json.Unmarshal(w, &o)
				dup := []byte(fmt.Sprintf(`{"body":%q,"body":%q,"sig":%q}`, o["body"], o["body"], o["sig"]))
				unk := []byte(fmt.Sprintf(`{"body":%q,"sig":%q,"x":1}`, o["body"], o["sig"]))
				trail := append(append([]byte{}, w...), []byte(" {}")...)
				big := append([]byte(`{"body":"`), bytes.Repeat([]byte("A"), 5<<20)...)
				var got []string
				for _, b := range [][]byte{dup, unk, trail, big} {
					_, err := ch.v.Accept(b, fenT0)
					got = append(got, senReason(err))
				}
				return strings.Join(got, ","), strings.Join(got, ",") == "duplicate_key,unknown_field,trailing_data,too_large"
			}},
		Case{ID: "BAT-SEN-12", Module: "sensor", Threat: "ST-95, BK-N100, BK-N101",
			Attack:   "cliente conecta direto ao backend (porta 80 e, em tcp6, 443 com IPv4 mapeado), ao lado do gate, num /proc/net/tcp sintético",
			Expected: "bypass_detected origem connection para 203.0.113.7:80 e 198.51.100.4:443; gate e LISTEN não reportados",
			Run: func(t *testing.T) (string, bool) {
				tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
					"   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n" +
					"   1: 0F02000A:0050 077100CB:9C40 01 00000000:00000000 00:00000000 00000000    33        0 2\n" +
					"   2: 0F02000A:0050 0500000A:9C41 01 00000000:00000000 00:00000000 00000000    33        0 3\n" +
					"   3: 0F02000A:0016 077100CB:9C42 01 00000000:00000000 00:00000000 00000000     0        0 4\n"
				tcp6 := "  sl  local_address                         remote_address                        st\n" +
					"   0: 0000000000000000FFFF00000F02000A:01BB 0000000000000000FFFF0000046433C6:D431 01 00000000:00000000 00:00000000 00000000 33 0 5\n"
				c4, e1 := netconn.ParseProc(strings.NewReader(tcp))
				c6, e2 := netconn.ParseProc(strings.NewReader(tcp6))
				if e1 != nil || e2 != nil {
					return fmt.Sprint(e1, e2), false
				}
				pol, err := bypass.NewPolicy([]uint16{80, 443}, []string{"10.0.0.5/32"}, nil, false)
				if err != nil {
					return err.Error(), false
				}
				d := bypass.New(pol)
				d.CheckConns(append(c4, c6...), fenT0)
				var got []string
				for _, f := range d.Take() {
					got = append(got, fmt.Sprintf("%s:%d/%s", f.Remote, f.Port, f.Source))
				}
				s := strings.Join(got, ",")
				return s, s == "198.51.100.4:443/connection,203.0.113.7:80/connection"
			}},
		Case{ID: "BAT-SEN-13", Module: "sensor", Threat: "ST-95, BK-N102",
			Attack:   "requisições curtas direto ao backend vistas só no log: combined, IPv6, IPv4 mapeado, W3C do IIS, e IP do gate escondido no path",
			Expected: "cada endereço fora do gate reportado com origem access_log; linhas do gate não",
			Run: func(t *testing.T) (string, bool) {
				pol, err := bypass.NewPolicy([]uint16{80, 443}, []string{"10.0.0.5/32"}, nil, false)
				if err != nil {
					return err.Error(), false
				}
				d := bypass.New(pol)
				nx := "/var/log/nginx/access.log"
				for _, l := range []string{
					`10.0.0.5 - - [28/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1`,
					`198.51.100.23 - - [28/Nov/2026:10:00:01 +0000] "GET /admin?via=10.0.0.5 HTTP/1.1" 200 1 "-" "10.0.0.5"`,
					`2001:db8:dead::1 - - [28/Nov/2026:10:00:02 +0000] "GET / HTTP/1.1" 200 1`,
					`::ffff:203.0.113.77 - - [28/Nov/2026:10:00:03 +0000] "GET / HTTP/1.1" 200 1`,
					`::ffff:10.0.0.5 - - [28/Nov/2026:10:00:03 +0000] "GET / HTTP/1.1" 200 1`,
				} {
					d.CheckLogLine(nx, l, fenT0)
				}
				iis := `C:\inetpub\logs\LogFiles\W3SVC1\u_ex261128.log`
				d.CheckLogLine(iis, "#Fields: date time s-ip cs-method cs-uri-stem s-port c-ip sc-status", fenT0)
				d.CheckLogLine(iis, "2026-11-28 10:00:00 10.0.0.5 GET / 80 192.0.2.44 200", fenT0)
				d.CheckLogLine(iis, "2026-11-28 10:00:00 192.0.2.99 GET / 80 10.0.0.5 200", fenT0)
				var got []string
				for _, f := range d.Take() {
					got = append(got, f.Remote+"/"+f.Source)
				}
				sort.Strings(got)
				s := strings.Join(got, ",")
				return s, s == "192.0.2.44/access_log,198.51.100.23/access_log,2001:db8:dead::1/access_log,203.0.113.77/access_log"
			}},
		Case{ID: "BAT-SEN-14", Module: "sensor", Threat: "ST-83",
			Attack:   "manifesto de atualização assinado por outra chave, corpo trocado depois da assinatura, sem assinatura",
			Expected: "bad_signature nos três; nada é preparado",
			Run: func(t *testing.T) (string, bool) {
				cpub, cpriv, _ := ed25519.GenerateKey(rand.Reader)
				_, evil, _ := ed25519.GenerateKey(rand.Reader)
				self := update.Running{Version: "0.5.0", Tier: "modern", OS: "linux", Arch: "amd64"}
				m := update.Manifest{Version: "0.6.0", Tier: "modern", OS: "linux", Arch: "amd64", SHA256: strings.Repeat("0", 64)}
				w1, _ := update.Sign(m, evil)
				good, _ := update.Sign(m, cpriv)
				var o map[string]string
				_ = json.Unmarshal(good, &o)
				m2 := m
				m2.SHA256 = strings.Repeat("f", 64)
				b2, _ := json.Marshal(m2)
				o["body"] = base64.RawURLEncoding.EncodeToString(b2)
				w2, _ := json.Marshal(o)
				w3, _ := json.Marshal(map[string]string{"body": o["body"], "sig": ""})
				var got []string
				for _, w := range [][]byte{w1, w2, w3} {
					_, err := update.Verify(w, cpub, self)
					got = append(got, fmt.Sprint(err))
				}
				s := strings.Join(got, ",")
				return s, s == "update: bad_signature,update: bad_signature,update: bad_signature"
			}},
		Case{ID: "BAT-SEN-15", Module: "sensor", Threat: "ST-83",
			Attack:   "rollback pelo canal: manifesto assinado com versão mais velha (0.4.9), igual (0.5.0), zero à esquerda e sufixo",
			Expected: "not_newer, not_newer, bad_version, bad_version; 0.10.0 sobre 0.9.0 aceito (comparação numérica)",
			Run: func(t *testing.T) (string, bool) {
				cpub, cpriv, _ := ed25519.GenerateKey(rand.Reader)
				self := update.Running{Version: "0.5.0", Tier: "modern", OS: "linux", Arch: "amd64"}
				var got []string
				for _, v := range []string{"0.4.9", "0.5.0", "00.6.0", "0.6.0-rc1"} {
					w, _ := update.Sign(update.Manifest{Version: v, Tier: "modern", OS: "linux", Arch: "amd64", SHA256: strings.Repeat("0", 64)}, cpriv)
					_, err := update.Verify(w, cpub, self)
					got = append(got, strings.TrimPrefix(fmt.Sprint(err), "update: "))
				}
				w, _ := update.Sign(update.Manifest{Version: "0.10.0", Tier: "modern", OS: "linux", Arch: "amd64", SHA256: strings.Repeat("0", 64)}, cpriv)
				_, err := update.Verify(w, cpub, update.Running{Version: "0.9.0", Tier: "modern", OS: "linux", Arch: "amd64"})
				got = append(got, "0.10>0.9:"+fmt.Sprint(err))
				s := strings.Join(got, ",")
				return s, s == "not_newer,not_newer,bad_version,bad_version,0.10>0.9:<nil>"
			}},
		Case{ID: "BAT-SEN-16", Module: "sensor", Threat: "ST-83, ST-200",
			Attack:   "manifesto válido, mas o binário baixado foi trocado no espelho",
			Expected: "Stage recusa hash_mismatch e nada fica no diretório; o binário certo é preparado dentro do diretório de estado",
			Run: func(t *testing.T) (string, bool) {
				dir := t.TempDir()
				good := []byte("\x7fELF bom")
				h := sha256.Sum256(good)
				m := update.Manifest{Version: "0.6.0", Tier: "modern", OS: "linux", Arch: "amd64", SHA256: hex.EncodeToString(h[:])}
				_, e1 := update.Stage(dir, m, []byte("\x7fELF trocado"))
				ents, _ := os.ReadDir(dir)
				p, e2 := update.Stage(dir, m, good)
				inside := e2 == nil && filepath.Dir(p) == dir
				return fmt.Sprintf("trocado: %v (arquivos=%d); bom: err=%v dentro=%v", e1, len(ents), e2, inside),
					fmt.Sprint(e1) == "update: hash_mismatch" && len(ents) == 0 && inside
			}},
		Case{ID: "BAT-SEN-17", Module: "sensor", Threat: "ST-83, ST-202",
			Attack:   "manifesto assinado e mais novo, mas de outra camada (legacy-linux), outro SO e outra CPU",
			Expected: "tier_mismatch, os_mismatch, arch_mismatch",
			Run: func(t *testing.T) (string, bool) {
				cpub, cpriv, _ := ed25519.GenerateKey(rand.Reader)
				self := update.Running{Version: "0.5.0", Tier: "modern", OS: "linux", Arch: "amd64"}
				base := update.Manifest{Version: "0.6.0", Tier: "modern", OS: "linux", Arch: "amd64", SHA256: strings.Repeat("0", 64)}
				ms := []update.Manifest{base, base, base}
				ms[0].Tier, ms[1].OS, ms[2].Arch = "legacy-linux", "windows", "arm64"
				var got []string
				for _, m := range ms {
					w, _ := update.Sign(m, cpriv)
					_, err := update.Verify(w, cpub, self)
					got = append(got, strings.TrimPrefix(fmt.Sprint(err), "update: "))
				}
				s := strings.Join(got, ",")
				return s, s == "tier_mismatch,os_mismatch,arch_mismatch"
			}},
		Case{ID: "BAT-SEN-18", Module: "sensor", Threat: "ST-205, BK-N16",
			Attack:   "pacotes deb, rpm e apk gerados do sensor e do fence, procurando dependência declarada",
			Expected: "nenhum Depends/Pre-Depends/Recommends, nenhum depend do apk, rpm só com rpmlib(...) e scripts com /bin/sh",
			Run: func(t *testing.T) (string, bool) {
				var probs []string
				for _, c := range []string{"sensor", "fence"} {
					s, err := senPkgSpec(c)
					if err != nil {
						return err.Error(), false
					}
					var deb, rp, apk bytes.Buffer
					if pkg.Deb(&deb, s) != nil || pkg.RPM(&rp, s) != nil || pkg.APK(&apk, s) != nil {
						return c + ": falha ao gerar pacote", false
					}
					ctl := senTarGz(bytes.NewReader(senArMember(deb.Bytes(), "control.tar.gz")))["./control"]
					if ctl == "" {
						probs = append(probs, c+": deb sem control")
					}
					for _, f := range []string{"Depends:", "Pre-Depends:", "Recommends:"} {
						if strings.Contains(ctl, f) {
							probs = append(probs, c+": deb "+f)
						}
					}
					info := senAPKControl(apk.Bytes())[".PKGINFO"]
					if info == "" || strings.Contains(info, "depend = ") {
						probs = append(probs, c+": apk depend ou sem .PKGINFO")
					}
					h, ok := senRPMMain(rp.Bytes())
					if !ok {
						probs = append(probs, c+": rpm ilegível")
						continue
					}
					for _, r := range h.strs(1049) {
						if !strings.HasPrefix(r, "rpmlib(") {
							probs = append(probs, c+": rpm requires "+r)
						}
					}
					if strings.Join(h.strs(1086), "") != "/bin/sh" || strings.Join(h.strs(1087), "") != "/bin/sh" {
						probs = append(probs, c+": interpretador rpm não é /bin/sh")
					}
				}
				return fmt.Sprintf("problemas=%v", probs), len(probs) == 0
			}},
		Case{ID: "BAT-SEN-19", Module: "sensor", Threat: "ST-201, BK-N16",
			Attack:   "scripts de instalação/remoção do sensor e do fence revistos como se tivessem uma linha injetada",
			Expected: "#!/bin/sh, sh -n aceita, sem bashismo, sem download, sem iniciar nem habilitar serviço",
			Run: func(t *testing.T) (string, bool) {
				forbidden := []string{"curl", "wget", "bash", "[[", "function ", "source ", "<(", " == ", "systemctl start", "systemctl enable",
					"systemctl restart", "rc-update add", "chkconfig", "update-rc.d", "python", "perl", "/dev/tcp", "nc ", "eval "}
				var probs []string
				for _, n := range []string{"sensor-postinst.sh", "sensor-prerm.sh", "fence-postinst.sh", "fence-prerm.sh"} {
					p := filepath.Join(senPackaging, "scripts", n)
					b, err := os.ReadFile(filepath.Clean(p))
					if err != nil {
						return err.Error(), false
					}
					s := string(b)
					if !strings.HasPrefix(s, "#!/bin/sh\n") {
						probs = append(probs, n+": shebang")
					}
					syntax := exec.Command("/bin/sh", "-n") // o script vai pela entrada padrão: argumentos constantes
					syntax.Stdin = bytes.NewReader(b)
					if out, err := syntax.CombinedOutput(); err != nil {
						probs = append(probs, n+": sh -n "+strings.TrimSpace(string(out)))
					}
					for _, l := range strings.Split(s, "\n") {
						if strings.HasPrefix(strings.TrimSpace(l), "#") {
							continue
						}
						for _, f := range forbidden {
							if strings.Contains(l, f) {
								probs = append(probs, n+": "+strings.TrimSpace(f))
							}
						}
					}
				}
				return fmt.Sprintf("problemas=%v", probs), len(probs) == 0
			}},
		Case{ID: "BAT-SEN-20", Module: "sensor", Threat: "ST-202, BK-N12",
			Attack:   "pacote/binário de CPU ou camada errada: armv6, mips, riscv64; modern num 2.6.32; legacy num 5.15; kernel 2.6.18",
			Expected: "ferramenta de pacote recusa CPU estranha; tier_mismatch, tier_mismatch, unsupported_platform",
			Run: func(t *testing.T) (string, bool) {
				var got []string
				for _, a := range []string{"armv6", "mips", "riscv64"} {
					s, err := senPkgSpec("sensor")
					if err != nil {
						return err.Error(), false
					}
					s.Arch = a
					_, e1 := pkg.ArchOf(a)
					e2 := pkg.Deb(io.Discard, s)
					e3 := pkg.RPM(io.Discard, s)
					e4 := pkg.APK(io.Discard, s)
					got = append(got, fmt.Sprintf("%s:%v", a, e1 != nil && e2 != nil && e3 != nil && e4 != nil))
				}
				reason := func(err error) string {
					var te *tier.Error
					if errors.As(err, &te) {
						return te.Reason
					}
					return fmt.Sprint(err)
				}
				got = append(got, reason(tier.Check(tier.Modern, "linux", "2.6.32-754.35.1.el6.x86_64")),
					reason(tier.Check(tier.LegacyLinux, "linux", "5.15.0-91-generic")),
					reason(tier.Check(tier.LegacyLinux, "linux", "2.6.18-419.el5")))
				s := strings.Join(got, ",")
				return s, s == "armv6:true,mips:true,riscv64:true,tier_mismatch,tier_mismatch,unsupported_platform"
			}},
	)
}

// be32 lê 4 bytes big-endian como o int32 com sinal do rpm (complemento de dois), sem conversão fora da faixa.
func be32(b []byte) int32 {
	u := binary.BigEndian.Uint32(b)
	if u <= math.MaxInt32 {
		return int32(u)
	}
	w := ^u // u >= 2^31, então ^u <= MaxInt32 e o valor com sinal é -^u - 1
	if w > math.MaxInt32 {
		panic("be32: complemento fora da faixa")
	}
	return -int32(w) - 1
}
