// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/dnsq"
	"possessio/sensor/internal/fence"
	"possessio/sensor/internal/heal"
	"possessio/sensor/internal/netconn"
	"possessio/sensor/internal/outbound"
	"possessio/sensor/internal/signed"
)

// Contenção no servidor (host-containment.md, S-0037): ataques contra o aprendizado de saída, a capacidade egress do
// fence e o possessio-heal, pela API pública de cada um.

type conRunner struct{ runs []string }

func (r *conRunner) Run(argv []string) ([]byte, error) {
	r.runs = append(r.runs, strings.Join(argv, " "))
	return nil, nil
}

func conFence(lookup fence.LookupFunc, a, b fenOp) (*fence.Fence, *conRunner, error) {
	run := &conRunner{}
	f, err := fence.New(fence.Policy{Host: "web-01", Operators: map[string]ed25519.PublicKey{a.id: a.pub, b.id: b.pub},
		Egress: &fence.EgressPolicy{Backend: fence.IPTablesEgress{IPTables: "/sbin/iptables"}, Resolvers: []netip.Addr{netip.MustParseAddr("10.0.0.2")}, Lookup: lookup}},
		fence.IPTables{IPTables: "/sbin/iptables"}, run, fence.State{})
	if err != nil {
		return nil, nil, err
	}
	f.Conns = func() []netconn.Conn { return nil }
	f.Listen = func() (map[uint16]bool, error) { return map[uint16]bool{}, nil }
	return f, run, nil
}

func conEgress(seq uint64, action string, r *fence.EgressRule, plan string, signers ...fenOp) []byte {
	c := fence.Command{V: 1, ID: fmt.Sprintf("con-%d", seq), Host: "web-01", Seq: seq, IssuedAt: fenT0.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt: fenT0.Add(10 * time.Minute).Format(time.RFC3339), Action: action, Egress: r, PlanHash: plan}
	w, _ := fence.Sign(c, nil, signers[0].id, signers[0].priv)
	for _, s := range signers[1:] {
		w, _ = fence.AddSignature(w, s.id, s.priv)
	}
	return w
}

func conHeal(cmd heal.Command, signers ...fenOp) []byte {
	cmd.V, cmd.Cap, cmd.Host = 1, heal.Capability, "web-01"
	cmd.IssuedAt, cmd.ExpiresAt = fenT0.Add(-time.Minute).Format(time.RFC3339), fenT0.Add(10*time.Minute).Format(time.RFC3339)
	body, _ := json.Marshal(cmd)
	w, _ := signed.Sign(body, signers[0].id, signers[0].priv)
	for _, s := range signers[1:] {
		w, _ = signed.AddSignature(w, s.id, s.priv)
	}
	return w
}

type conLists struct{ b map[string][]byte }

func (l conLists) Fetch(sha string) ([]byte, error) {
	if b, ok := l.b[sha]; ok {
		return b, nil
	}
	return nil, errors.New("404")
}
func (l conLists) Load(sha string) ([]byte, error) { return l.Fetch(sha) }
func (l conLists) Save(string, []byte) error       { return nil }

type conNoFS struct{}

func (conNoFS) Scan(string, int, int64) ([]heal.Node, error)           { return nil, nil }
func (conNoFS) Quarantine(string, string, heal.Record) (string, error) { return "", errors.New("no") }
func (conNoFS) WriteFile(string, string, io.Reader, string, uint32, int, int) error {
	return errors.New("no")
}
func (conNoFS) Mkdir(string, string, uint32, int, int) error   { return errors.New("no") }
func (conNoFS) Symlink(string, string, string, int, int) error { return errors.New("no") }
func (conNoFS) SetMeta(string, string, uint32, int, int) error { return errors.New("no") }
func (conNoFS) Read(string, string, int64) ([]byte, error)     { return nil, errors.New("no") }
func (conNoFS) QuarantinedFiles() (map[string]string, error)   { return nil, errors.New("no") }
func (conNoFS) ReadQuarantined(string, int64) ([]byte, error)  { return nil, errors.New("no") }

func init() {
	register(
		Case{ID: "BAT-CON-01", Module: "containment", Threat: "ST-331, BK-N204",
			Attack:   "web shell plantado; durante 5 dias o implante liga para 198.51.100.66:4444 para entrar no conjunto aprendido",
			Expected: "nada no conjunto aprendido; o destino só aparece na lista de revisão",
			Run: func(t *testing.T) (string, bool) {
				l := outbound.NewLearner(outbound.State{}, nil, nil)
				l.Alarm(fenT0, 0) // web_executable_change
				for d := 0; d < 5; d++ {
					l.Observe([]outbound.Obs{{Addr: netip.MustParseAddr("198.51.100.66"), Port: 4444, Proto: "tcp", Exe: "/usr/bin/php"}}, fenT0.Add(time.Duration(d)*24*time.Hour))
				}
				p := l.Proposal(fenT0.Add(5 * 24 * time.Hour))
				s := fmt.Sprintf("dests=%d review=%d", len(p.Dests), len(p.Review))
				return s, s == "dests=0 review=1"
			}},
		Case{ID: "BAT-CON-02", Module: "containment", Threat: "ST-333, BK-N212",
			Attack:   "resposta DNS forjada (outro id, outra pergunta) e resposta que aponta o nome liberado para 169.254.169.254 e 127.0.0.1",
			Expected: "forjadas recusadas inteiras; metadados e loopback nunca entram no conjunto do nome",
			Run: func(t *testing.T) (string, bool) {
				q, _ := dnsq.Build(0x4242, "relay.example.com", dnsq.TypeA)
				ans := append(append([]byte(nil), q...), 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 66)
				binary.BigEndian.PutUint16(ans[2:], 0x8180)
				binary.BigEndian.PutUint16(ans[6:], 1)
				otherID := append([]byte(nil), ans...)
				otherID[1] ^= 1
				otherQ := append([]byte(nil), ans...)
				otherQ[14] = 'x'
				a1, _, e1 := dnsq.Parse(otherID, q, dnsq.TypeA)
				a2, _, e2 := dnsq.Parse(otherQ, q, dnsq.TypeA)
				a, b := newFenOp("ana"), newFenOp("bruno")
				f, _, err := conFence(func(string) ([]netip.Addr, time.Duration, error) {
					return []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("127.0.0.1")}, time.Minute, nil
				}, a, b)
				if err != nil {
					return err.Error(), false
				}
				r := fence.EgressRule{Posture: fence.PostureNormal, Dests: []fence.EgressDest{{Name: "relay.example.com", Port: 587, Proto: "tcp", State: "learned"}}}
				rep, _ := f.Handle(conEgress(1, fence.ActionSimulate, &r, "", a), fenT0)
				names := "?"
				if rep.EgressPlan != nil {
					names = strings.Join(rep.EgressPlan.Names["relay.example.com"], ",")
				}
				s := fmt.Sprintf("forged=%d/%v,%d/%v names=[%s]", len(a1), e1 != nil, len(a2), e2 != nil, names)
				return s, s == "forged=0/true,0/true names=[]"
			}},
		Case{ID: "BAT-CON-03", Module: "containment", Threat: "ST-334, BK-N218, BK-N240",
			Attack:   "chave de um operador roubada: liberar um destino com o host em paranoia, tirar a saída fechada e descongelar a pasta web",
			Expected: "as três recusadas por not_enough_signatures",
			Run: func(t *testing.T) (string, bool) {
				a, b := newFenOp("ana"), newFenOp("bruno")
				f, _, err := conFence(nil, a, b)
				if err != nil {
					return err.Error(), false
				}
				para := fence.EgressRule{Posture: fence.PostureParanoia, Dests: []fence.EgressDest{{Addr: "10.0.3.7", Port: 5432, Proto: "tcp", State: "established"}}}
				sim, _ := f.Handle(conEgress(1, fence.ActionSimulate, &para, "", a), fenT0)
				if _, err := f.Handle(conEgress(2, fence.ActionApply, &para, sim.PlanHash, a), fenT0); err != nil {
					return err.Error(), false
				}
				if _, err := f.Handle(conEgress(3, fence.ActionConfirm, &para, "", a), fenT0); err != nil {
					return err.Error(), false
				}
				more := para
				more.Reason = "attacker"
				more.Dests = append(append([]fence.EgressDest{}, para.Dests...), fence.EgressDest{Addr: "10.0.9.9", Port: 445, Proto: "tcp", State: "established"})
				sim, _ = f.Handle(conEgress(4, fence.ActionSimulate, &more, "", a), fenT0)
				r1, _ := f.Handle(conEgress(5, fence.ActionApply, &more, sim.PlanHash, a), fenT0)
				r2, _ := f.Handle(conEgress(6, fence.ActionRemove, &fence.EgressRule{}, "", a), fenT0)
				ctl, err := heal.New(heal.Policy{Host: "web-01", Operators: map[string]ed25519.PublicKey{a.id: a.pub, b.id: b.pub}},
					&heal.Engine{FS: conNoFS{}}, conLists{}, heal.State{Frozen: true, FrozenList: strings.Repeat("ab", 32)})
				if err != nil {
					return err.Error(), false
				}
				r3, _ := ctl.Handle(conHeal(heal.Command{ID: "t1", Seq: 1, Action: heal.ActionThaw, Reason: "x"}, a), fenT0)
				s := strings.Join([]string{r1.Reason, r2.Reason, r3.Reason}, ",")
				return s, s == "not_enough_signatures,not_enough_signatures,not_enough_signatures" && ctl.State().Frozen
			}},
		Case{ID: "BAT-CON-04", Module: "containment", Threat: "ST-330, BK-N215",
			Attack:   "política assinada que bloquearia o banco established (nome que os resolvedores não respondem)",
			Expected: "apply recusado: established_destination_blocked; nenhuma regra instalada",
			Run: func(t *testing.T) (string, bool) {
				a, b := newFenOp("ana"), newFenOp("bruno")
				f, run, err := conFence(func(string) ([]netip.Addr, time.Duration, error) { return nil, 0, errors.New("nxdomain") }, a, b)
				if err != nil {
					return err.Error(), false
				}
				r := fence.EgressRule{Posture: fence.PostureNormal, Dests: []fence.EgressDest{{Name: "db.example.com", Port: 5432, Proto: "tcp", State: "established"}}}
				sim, _ := f.Handle(conEgress(1, fence.ActionSimulate, &r, "", a), fenT0)
				rep, _ := f.Handle(conEgress(2, fence.ActionApply, &r, sim.PlanHash, a), fenT0)
				return fmt.Sprintf("%s runs=%d", rep.Reason, len(run.runs)), rep.Reason == fence.ReasonEstablishedBlocked && len(run.runs) == 0
			}},
		Case{ID: "BAT-CON-05", Module: "containment", Threat: "ST-336, ST-335, BK-N236, BK-N222",
			Attack:   "lista boa com ../../etc/passwd, raiz / ou /etc, comando de heal assinado por chave desconhecida, lista adulterada no coletor",
			Expected: "lista e raízes recusadas; comando bad_signature; lista adulterada list_invalid",
			Run: func(t *testing.T) (string, bool) {
				_, e1 := heal.ParseList([]byte(`{"v":1,"source":"operator","roots":[{"root":"/var/www/html","entries":[{"path":"../../etc/passwd","type":"file","size":1,"mode":420,"uid":0,"gid":0,"sha256":"` + strings.Repeat("ab", 32) + `"}]}]}`))
				e2, e3 := heal.CheckRoot("/"), heal.CheckRoot("/etc")
				a, b, m := newFenOp("ana"), newFenOp("bruno"), newFenOp("ana")
				good := []byte(`{"v":1,"source":"pipeline","roots":[{"root":"/var/www/html","entries":[]}]}`)
				sha := heal.Hash(good)
				ctl, err := heal.New(heal.Policy{Host: "web-01", Operators: map[string]ed25519.PublicKey{a.id: a.pub, b.id: b.pub}},
					&heal.Engine{FS: conNoFS{}, Roots: []heal.Root{{Path: "/var/www/html"}}}, conLists{b: map[string][]byte{sha: append(good, ' ')}}, heal.State{})
				if err != nil {
					return err.Error(), false
				}
				r1, _ := ctl.Handle(conHeal(heal.Command{ID: "f1", Seq: 1, Action: heal.ActionThaw}, m), fenT0)
				r2, _ := ctl.Handle(conHeal(heal.Command{ID: "r1", Seq: 2, Action: heal.ActionRelease, ListSHA256: sha, Source: "pipeline", Reason: "x"}, a), fenT0)
				s := fmt.Sprintf("list=%v root=%v,%v cmd=%s release=%s", e1 != nil, e2 != nil, e3 != nil, r1.Reason, r2.Reason)
				return s, s == "list=true root=true,true cmd=bad_signature release=list_invalid"
			}},
	)
}
