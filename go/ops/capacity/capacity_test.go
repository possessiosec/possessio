// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package capacity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const GiB = int64(1) << 30

// realProfile is what a host with the defaults runs: no optional service.
func realProfile(t *testing.T) (Profile, []Service) {
	t.Helper()
	p, all := shippedProfile(t)
	return p, Enabled(all, func(string) string { return "" })
}

func shippedProfile(t *testing.T) (Profile, []Service) {
	t.Helper()
	root := filepath.Join("..", "..", "..", "deploy", "hardening")
	f, err := os.Open(filepath.Clean(filepath.Join(root, "capacity.conf")))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	p, err := ParseProfile(f)
	if err != nil {
		t.Fatal(err)
	}
	c, err := os.Open(filepath.Clean(filepath.Join(root, "compose", "compose.production.yaml")))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	svcs, err := ParseCompose(c)
	if err != nil {
		t.Fatal(err)
	}
	return p, svcs
}

// BK-OP01: the profile and compose shipped in the repository parse, and the
// numbers the installer test also checks hold here.
func TestRealProfileInstall(t *testing.T) {
	p, svcs := realProfile(t)
	_, all := shippedProfile(t)
	if len(svcs) != 11 {
		t.Fatalf("serviços = %d, quero 11: %+v", len(svcs), svcs)
	}
	big := Host{CPUs: 8, Mem: 16 * GiB, DiskFree: 200 * GiB}
	r := Install(p, svcs, big)
	if !r.OK {
		t.Fatalf("host grande recusado: %+v", r.Shortfalls)
	}
	// 4,25 GiB em execução + 1,25 GiB de canário (sem redis, postgres, telemetria, história e CSP) + 2 GiB do sistema.
	if r.Need.Mem != 7*GiB+512*MiB {
		t.Fatalf("memória = %s, quero 7,5 GiB", Human(r.Need.Mem))
	}
	// BK-CD85: a guarda de saída é opcional; ligada, soma os 192 MiB dela uma vez, porque o canário usa a mesma.
	on := Enabled(all, func(k string) string { return map[string]string{"POSSESSIO_EGRESS": "on"}[k] })
	if w := Install(p, on, big); len(on) != 12 || w.Need.Mem != r.Need.Mem+192*MiB {
		t.Fatalf("com a guarda de saída: %d serviços, %s", len(on), Human(w.Need.Mem))
	}
	if off := Enabled(all, func(string) string { return "off" }); len(off) != 11 {
		t.Fatalf("desligada conta: %d serviços", len(off))
	}
	// 4 versões de imagem (6 GiB) + cotas sem o engano (63 GiB) + reserva (4 GiB).
	if r.Need.Disk != 73*GiB {
		t.Fatalf("disco = %s, quero 73 GiB", Human(r.Need.Disk))
	}
	if r.Need.CPUs != 3 {
		t.Fatalf("cpu = %d", r.Need.CPUs)
	}
}

// BK-OP02: a short host is refused with the exact missing amount of each.
func TestInstallShortfallExact(t *testing.T) {
	p, svcs := realProfile(t)
	r := Install(p, svcs, Host{CPUs: 2, Mem: 6 * GiB, DiskFree: 50 * GiB})
	if r.OK || len(r.Shortfalls) != 3 {
		t.Fatalf("quero 3 faltas: %+v", r.Shortfalls)
	}
	want := map[string]string{
		"cpu":    "faltam 1 núcleo(s) de CPU: tem 2, precisa 3",
		"memory": "faltam 1,5 GiB de memória: tem 6 GiB, precisa 7,5 GiB (limites da versão em execução 4,25 GiB + limites do canário (sem o estado compartilhado) 1,25 GiB + reserva do sistema 2 GiB)",
		"disk":   "faltam 23 GiB de disco livre: tem 50 GiB, precisa 73 GiB (imagens (4 versões) 6 GiB + cotas de dados 63 GiB + reserva final 4 GiB)",
	}
	for _, s := range r.Shortfalls {
		if !strings.HasPrefix(s.Message, want[s.Resource]) {
			t.Errorf("%s: %q", s.Resource, s.Message)
		}
		if s.Missing != s.Need-s.Have {
			t.Errorf("%s: missing %d", s.Resource, s.Missing)
		}
	}
}

// BK-OP03: the canary of only the gate needs its own limits and what quotas
// may still grow, not the whole stack.
func TestCanaryChangedOnly(t *testing.T) {
	p, svcs := realProfile(t)
	used := Usage{}
	for _, q := range p.Quotas {
		used[q.Kind] = q.Bytes // all quotas full: no growth left
	}
	h := Host{CPUs: 4, Mem: 8 * GiB, MemAvailable: 2*GiB + 256<<20, DiskFree: 6 * GiB}
	r := Canary(p, svcs, []string{"gate"}, h, used)
	if !r.OK {
		t.Fatalf("canário do gate recusado: %+v", r.Shortfalls)
	}
	// Postgres is shared: changing it adds no canary copy.
	r = Canary(p, svcs, []string{"postgres"}, h, used)
	if r.Need.Mem != p.HostMemReserve {
		t.Fatalf("postgres no canário: %d", r.Need.Mem)
	}
	// Empty quotas still to grow: disk short by exactly the growth.
	r = Canary(p, svcs, []string{"gate"}, h, Usage{})
	if r.OK {
		t.Fatal("canário aceito sem espaço para as cotas")
	}
	var d Shortfall
	for _, s := range r.Shortfalls {
		if s.Resource == "disk" {
			d = s
		}
	}
	if d.Missing != p.ImagesBytes+p.QuotaTotal()+p.DiskReserve-6*GiB {
		t.Fatalf("falta de disco %d", d.Missing)
	}
}

func TestProfileRejects(t *testing.T) {
	bad := []string{
		"desconhecida=1\nimages_versions=2",
		"quota_trail=1\nquota_trail=2\nimages_versions=2",
		"quota_trail=-1\nimages_versions=2",
		"minret_trail=400\nimages_versions=2",
		"quota_trail=1\nminret_trail=400\ngive_order=trail\nimages_versions=2",
		"images_versions=1",
		"quota_Trail=1\nimages_versions=2",
		"sem igual",
	}
	for _, b := range bad {
		if _, err := ParseProfile(strings.NewReader(b)); err == nil {
			t.Errorf("aceitou %q", b)
		}
	}
}

func TestComposeWithoutLimits(t *testing.T) {
	src := "services:\n  a:\n    image: x\n  b:\n    deploy: { resources: { limits: { cpus: \"1\", memory: 1G, pids: 1 } } }\n"
	if _, err := ParseCompose(strings.NewReader(src)); err == nil {
		t.Fatal("serviço sem limites aceito")
	}
}

func TestMeminfo(t *testing.T) {
	tot, av, err := parseMeminfo(strings.NewReader("MemTotal:  16000000 kB\nMemFree: 1 kB\nMemAvailable:   8000000 kB\n"))
	if err != nil || tot != 16000000<<10 || av != 8000000<<10 {
		t.Fatal(tot, av, err)
	}
	if _, _, err := parseMeminfo(strings.NewReader("x 1\n")); err == nil {
		t.Fatal("sem MemTotal aceito")
	}
}

func TestHuman(t *testing.T) {
	for b, w := range map[int64]string{MiB: "1 MiB", 1536 * MiB: "1,5 GiB", 7 * GiB: "7 GiB", GiB + 1: "1,01 GiB"} {
		if g := Human(b); g != w {
			t.Errorf("%d: %s, quero %s", b, g, w)
		}
	}
}

func TestProbe(t *testing.T) {
	h, err := Probe(t.TempDir())
	if err != nil {
		t.Skip(err)
	}
	if h.CPUs < 1 || h.Mem <= 0 || h.DiskTotal <= 0 {
		t.Fatalf("%+v", h)
	}
}

func TestMeasureOnlyProfile(t *testing.T) {
	p, _ := realProfile(t)
	if !p.MeasureOnly["postgres"] || !p.MeasureOnly["redis"] {
		t.Fatalf("%v", p.MeasureOnly)
	}
	for _, b := range []string{"images_versions=2\nmeasure_only=x", "images_versions=2\nquota_pg=1\nmeasure_only=pg\ngive_order=pg"} {
		if _, err := ParseProfile(strings.NewReader(b)); err == nil {
			t.Errorf("aceitou %q", b)
		}
	}
}

// BK-OP06..OP08: active deception is on when the host has room for it on top
// of the stack and its canary; short for it, the stack still installs and the
// answer says exactly what deception lacks; short for the stack, nothing fits.
func TestDeceiveFit(t *testing.T) {
	p, svcs := realProfile(t)
	if p.DeceiveMem != 512*MiB || p.DeceiveCPU != 1 || !p.DeceiveQuotas["deceive"] {
		t.Fatalf("perfil: %+v", p)
	}
	r := Install(p, svcs, Host{CPUs: 8, Mem: 16 * GiB, DiskFree: 200 * GiB})
	if !r.OK || r.Deceive == nil || !r.Deceive.Fits {
		t.Fatalf("host grande sem engano: %+v", r.Deceive)
	}
	if r.Deceive.Need != (Need{CPUs: 4, Mem: 8*GiB + 512*MiB, Disk: 75 * GiB}) || r.Deceive.Extra != (Need{CPUs: 1, Mem: GiB, Disk: 2 * GiB}) {
		t.Fatalf("contas do engano: %+v", r.Deceive)
	}
	r = Install(p, svcs, Host{CPUs: 3, Mem: 7*GiB + 512*MiB, DiskFree: 74 * GiB})
	if !r.OK || r.Deceive.Fits || len(r.Deceive.Shortfalls) != 3 {
		t.Fatalf("pilha cabe, engano não: ok=%v %+v", r.OK, r.Deceive)
	}
	want := []string{
		"faltam 1 núcleo(s) de CPU para o engano ativo: tem 3, precisa 4 (pilha 3 + engano 1)",
		"faltam 1 GiB de memória para o engano ativo: tem 7,5 GiB, precisa 8,5 GiB (pilha 7,5 GiB + engano 1 GiB)",
		"faltam 1 GiB de disco livre para o engano ativo: tem 74 GiB, precisa 75 GiB (pilha 73 GiB + engano 2 GiB)",
	}
	for i, s := range r.Deceive.Shortfalls {
		if s.Message != want[i] {
			t.Errorf("%q\nquero %q", s.Message, want[i])
		}
	}
	r = Install(p, svcs, Host{CPUs: 2, Mem: 6 * GiB, DiskFree: 50 * GiB})
	if r.OK || r.Deceive.Fits {
		t.Fatal("abaixo do mínimo e ainda assim coube")
	}
	for _, b := range []string{"images_versions=2\ndeceive_quotas=x", "images_versions=2\nquota_t=1\nminret_t=400\ndeceive_quotas=t"} {
		if _, err := ParseProfile(strings.NewReader(b)); err == nil {
			t.Errorf("aceitou %q", b)
		}
	}
}
