// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package capacity decides whether a host can run the protection stack and,
// later, whether it can run a canary next to the running version until the
// migration ends (S-0047, BK-OP01..OP09). The same profile file feeds the
// installer, so the shell check and this package answer the same question.
//
// It only computes and reports. It never stops a service or deletes a file.
package capacity

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// MiB is one mebibyte.
const MiB = int64(1) << 20

// Quota is the disk share reserved for one kind of data.
type Quota struct {
	Kind             string `json:"kind"`
	Bytes            int64  `json:"bytes"`
	MinRetentionDays int    `json:"min_retention_days,omitempty"`
}

// Profile is the parsed capacity.conf.
type Profile struct {
	HostMemReserve int64
	CPUMin         int
	CPUCanaryExtra int
	Shared         map[string]bool
	ImagesBytes    int64
	ImagesVersions int
	DiskReserve    int64
	Quotas         []Quota
	GiveOrder      []string
	// MeasureOnly kinds are measured and alarmed but never rotated: their
	// files belong to a database (Postgres, Redis), where removing one is
	// corruption, not rotation (BK-LG01).
	MeasureOnly map[string]bool
	// Active deception (possessio-deceive): on by default when the host has
	// room for it next to the stack and its canary; below that the stack
	// installs without it (BK-OP06..OP08).
	DeceiveMem    int64
	DeceiveCPU    int
	DeceiveQuotas map[string]bool
}

// BaseQuotaTotal is the sum of the quotas the stack needs without active
// deception (the deception kinds count only when it is on, BK-OP06).
func (p Profile) BaseQuotaTotal() int64 {
	var t int64
	for _, q := range p.Quotas {
		if !p.DeceiveQuotas[q.Kind] {
			t += q.Bytes
		}
	}
	return t
}

// DeceiveQuotaTotal is the disk the active deception adds.
func (p Profile) DeceiveQuotaTotal() int64 { return p.QuotaTotal() - p.BaseQuotaTotal() }

// QuotaTotal is the sum of all kind quotas.
func (p Profile) QuotaTotal() int64 {
	var t int64
	for _, q := range p.Quotas {
		t += q.Bytes
	}
	return t
}

// Quota returns the quota of a kind.
func (p Profile) Quota(kind string) (Quota, bool) {
	for _, q := range p.Quotas {
		if q.Kind == kind {
			return q, true
		}
	}
	return Quota{}, false
}

var keyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)
var kindRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

const maxMiB = int64(1) << 24 // 16 TiB in MiB: anything above is a typo

func parseMiB(k, v string) (int64, error) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > maxMiB {
		return 0, fmt.Errorf("capacity: %s=%q não é um número de MiB válido", k, v)
	}
	return n * MiB, nil
}

func parseSmall(k, v string, max int) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > max {
		return 0, fmt.Errorf("capacity: %s=%q fora da faixa 0..%d", k, v, max)
	}
	return n, nil
}

// ParseProfile reads capacity.conf. Unknown keys are an error, so a typo
// never silently drops a reservation.
func ParseProfile(r io.Reader) (Profile, error) {
	p := Profile{Shared: map[string]bool{}, MeasureOnly: map[string]bool{}, DeceiveQuotas: map[string]bool{}}
	quotas := map[string]*Quota{}
	minret := map[string]int{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok || !keyRe.MatchString(k) {
			return Profile{}, fmt.Errorf("capacity: linha inválida %q", ln)
		}
		if seen[k] {
			return Profile{}, fmt.Errorf("capacity: chave repetida %s", k)
		}
		seen[k] = true
		v = strings.TrimSpace(v)
		var err error
		switch {
		case k == "host_mem_reserve_mib":
			p.HostMemReserve, err = parseMiB(k, v)
		case k == "cpu_min_cores":
			p.CPUMin, err = parseSmall(k, v, 4096)
		case k == "cpu_canary_extra_cores":
			p.CPUCanaryExtra, err = parseSmall(k, v, 4096)
		case k == "shared_services":
			for _, s := range strings.Fields(v) {
				if !kindRe.MatchString(s) {
					return Profile{}, fmt.Errorf("capacity: serviço inválido %q", s)
				}
				p.Shared[s] = true
			}
		case k == "images_mib":
			p.ImagesBytes, err = parseMiB(k, v)
		case k == "images_versions":
			p.ImagesVersions, err = parseSmall(k, v, 16)
		case k == "disk_reserve_mib":
			p.DiskReserve, err = parseMiB(k, v)
		case k == "deceive_mem_mib":
			p.DeceiveMem, err = parseMiB(k, v)
		case k == "deceive_cpu_cores":
			p.DeceiveCPU, err = parseSmall(k, v, 4096)
		case k == "deceive_quotas":
			for _, x := range strings.Fields(v) {
				if !kindRe.MatchString(x) {
					return Profile{}, fmt.Errorf("capacity: tipo inválido %q", x)
				}
				p.DeceiveQuotas[x] = true
			}
		case k == "measure_only":
			for _, x := range strings.Fields(v) {
				if !kindRe.MatchString(x) {
					return Profile{}, fmt.Errorf("capacity: tipo inválido %q", x)
				}
				p.MeasureOnly[x] = true
			}
		case k == "give_order":
			for _, s := range strings.Fields(v) {
				if !kindRe.MatchString(s) {
					return Profile{}, fmt.Errorf("capacity: tipo inválido %q", s)
				}
				p.GiveOrder = append(p.GiveOrder, s)
			}
		case strings.HasPrefix(k, "quota_"):
			kind := strings.TrimPrefix(k, "quota_")
			if !kindRe.MatchString(kind) {
				return Profile{}, fmt.Errorf("capacity: tipo inválido %q", kind)
			}
			var b int64
			b, err = parseMiB(k, v)
			quotas[kind] = &Quota{Kind: kind, Bytes: b}
		case strings.HasPrefix(k, "minret_"):
			kind := strings.TrimPrefix(k, "minret_")
			minret[kind], err = parseSmall(k, v, 3660)
		default:
			return Profile{}, fmt.Errorf("capacity: chave desconhecida %s", k)
		}
		if err != nil {
			return Profile{}, err
		}
	}
	if err := sc.Err(); err != nil {
		return Profile{}, err
	}
	for kind, d := range minret {
		q, ok := quotas[kind]
		if !ok {
			return Profile{}, fmt.Errorf("capacity: minret_%s sem quota_%s", kind, kind)
		}
		q.MinRetentionDays = d
	}
	for kind := range p.DeceiveQuotas {
		q, ok := quotas[kind]
		if !ok {
			return Profile{}, fmt.Errorf("capacity: deceive_quotas cita %s sem quota", kind)
		}
		if q.MinRetentionDays > 0 {
			return Profile{}, fmt.Errorf("capacity: %s tem retenção mínima e não pode depender do engano", kind)
		}
	}
	for kind := range p.MeasureOnly {
		if _, ok := quotas[kind]; !ok {
			return Profile{}, fmt.Errorf("capacity: measure_only cita %s sem quota", kind)
		}
	}
	for _, kind := range p.GiveOrder {
		if p.MeasureOnly[kind] {
			return Profile{}, fmt.Errorf("capacity: %s é só medido e não pode ceder espaço", kind)
		}
		q, ok := quotas[kind]
		if !ok {
			return Profile{}, fmt.Errorf("capacity: give_order cita %s sem quota", kind)
		}
		if q.MinRetentionDays > 0 {
			return Profile{}, fmt.Errorf("capacity: %s tem retenção mínima e não pode ceder espaço", kind)
		}
	}
	for _, q := range quotas {
		p.Quotas = append(p.Quotas, *q)
	}
	sort.Slice(p.Quotas, func(i, j int) bool { return p.Quotas[i].Kind < p.Quotas[j].Kind })
	if p.ImagesVersions < 2 {
		return Profile{}, errors.New("capacity: images_versions precisa ser ao menos 2 (a versão atual e o canário)")
	}
	return p, nil
}

// Service is one compose service and its limits.
type Service struct {
	Name string  `json:"name"`
	CPUs float64 `json:"cpus"`
	Mem  int64   `json:"mem_bytes"`
	// Switch is the setting that turns an optional service on; empty: always there.
	Switch string `json:"-"`
}

var (
	svcRe    = regexp.MustCompile(`^  ([a-z0-9][a-z0-9-]*):\s*$`)
	limitsRe = regexp.MustCompile(`limits:\s*\{\s*cpus:\s*"([0-9.]+)",\s*memory:\s*([0-9]+)([KMG])`)
	// A service with zero replicas unless the operator turns it on: ${NAME_REPLICAS:-0}, turned on by NAME=on.
	optionalRe = regexp.MustCompile(`replicas:\s*"\$\{([A-Z_]+)_REPLICAS:-0\}"`)
)

// ParseCompose reads the per-service limits of a compose file in the layout
// the hardening profile uses (one "deploy: { resources: { limits: ... } }"
// line per service). A service without limits is an error: the stack only
// runs with limits, and a capacity answer without them would be a guess.
func ParseCompose(r io.Reader) ([]Service, error) { return ParseComposeOverlay(r, false) }

// ParseComposeOverlay is ParseCompose for an overlay file (such as the
// Keycloak one), where a service may appear only to add networks or
// secrets to one defined, with its limits, in the base file.
func ParseComposeOverlay(r io.Reader, overlay bool) ([]Service, error) {
	var out []Service
	cur := ""
	inServices := false
	got := map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for sc.Scan() {
		ln := sc.Text()
		if strings.HasPrefix(ln, "services:") {
			inServices = true
			continue
		}
		if ln != "" && ln[0] != ' ' && ln[0] != '#' {
			if inServices && cur != "" && !got[cur] && !overlay {
				return nil, fmt.Errorf("capacity: serviço %s sem limites no compose", cur)
			}
			inServices, cur = false, ""
			continue
		}
		if !inServices {
			continue
		}
		if m := svcRe.FindStringSubmatch(ln); m != nil {
			if cur != "" && !got[cur] && !overlay {
				return nil, fmt.Errorf("capacity: serviço %s sem limites no compose", cur)
			}
			cur = m[1]
			continue
		}
		if m := limitsRe.FindStringSubmatch(ln); m != nil && cur != "" {
			sw := ""
			if o := optionalRe.FindStringSubmatch(ln); o != nil {
				sw = o[1]
			}
			c, err := strconv.ParseFloat(m[1], 64)
			if err != nil || c <= 0 || c > 1024 {
				return nil, fmt.Errorf("capacity: cpus inválido em %s", cur)
			}
			n, err := strconv.ParseInt(m[2], 10, 64)
			if err != nil || n <= 0 || n > 1<<30 {
				return nil, fmt.Errorf("capacity: memória inválida em %s", cur)
			}
			unit := map[string]int64{"K": 1 << 10, "M": MiB, "G": 1 << 30}[m[3]]
			out = append(out, Service{Name: cur, CPUs: c, Mem: n * unit, Switch: sw})
			got[cur] = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if inServices && cur != "" && !got[cur] && !overlay {
		return nil, fmt.Errorf("capacity: serviço %s sem limites no compose", cur)
	}
	return out, nil
}

// Enabled drops the optional services the operator has not turned on; setting
// reads NAME from the host settings, as start.sh does.
func Enabled(svcs []Service, setting func(string) string) []Service {
	var out []Service
	for _, s := range svcs {
		if s.Switch == "" || setting(s.Switch) == "on" {
			out = append(out, s)
		}
	}
	return out
}

// Merge overlays compose files: a later file replaces a service of the same
// name (the Keycloak file only adds services today).
func Merge(lists ...[]Service) []Service {
	idx := map[string]int{}
	var out []Service
	for _, l := range lists {
		for _, s := range l {
			if i, ok := idx[s.Name]; ok {
				out[i] = s
				continue
			}
			idx[s.Name] = len(out)
			out = append(out, s)
		}
	}
	return out
}

// Host is what the machine offers. MemAvailable and DiskFree are measured
// now; Mem and DiskTotal are the totals. DataUsed is what the stack's data
// directories already hold (counted inside their quotas).
type Host struct {
	CPUs         int   `json:"cpus"`
	Mem          int64 `json:"mem_bytes"`
	MemAvailable int64 `json:"mem_available_bytes"`
	DiskTotal    int64 `json:"disk_total_bytes"`
	DiskFree     int64 `json:"disk_free_bytes"`
	Inodes       int64 `json:"inodes"`      // 0: the filesystem does not report them
	InodesFree   int64 `json:"inodes_free"` // BK-LG32
}

// Line is one term of a computed need, kept so the answer can show its sum.
type Line struct {
	Resource string `json:"resource"`
	What     string `json:"what"`
	Amount   int64  `json:"amount"`
}

// Shortfall is a resource the host lacks, with the exact missing amount.
type Shortfall struct {
	Resource string `json:"resource"` // cpu | memory | disk
	Have     int64  `json:"have"`
	Need     int64  `json:"need"`
	Missing  int64  `json:"missing"`
	Message  string `json:"message"`
}

// Report is the answer of a check.
type Report struct {
	Mode       string      `json:"mode"` // install | canary
	OK         bool        `json:"ok"`
	Lines      []Line      `json:"lines"`
	Need       Need        `json:"need"`
	Shortfalls []Shortfall `json:"shortfalls"`
	Quotas     []Quota     `json:"quotas,omitempty"`  // install: the share of each kind inside "cotas de dados"
	Deceive    *Deceive    `json:"deceive,omitempty"` // install: whether active deception fits too
}

// Deceive is the answer for active deception on top of the stack.
type Deceive struct {
	Fits       bool        `json:"fits"`
	Extra      Need        `json:"extra"` // what it adds, canary included
	Need       Need        `json:"need"`  // stack + deception
	Shortfalls []Shortfall `json:"shortfalls"`
}

// Need totals per resource. CPU in whole cores, the rest in bytes.
type Need struct {
	CPUs int   `json:"cpus"`
	Mem  int64 `json:"mem_bytes"`
	Disk int64 `json:"disk_bytes"`
}

func sumServices(svcs []Service, pick func(Service) bool) (float64, int64) {
	var c float64
	var m int64
	for _, s := range svcs {
		if pick(s) {
			c += s.CPUs
			m += s.Mem
		}
	}
	return c, m
}

// Canaried returns the services a canary duplicates: the changed ones minus
// shared state. An empty changed list means the whole stack (worst case).
func Canaried(p Profile, svcs []Service, changed []string) []Service {
	want := map[string]bool{}
	for _, c := range changed {
		want[c] = true
	}
	var out []Service
	for _, s := range svcs {
		if p.Shared[s.Name] {
			continue
		}
		if len(changed) == 0 || want[s.Name] {
			out = append(out, s)
		}
	}
	return out
}

// Install answers: can this host run the stack, keep its data quotas and
// still run a whole-stack canary next to it until the migration ends? The
// installer refuses when the report is not OK (BK-OP01, BK-OP02).
func Install(p Profile, svcs []Service, h Host) Report {
	r := Report{Mode: "install"}
	_, blueMem := sumServices(svcs, func(Service) bool { return true })
	green := Canaried(p, svcs, nil)
	_, greenMem := sumServices(green, func(Service) bool { return true })
	r.Lines = append(r.Lines,
		Line{"memory", "limites da versão em execução", blueMem},
		Line{"memory", "limites do canário (sem o estado compartilhado)", greenMem},
		Line{"memory", "reserva do sistema", p.HostMemReserve})
	r.Need.Mem = blueMem + greenMem + p.HostMemReserve

	r.Need.CPUs = p.CPUMin + p.CPUCanaryExtra
	r.Lines = append(r.Lines,
		Line{"cpu", "mínimo da pilha", int64(p.CPUMin)},
		Line{"cpu", "a mais durante o canário", int64(p.CPUCanaryExtra)})

	images := p.ImagesBytes * int64(p.ImagesVersions)
	r.Lines = append(r.Lines, Line{"disk", fmt.Sprintf("imagens (%d versões)", p.ImagesVersions), images})
	r.Lines = append(r.Lines, Line{"disk", "cotas de dados", p.BaseQuotaTotal()})
	r.Quotas = p.Quotas
	r.Lines = append(r.Lines, Line{"disk", "reserva final", p.DiskReserve})
	r.Need.Disk = images + p.BaseQuotaTotal() + p.DiskReserve

	r.check(h.CPUs, h.Mem, h.DiskFree)
	r.Deceive = deceiveFit(p, r, h)
	return r
}

// deceiveFit says whether active deception fits on top of the stack: its
// memory twice (running and its canary), its cores and its data quotas
// (BK-OP06). It never makes the stack itself fail: a host short for it
// installs without it (BK-OP07).
func deceiveFit(p Profile, base Report, h Host) *Deceive {
	d := &Deceive{Extra: Need{CPUs: p.DeceiveCPU, Mem: 2 * p.DeceiveMem, Disk: p.DeceiveQuotaTotal()}}
	d.Need = Need{CPUs: base.Need.CPUs + d.Extra.CPUs, Mem: base.Need.Mem + d.Extra.Mem, Disk: base.Need.Disk + d.Extra.Disk}
	short := func(res string, have, need, extra int64, human func(int64) string) {
		s := Shortfall{Resource: res, Have: have, Need: need, Missing: need - have}
		what := map[string]string{"cpu": "núcleo(s) de CPU", "memory": "de memória", "disk": "de disco livre"}[res]
		s.Message = fmt.Sprintf("faltam %s %s para o engano ativo: tem %s, precisa %s (pilha %s + engano %s)",
			human(s.Missing), what, human(have), human(need), human(need-extra), human(extra))
		d.Shortfalls = append(d.Shortfalls, s)
	}
	cores := func(n int64) string { return strconv.FormatInt(n, 10) }
	if int64(h.CPUs) < int64(d.Need.CPUs) {
		short("cpu", int64(h.CPUs), int64(d.Need.CPUs), int64(d.Extra.CPUs), cores)
	}
	if h.Mem < d.Need.Mem {
		short("memory", h.Mem, d.Need.Mem, d.Extra.Mem, Human)
	}
	if h.DiskFree < d.Need.Disk {
		short("disk", h.DiskFree, d.Need.Disk, d.Extra.Disk, Human)
	}
	d.Fits = base.OK && len(d.Shortfalls) == 0
	return d
}

// Usage is what each kind already holds on disk.
type Usage map[string]int64

// Canary answers, right before an update: with what runs now, can the host
// add the canary of the changed services and still honour every quota until
// the old version is stopped? Memory uses what is available now; disk counts
// one more image version plus what each quota may still grow (BK-OP03).
func Canary(p Profile, svcs []Service, changed []string, h Host, used Usage) Report {
	r := Report{Mode: "canary"}
	green := Canaried(p, svcs, changed)
	_, greenMem := sumServices(green, func(Service) bool { return true })
	r.Lines = append(r.Lines,
		Line{"memory", "limites do canário", greenMem},
		Line{"memory", "reserva do sistema", p.HostMemReserve})
	r.Need.Mem = greenMem + p.HostMemReserve
	r.Need.CPUs = p.CPUMin + p.CPUCanaryExtra
	r.Lines = append(r.Lines, Line{"cpu", "mínimo + canário", int64(r.Need.CPUs)})

	r.Lines = append(r.Lines, Line{"disk", "imagens do canário", p.ImagesBytes})
	var growth int64
	for _, q := range p.Quotas {
		left := q.Bytes - used[q.Kind]
		if left > 0 {
			growth += left
		}
	}
	r.Lines = append(r.Lines, Line{"disk", "o que as cotas ainda podem crescer", growth},
		Line{"disk", "reserva final", p.DiskReserve})
	r.Need.Disk = p.ImagesBytes + growth + p.DiskReserve

	mem := h.MemAvailable
	if mem <= 0 {
		mem = h.Mem
	}
	r.check(h.CPUs, mem, h.DiskFree)
	return r
}

func (r *Report) check(cpus int, mem, disk int64) {
	if int64(cpus) < int64(r.Need.CPUs) {
		r.short("cpu", int64(cpus), int64(r.Need.CPUs))
	}
	if mem < r.Need.Mem {
		r.short("memory", mem, r.Need.Mem)
	}
	if disk < r.Need.Disk {
		r.short("disk", disk, r.Need.Disk)
	}
	r.OK = len(r.Shortfalls) == 0
}

func (r *Report) short(res string, have, need int64) {
	s := Shortfall{Resource: res, Have: have, Need: need, Missing: need - have}
	what := r.terms(res)
	switch res {
	case "cpu":
		s.Message = fmt.Sprintf("faltam %d núcleo(s) de CPU: tem %d, precisa %d (%s)", s.Missing, have, need, what)
	case "memory":
		s.Message = fmt.Sprintf("faltam %s de memória: tem %s, precisa %s (%s)", Human(s.Missing), Human(have), Human(need), what)
	default:
		s.Message = fmt.Sprintf("faltam %s de disco livre: tem %s, precisa %s (%s)", Human(s.Missing), Human(have), Human(need), what)
	}
	r.Shortfalls = append(r.Shortfalls, s)
}

func (r *Report) terms(res string) string {
	var parts []string
	for _, l := range r.Lines {
		if l.Resource != res {
			continue
		}
		if res == "cpu" {
			parts = append(parts, fmt.Sprintf("%s %d", l.What, l.Amount))
		} else {
			parts = append(parts, fmt.Sprintf("%s %s", l.What, Human(l.Amount)))
		}
	}
	return strings.Join(parts, " + ")
}

// Human writes bytes as MiB or GiB with a decimal comma, rounded up so a
// shortfall is never shown smaller than it is.
func Human(b int64) string {
	if b < 0 {
		return "-" + Human(-b)
	}
	if b < 1<<30 {
		return fmt.Sprintf("%d MiB", int64(math.Ceil(float64(b)/float64(MiB))))
	}
	g := math.Ceil(float64(b)/float64(1<<30)*100) / 100
	s := strconv.FormatFloat(g, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return strings.Replace(s, ".", ",", 1) + " GiB"
}
