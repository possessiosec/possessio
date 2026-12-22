// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3"
	ctypes "github.com/corazawaf/coraza/v3/types"

	"possessiosec.com/possessio/go/waf/vpatch"
)

// MaxPatchFiles limita quantos pacotes de patch virtual o WAF lê por vez.
const MaxPatchFiles = 32

// ActivePatch é um pacote verificado e o modo do seu canário (BK-EX59).
type ActivePatch struct {
	Pkg  *vpatch.Package
	Mode Mode
}

type patchRef struct {
	id     string
	serial int64
	pkg    *vpatch.Package // o pacote aceito; nil onde só id e serial importam
}

// patchEngine é um motor Coraza à parte só com regras de patch, avaliado depois do CRS (BK-EX55). Por ser outro
// motor, nada do patch alcança as regras, variáveis ou o modo do CRS; e o modo do patch não depende do modo do CRS:
// patch em enforce bloqueia mesmo com o CRS ainda em monitor.
type patchEngine struct {
	mode Mode
	waf  coraza.WAF
}

// patchDirectives é a configuração local (confiável) do motor de patch. A ação padrão faz `block` negar com 403; o
// corpo acima do limite é lido em parte porque quem recusa corpo grande é o motor do CRS (BK-WAF16). As regras 18010
// e 18011 escolhem o processador de corpo como o coraza.conf-recommended faz no motor do CRS; a 18012 preenche
// REQUEST_BODY com qualquer processador (JSON e text/plain incluídos), para regra de patch poder olhar o corpo cru
// (catálogo de 2026, BK-EX60).
func patchDirectives(c Config, mode Mode, rules []string) string {
	engine := "SecRuleEngine DetectionOnly"
	if mode == ModeEnforce {
		engine = "SecRuleEngine On"
	}
	ds := []string{
		engine,
		"SecRequestBodyAccess On",
		"SecRequestBodyLimit " + strconv.Itoa(c.engineLimit()),
		"SecRequestBodyInMemoryLimit " + strconv.Itoa(c.engineLimit()),
		"SecRequestBodyLimitAction ProcessPartial",
		"SecResponseBodyAccess Off",
		"SecAuditEngine Off",
		"SecDebugLogLevel 0",
		`SecDefaultAction "phase:1,log,auditlog,deny,status:403"`,
		`SecDefaultAction "phase:2,log,auditlog,deny,status:403"`,
		`SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:18010,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"`,
		`SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:18011,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"`,
		`SecAction "id:18012,phase:1,pass,nolog,ctl:forceRequestBodyVariable=On"`,
	}
	return strings.Join(append(ds, rules...), "\n")
}

func newPatchEngine(c Config, mode Mode, patches []ActivePatch, log Logger) (*patchEngine, error) {
	var rules []string
	byRule := map[int]patchRef{}
	for _, p := range patches {
		if p.Mode != mode {
			continue
		}
		rules = append(rules, p.Pkg.Rules...)
		for _, id := range p.Pkg.RuleIDs {
			byRule[id] = patchRef{p.Pkg.ID, p.Pkg.Serial, nil}
		}
	}
	if len(rules) == 0 {
		return nil, nil
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(patchDirectives(c, mode, rules)).
		WithErrorCallback(func(m ctypes.MatchedRule) {
			if ref, ok := byRule[m.Rule().ID()]; ok {
				log.Printf("%s", patchLine(ref, mode, m))
			}
		}))
	if err != nil {
		return nil, fmt.Errorf("waf: compile virtual patch rules: %w", err)
	}
	return &patchEngine{mode: mode, waf: w}, nil
}

// patchLine tem prefixo próprio (possessio-vpatch), então o avaliador de prontidão do CRS não a conta (BK-WAF31);
// os campos seguem o redacted do CRS, sem valores do pedido (BK-WAF22).
func patchLine(ref patchRef, mode Mode, m ctypes.MatchedRule) string {
	return fmt.Sprintf("possessio-vpatch id=%q serial=%d mode=%s %s", ref.id, ref.serial, mode,
		strings.TrimPrefix(redacted(m), "possessio-waf "))
}

// NewInspectorWithPatches compila o CRS e, em motores à parte, as regras de patch em enforce e em monitor.
func NewInspectorWithPatches(c Config, log Logger, patches []ActivePatch) (*Inspector, error) {
	in, err := NewInspector(c, log)
	if err != nil {
		return nil, err
	}
	for _, mode := range []Mode{ModeEnforce, ModeMonitor} {
		e, err := newPatchEngine(c, mode, patches, log)
		if err != nil {
			return nil, err
		}
		if e != nil {
			in.patches = append(in.patches, e)
		}
	}
	return in, nil
}

// PatchLoader verifica os pacotes a cada tick e guarda o maior serial aceito por id, com o digest do payload
// (anti-rollback e conflito de serial dentro da vida do processo; o estado durável fica no updater, BK-EX58). Não é
// seguro para uso concorrente.
type PatchLoader struct {
	keys    vpatch.Keys
	log     Logger
	high    map[string]vpatch.Last
	current map[string]patchRef // por arquivo, o que foi carregado no tick anterior
}

func NewPatchLoader(keys vpatch.Keys, log Logger) *PatchLoader {
	return &PatchLoader{keys: keys, log: log, high: map[string]vpatch.Last{}, current: map[string]patchRef{}}
}

// Load verifica cada arquivo (nome → bytes) e devolve os patches ativos, em ordem de id. O modo vem do arquivo de
// modos do próprio servidor (id → monitor|enforce); sem entrada, monitor. Recusa e descarga são logadas.
func (l *PatchLoader) Load(files map[string][]byte, modes map[string]Mode, now time.Time) []ActivePatch {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > MaxPatchFiles {
		for _, n := range names[MaxPatchFiles:] {
			l.log.Printf("possessio-waf: vpatch file=%q refused reason=%s", safeFile(n), "vpatch.TOO_MANY_FILES")
		}
		names = names[:MaxPatchFiles]
	}
	byID := map[string]ActivePatch{}
	fileOf := map[string]string{}
	next := map[string]patchRef{}
	unload := func(n string, reason vpatch.Reason) {
		if prev, ok := l.current[n]; ok {
			l.log.Printf("possessio-waf: vpatch id=%q serial=%d unloaded reason=%s", prev.id, prev.serial, reason)
		}
	}
	for _, n := range names {
		p, err := vpatch.Verify(files[n], l.keys, now, func(id string) vpatch.Last { return l.high[id] })
		if err != nil {
			reason := vpatch.ReasonOf(err)
			l.log.Printf("possessio-waf: vpatch file=%q refused reason=%s", safeFile(n), reason)
			prev, kept := l.current[n]
			keep := reason == vpatch.SerialConflict && kept && now.Before(prev.pkg.ExpiresAt)
			if reason == vpatch.SerialConflict {
				// Mesmo serial, outro conteúdo: chave de patch usada fora da publicação, ou pipeline que não subiu o
				// serial. O pacote aceito antes continua em vigor (neste arquivo, ou no arquivo de onde veio), e o
				// alarme pede que alguém olhe.
				l.log.Printf("possessio-waf: ALARM vpatch file=%q reason=%s same serial, different content; file kept its accepted package=%t", safeFile(n), reason, keep)
			}
			if !keep {
				unload(n, reason)
				continue
			}
			p = prev.pkg
		}
		if old, ok := byID[p.ID]; ok && old.Pkg.Serial >= p.Serial {
			l.log.Printf("possessio-waf: vpatch file=%q refused reason=%s", safeFile(n), vpatch.Rollback)
			continue
		}
		mode := ModeMonitor
		if m, ok := modes[p.ID]; ok && m == ModeEnforce {
			mode = ModeEnforce
		}
		byID[p.ID] = ActivePatch{Pkg: p, Mode: mode}
		fileOf[p.ID] = n
	}
	// Ids de regra repetidos entre patches: o primeiro em ordem de id fica, o outro é recusado.
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	owner := map[int]string{}
	var out []ActivePatch
	for _, id := range ids {
		p := byID[id]
		clash := false
		for _, r := range p.Pkg.RuleIDs {
			if _, ok := owner[r]; ok {
				clash = true
			}
		}
		n := fileOf[id]
		if clash {
			l.log.Printf("possessio-waf: vpatch file=%q refused reason=%s", safeFile(n), vpatch.DuplicateID)
			unload(n, vpatch.DuplicateID)
			continue
		}
		// Compila sozinho antes de juntar, para que um pacote que o Coraza não aceita não derrube os outros.
		if _, err := newPatchEngine(Default(p.Mode), p.Mode, []ActivePatch{p}, l.log); err != nil {
			l.log.Printf("possessio-waf: vpatch file=%q refused reason=%s", safeFile(n), "vpatch.COMPILE")
			unload(n, "vpatch.COMPILE")
			continue
		}
		for _, r := range p.Pkg.RuleIDs {
			owner[r] = id
		}
		if p.Pkg.Serial > l.high[id].Serial {
			l.high[id] = vpatch.Last{Serial: p.Pkg.Serial, Digest: p.Pkg.Digest}
		}
		ref := patchRef{p.Pkg.ID, p.Pkg.Serial, p.Pkg}
		if prev, ok := l.current[n]; !ok || prev.id != ref.id || prev.serial != ref.serial {
			l.log.Printf("possessio-waf: vpatch id=%q serial=%d loaded mode=%s rules=%d", ref.id, ref.serial, p.Mode, len(p.Pkg.RuleIDs))
		}
		next[n] = ref
		out = append(out, p)
	}
	for n, prev := range l.current {
		if _, still := next[n]; !still {
			if _, present := files[n]; !present {
				l.log.Printf("possessio-waf: vpatch id=%q serial=%d unloaded reason=%s", prev.id, prev.serial, "vpatch.REMOVED")
			}
		}
	}
	l.current = next
	return out
}

// Fingerprint identifica o conjunto (id, serial, modo) para decidir se o inspetor precisa ser recompilado.
func Fingerprint(ps []ActivePatch) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = fmt.Sprintf("%s#%d:%s", p.Pkg.ID, p.Pkg.Serial, p.Mode)
	}
	return strings.Join(parts, ",")
}

func safeFile(n string) string {
	n = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, n)
	if len(n) > 128 {
		n = n[:128]
	}
	return n
}
