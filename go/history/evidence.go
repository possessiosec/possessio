// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
)

// PackageFormat é o formato do pacote de evidência (§5).
const PackageFormat = "possessio-history-evidence/1"

// Trigger diz o que congelou o pacote.
type Trigger struct {
	Kind   string `json:"kind"`
	At     string `json:"at"`
	Reason string `json:"reason"`
	By     string `json:"by"`
}

// Package é o pacote de evidência congelado (BK-DH13).
type Package struct {
	Format    string   `json:"format"`
	ID        string   `json:"id"`
	Created   string   `json:"created"`
	Trigger   Trigger  `json:"trigger"`
	Subject   string   `json:"subject"`
	Session   string   `json:"session"`
	HoldUntil string   `json:"hold_until"`
	Key       string   `json:"key"`
	Lines     []string `json:"lines"`
	Sig       string   `json:"sig"`
}

// Message é o que a assinatura cobre: os campos unidos por quebra de linha e depois cada linha.
func (p *Package) Message() []byte {
	parts := []string{p.Format, p.ID, p.Created, p.Trigger.Kind, p.Trigger.At, p.Trigger.Reason, p.Trigger.By, p.Subject, p.Session,
		p.HoldUntil, p.Key}
	return []byte(strings.Join(append(parts, p.Lines...), "\n"))
}

// PackageContext é o contexto da assinatura composta dos pacotes de evidência (S-0057).
const PackageContext = "possessio-history-package/1"

// Sign assina o pacote com a chave configurada (composta, ou Ed25519 legada até a rotação).
func (p *Package) Sign(kid string, k pqc.Signer) error {
	p.Key = kid
	sig, err := k.Sign(p.Message(), PackageContext)
	if err != nil {
		return err
	}
	p.Sig = base64.RawURLEncoding.EncodeToString(sig)
	return nil
}

// Digest é o SHA-256 da mensagem assinada, em hex: vai para a linha history.freeze e para o SIEM.
func (p *Package) Digest() string {
	s := sha256.Sum256(p.Message())
	return hex.EncodeToString(s[:])
}

// Marshal devolve o JSON do pacote, sem escapar HTML (as linhas saem como estão).
func (p *Package) Marshal() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// MaxPackageBytes é o maior pacote lido.
const MaxPackageBytes = 64 << 20

// ParsePackage lê um pacote com o parser estrito; campo desconhecido ou de tipo errado é recusado.
func ParsePackage(b []byte) (*Package, error) {
	if len(b) > MaxPackageBytes {
		return nil, errors.New("history: package too large")
	}
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return nil, errors.New("history: package is not strict JSON")
	}
	allowed := map[string]bool{"format": true, "id": true, "created": true, "trigger": true, "subject": true, "session": true,
		"hold_until": true, "key": true, "lines": true, "sig": true}
	for k := range m {
		if !allowed[k] {
			return nil, errors.New("history: unknown package field " + k)
		}
	}
	p := &Package{}
	s := func(o map[string]any, k string, dst *string) bool {
		v, ok := o[k].(string)
		*dst = v
		return ok
	}
	tr, _ := m["trigger"].(map[string]any)
	ok := s(m, "format", &p.Format) && s(m, "id", &p.ID) && s(m, "created", &p.Created) && tr != nil &&
		s(tr, "kind", &p.Trigger.Kind) && s(tr, "at", &p.Trigger.At) && s(tr, "reason", &p.Trigger.Reason) && s(tr, "by", &p.Trigger.By) &&
		s(m, "subject", &p.Subject) && s(m, "session", &p.Session) && s(m, "hold_until", &p.HoldUntil) && s(m, "key", &p.Key) && s(m, "sig", &p.Sig)
	lines, okL := m["lines"].([]any)
	if !ok || !okL || len(tr) != 4 {
		return nil, errors.New("history: package fields missing or of the wrong type")
	}
	p.Lines = make([]string, 0, len(lines))
	for _, x := range lines {
		l, ok := x.(string)
		if !ok {
			return nil, errors.New("history: package line is not a string")
		}
		p.Lines = append(p.Lines, l)
	}
	return p, nil
}

// SplitLine separa uma linha da cadeia em corpo (até o prev, inclusive), prev e hash. ok é falso fora do formato.
func SplitLine(ln string) (body, prev, hash string, ok bool) {
	k := strings.LastIndex(ln, `,"hash":"`)
	if k < 0 || !strings.HasSuffix(ln, `"}`) || k+len(`,"hash":"`) > len(ln)-2 {
		return "", "", "", false
	}
	body, hash = ln[:k], ln[k+len(`,"hash":"`):len(ln)-2]
	j := strings.LastIndex(body, `,"prev":"`)
	if j < 0 || !strings.HasSuffix(body, `"`) || j+len(`,"prev":"`) > len(body)-1 {
		return "", "", "", false
	}
	prev = body[j+len(`,"prev":"`) : len(body)-1]
	if strings.ContainsAny(prev, `"\`) || strings.ContainsAny(hash, `"\`) {
		return "", "", "", false
	}
	return body, prev, hash, true
}

// VerifyPackage confere um pacote (BK-DH14). Devolve "ok" ou o primeiro motivo de falha.
// O tipo da chave decide o algoritmo (BK-PQ03): uma chave composta nunca confere assinatura só Ed25519.
func VerifyPackage(p *Package, keys audit.Keys) string {
	if p.Format != PackageFormat {
		return "format"
	}
	pub, known := keys[p.Key]
	if !known || pub == nil {
		return "unknown_key"
	}
	sig, err := base64.RawURLEncoding.DecodeString(p.Sig)
	if err != nil || !pqc.VerifyKey(pub, p.Message(), PackageContext, sig) {
		return "signature"
	}
	if len(p.Lines) == 0 {
		return "empty"
	}
	var lastSeq int64
	var lastHash string
	for i, ln := range p.Lines {
		body, prev, h, ok := SplitLine(ln)
		if !ok || audit.Hash(prev, body) != h {
			return "line_hash"
		}
		m, err := jsonstrict.ParseObject(ln)
		if err != nil {
			return "line_json"
		}
		if m["type"] != "history.request" {
			return "line_type"
		}
		seq, ok := m["seq"].(int64)
		if !ok || (i > 0 && seq <= lastSeq) {
			return "order"
		}
		in := false
		for _, k := range []string{"dev", "cert", "dkey", "ip"} {
			in = in || (m[k] == p.Subject && p.Subject != "")
		}
		if !in {
			return "subject"
		}
		if sp, _ := m["sprev"].(string); i > 0 && sp != lastHash {
			return "subject_chain"
		}
		lastSeq, lastHash = seq, h
	}
	return "ok"
}

// VerifyAgainstTrail confere que cada linha do pacote está na trilha (cadeia e checkpoints conferidos antes).
func VerifyAgainstTrail(p *Package, trailDir string, keys audit.Keys) string {
	lines, rep, err := ReadTrail(trailDir, keys)
	if err != nil {
		return "trail_unreadable"
	}
	if rep.BrokenAt != 0 {
		return "trail_broken"
	}
	set := make(map[string]bool, len(lines))
	for _, l := range lines {
		set[l] = true
	}
	for _, l := range p.Lines {
		if !set[l] {
			return "not_in_trail"
		}
	}
	return "ok"
}

// TrailID é o id da trilha da história.
const TrailID = "history"

// ReadTrail lê todos os segmentos da trilha em ordem, confere cadeia e checkpoints (audit.VerifyFiles) e, com a âncora
// ao lado da pasta, que o fim não foi cortado (BK-DH23).
func ReadTrail(dir string, keys audit.Keys) ([]string, audit.Report, error) {
	anchor, anchored, aerr := readAnchor(dir) // antes da trilha: com o serviço escrevendo, ela só pode estar atrás
	paths, err := filepath.Glob(filepath.Join(dir, TrailID+"-*.log"))
	if err != nil {
		return nil, audit.Report{}, err
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return nil, audit.Report{}, errors.New("history: empty trail")
	}
	rep := audit.VerifyFilesPQ(audit.Genesis(TrailID), paths, keys, false)
	var out []string
	for _, p := range paths {
		b, err := os.ReadFile(filepath.Clean(p)) // segmento da trilha, achado pelo glob no diretório dela
		if err != nil {
			return nil, rep, err
		}
		for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
			if l != "" {
				out = append(out, l)
			}
		}
	}
	if anchored && rep.BrokenAt == 0 {
		if k, known := keys[anchor.Key]; aerr != nil || !known || !anchor.VerifyKey(k) {
			rep.BrokenAt, rep.Err = len(out)+1, errAnchor
		}
		checkTail(&rep, out, anchor)
	}
	return out, rep, nil
}

// ---------------------------------------------------------------- retenções (BK-DH15)

var holdIDRe = regexp.MustCompile(`^ev-[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9_-]{8,32}$`)

// Holds é o diretório dos pacotes congelados: 0700, um arquivo 0600 por pacote. O expurgo de 24 horas nunca
// passa aqui; Purge só remove pacote vencido.
type Holds struct{ dir string }

// OpenHolds abre ou cria o diretório.
func OpenHolds(dir string) (*Holds, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Holds{dir: filepath.Clean(dir)}, nil
}

// Put grava o pacote.
func (h *Holds) Put(p *Package) error {
	if !holdIDRe.MatchString(p.ID) {
		return errors.New("history: bad package id")
	}
	b, err := p.Marshal()
	if err != nil {
		return err
	}
	return writePrivate(filepath.Join(h.dir, p.ID+".json"), b)
}

// HoldInfo é o resumo de um pacote.
type HoldInfo struct {
	ID        string `json:"id"`
	Created   string `json:"created"`
	Trigger   string `json:"trigger"`
	By        string `json:"by"`
	Subject   string `json:"subject"`
	Session   string `json:"session"`
	HoldUntil string `json:"hold_until"`
	Lines     int    `json:"lines"`
}

func (h *Holds) ids() ([]string, error) {
	ents, err := os.ReadDir(h.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if ok && e.Type().IsRegular() && holdIDRe.MatchString(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Get lê um pacote pelo id.
func (h *Holds) Get(id string) (*Package, error) {
	if !holdIDRe.MatchString(id) {
		return nil, errors.New("history: bad package id")
	}
	ids, err := h.ids()
	if err != nil {
		return nil, err
	}
	for _, x := range ids { // pelo nome listado no diretório, nunca por caminho montado da entrada
		if x == id {
			b, err := ReadFileAt(filepath.Join(h.dir, x+".json")) // nome achado na listagem do diretório dos pacotes
			if err != nil {
				return nil, err
			}
			return ParsePackage(b)
		}
	}
	return nil, os.ErrNotExist
}

// holdCache guarda o resumo de cada pacote já lido: pacote não muda depois de gravado, e reler todos a cada minuto (o
// expurgo) ou a cada tela aberta custaria a leitura de até max_hold_bytes. Tamanho ou data diferente relê.
var holdCache = struct {
	sync.Mutex
	m map[string]cachedHold
}{m: map[string]cachedHold{}}

type cachedHold struct {
	size int64
	mod  time.Time
	info HoldInfo
}

// info devolve o resumo de um pacote listado em ids.
func (h *Holds) info(id string) (HoldInfo, error) {
	path := filepath.Join(h.dir, id+".json")
	st, err := StatAt(path)
	if err != nil {
		return HoldInfo{}, err
	}
	holdCache.Lock()
	c, ok := holdCache.m[path]
	holdCache.Unlock()
	if ok && c.size == st.Size() && c.mod.Equal(st.ModTime()) {
		return c.info, nil
	}
	b, err := ReadFileAt(path) // nome achado na listagem do diretório dos pacotes
	if err != nil {
		return HoldInfo{}, err
	}
	p, err := ParsePackage(b)
	if err != nil {
		return HoldInfo{}, err
	}
	in := HoldInfo{ID: strings.Clone(p.ID), Created: strings.Clone(p.Created), Trigger: strings.Clone(p.Trigger.Kind), By: strings.Clone(p.Trigger.By),
		Subject: strings.Clone(p.Subject), Session: strings.Clone(p.Session), HoldUntil: strings.Clone(p.HoldUntil), Lines: len(p.Lines)}
	holdCache.Lock()
	holdCache.m[path] = cachedHold{size: st.Size(), mod: st.ModTime(), info: in}
	holdCache.Unlock()
	return in, nil
}

// List lista os pacotes.
func (h *Holds) List() ([]HoldInfo, error) { return h.Latest(0) }

// Latest lista os max pacotes mais novos (o id começa pela hora), em ordem; 0 = todos.
func (h *Holds) Latest(max int) ([]HoldInfo, error) {
	ids, err := h.ids()
	if err != nil {
		return nil, err
	}
	if max > 0 && len(ids) > max {
		ids = ids[len(ids)-max:]
	}
	out := make([]HoldInfo, 0, len(ids))
	for _, id := range ids {
		in, err := h.info(id)
		if err != nil {
			continue
		}
		out = append(out, in)
	}
	return out, nil
}

// Bytes é o tamanho do diretório.
func (h *Holds) Bytes() int64 {
	ents, err := os.ReadDir(h.dir)
	if err != nil {
		return 0
	}
	var n int64
	for _, e := range ents {
		if fi, err := e.Info(); err == nil {
			n += fi.Size()
		}
	}
	return n
}

// Purge remove só os pacotes cujo hold_until já passou (BK-DH15). Pacote ilegível fica (e é contado).
func (h *Holds) Purge(now time.Time) (removed []string, unreadable int, err error) {
	ids, err := h.ids()
	if err != nil {
		return nil, 0, err
	}
	for _, id := range ids {
		in, err := h.info(id)
		if err != nil {
			unreadable++
			continue
		}
		until, err := time.Parse(time.RFC3339Nano, in.HoldUntil)
		if err != nil {
			unreadable++
			continue
		}
		if HoldExpired(until, now) {
			path := filepath.Join(h.dir, id+".json")
			if err := os.Remove(path); err != nil {
				return removed, unreadable, err
			}
			holdCache.Lock()
			delete(holdCache.m, path)
			holdCache.Unlock()
			removed = append(removed, id)
		}
	}
	return removed, unreadable, nil
}
