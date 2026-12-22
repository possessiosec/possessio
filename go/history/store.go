// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Config é a configuração do armazenamento. Zeros viram os padrões do §4 e §5.
type Config struct {
	Dir               string // trilha em Dir/trail, pacotes em Dir/holds, pedidos em Dir/requests, acessos em Dir/access
	Keyring           *Keyring
	SignKID           string
	SignKey           pqc.Signer    // composta (S-0057) ou Ed25519 legada até a rotação
	Retention         time.Duration // padrão e máximo 24 h
	Idle              time.Duration // padrão 30 min, de 5 a 240 min
	Join              time.Duration // padrão 10 s, no máximo 60 s
	HoldDays          int           // padrão 90, de 1 a 3650
	MaxMemory         int           // padrão 500000
	MaxPending        int           // padrão 10000
	MaxDisk           int64         // padrão 1 GiB
	MaxHoldBytes      int64         // padrão 1 GiB
	Dedup             time.Duration // padrão 10 min
	MaxFreezesPerHour int           // padrão 60
	EgressWindow      time.Duration // padrão 2 min, no máximo 10 min: janela antes de um bloqueio de saída do sensor
	Events            *Events       // nil = sem eventos para o SIEM
	Clock             func() time.Time
}

func (c *Config) defaults() error {
	if c.Keyring == nil || c.SignKey == nil || !kidRe.MatchString(c.SignKID) || c.Dir == "" {
		return errors.New("history: dir, keyring and signing key are required")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&c.Retention, RetentionMax)
	def(&c.Idle, 30*time.Minute)
	def(&c.Join, 10*time.Second)
	def(&c.Dedup, 10*time.Minute)
	if c.Retention < time.Hour || c.Retention > RetentionMax {
		return errors.New("history: retention must be between 1 and 24 hours")
	}
	if c.Idle < 5*time.Minute || c.Idle > 240*time.Minute {
		return errors.New("history: idle must be between 5 and 240 minutes")
	}
	if c.Join <= 0 || c.Join > time.Minute {
		return errors.New("history: join window must be at most 60 seconds")
	}
	if c.HoldDays == 0 {
		c.HoldDays = 90
	}
	if c.HoldDays < 1 || c.HoldDays > 3650 {
		return errors.New("history: hold days must be between 1 and 3650")
	}
	if c.MaxMemory <= 0 {
		c.MaxMemory = 500000
	}
	if c.MaxPending <= 0 {
		c.MaxPending = 10000
	}
	if c.MaxDisk <= 0 {
		c.MaxDisk = 1 << 30
	}
	if c.MaxHoldBytes <= 0 {
		c.MaxHoldBytes = 1 << 30
	}
	if c.MaxFreezesPerHour <= 0 {
		c.MaxFreezesPerHour = 60
	}
	def(&c.EgressWindow, 2*time.Minute)
	if c.EgressWindow < 0 || c.EgressWindow > 10*time.Minute {
		return errors.New("history: egress window must be at most 10 minutes")
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return nil
}

type memLine struct {
	e    Entry
	text string
}

type subjState struct {
	lastAt   time.Time
	lastHash string
	ses      string
}

type pending struct {
	rid      string
	first    time.Time
	dec      *Decision
	feed     *Feed
	rules    map[string]bool
	wafMode  string
	wafBlock bool
	acc      *Access
	divert   bool
	egress   time.Time // último bloqueio de saída do sensor enquanto a junção estava aberta
}

// Counters são as contagens que saem como history.capacity.
type Counters struct {
	MemoryDropped, PendingDropped, Orphans, Refused, StoppedDropped, ChainBreaks, FreezesCapped, BadRequests int
	SourceLinesLost, LatencyCapped, FieldsBlanked                                                            int
	SourceRefused                                                                                            int // linhas de fonte recusadas na leitura
}

// Store é a linha do tempo: a trilha no disco e as entradas das últimas 24 horas na memória.
type Store struct {
	mu        sync.Mutex
	cfg       Config
	trail     *audit.Trail
	access    *audit.Trail
	holds     *Holds
	mem       []memLine
	subj      map[string]*subjState
	pend      map[string]*pending
	order     []string
	frozen    map[string]time.Time // sujeito|sessão|tipo -> último congelamento
	freezes   []time.Time
	count     Counters
	reported  Counters
	stopped   bool
	lastPurge time.Time
	egress    []egressSpan          // bloqueios de saída recentes, para linhas de pedido que chegam atrasadas
	recent    map[string]recentJoin // junções gravadas há pouco, para gatilhos (WAF, desvio) que chegam depois
	srcRef    map[string]int        // linhas recusadas por fonte desde o último relato
	recentIDs []string
}

type egressSpan struct {
	from, to, at, seen time.Time
}

type recentJoin struct {
	subj, ses string
	at, seen  time.Time
}

// lateWindow é quanto tempo um gatilho atrasado ainda encontra o pedido (e um pedido atrasado, o bloqueio).
const lateWindow = 10 * time.Minute

// Open abre ou continua a trilha e reconstrói a memória a partir dela.
func Open(cfg Config) (*Store, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	for _, d := range []string{cfg.Dir, filepath.Join(cfg.Dir, "requests")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	signer := audit.NewKeySigner(cfg.SignKID, cfg.SignKey)
	ev := cfg.Events
	trailDir := filepath.Join(cfg.Dir, "trail")
	_, anchored, _ := readAnchor(trailDir) // ilegível é acusado pelo rebuild
	old, _ := filepath.Glob(filepath.Join(trailDir, TrailID+"-*.log"))
	verified := false // a âncora só anda com a trilha conferida: fechar depois de recusar também assina, e encobriria o corte
	tr, err := audit.Open(trailDir, audit.Options{ID: TrailID, Signer: signer, CheckpointEvery: 1000,
		CheckpointInterval: time.Minute, MaxSegmentBytes: 8 << 20, MaxSegmentAge: SegmentMaxAge, Clock: cfg.Clock,
		OnCheckpoint: func(c audit.Checkpoint) {
			if !verified {
				return
			}
			if err := writeAnchor(trailDir, c); err != nil {
				ev.Emit("history.capacity", map[string]any{"what": "anchor_write_failed", "count": int64(1)})
			}
			if c.AtSeq > math.MaxInt64 {
				return
			}
			ev.Emit("history.checkpoint", map[string]any{"at_seq": int64(c.AtSeq), "at_hash": c.AtHash, "key": c.Key,
				"sig": base64.RawURLEncoding.EncodeToString(c.Sig)})
		}})
	if err != nil {
		return nil, err
	}
	acc, err := audit.Open(filepath.Join(cfg.Dir, "access"), audit.Options{ID: "history-access", Signer: signer, CheckpointEvery: 100,
		CheckpointInterval: time.Minute, MaxSegmentBytes: 8 << 20, Clock: cfg.Clock})
	if err != nil {
		_ = tr.Close() // o erro que importa é o da trilha de acesso
		return nil, err
	}
	holds, err := OpenHolds(filepath.Join(cfg.Dir, "holds"))
	if err != nil {
		_ = tr.Close()  // o erro que importa é o dos pacotes
		_ = acc.Close() // idem
		return nil, err
	}
	s := &Store{cfg: cfg, trail: tr, access: acc, holds: holds, subj: map[string]*subjState{}, pend: map[string]*pending{}, recent: map[string]recentJoin{}, srcRef: map[string]int{},
		frozen: map[string]time.Time{}, lastPurge: cfg.Clock()}
	err = s.rebuild()
	if err == nil {
		verified = true
		err = s.start(anchored, len(old) > 0)
	}
	if err != nil {
		_ = tr.Close()  // o erro que importa é o da reconstrução
		_ = acc.Close() // idem
		return nil, err
	}
	return s, nil
}

// start grava a linha de subida e assina já: a âncora e o SIEM têm um checkpoint desde a primeira subida, que também
// cobre o que uma queda deixou sem assinatura (BK-DH23). Trilha que existia sem âncora (de antes dela, ou apagada) é
// avisada uma vez.
func (s *Store) start(anchored, existed bool) error {
	state := "present"
	if !anchored {
		state = "new"
		if existed {
			state = "missing"
			s.cfg.Events.Emit("history.capacity", map[string]any{"what": "anchor_missing", "count": int64(1)})
		}
	}
	if _, err := s.trail.AppendLine("history.start", []audit.Field{{K: "anchor", V: state}}); err != nil {
		return err
	}
	return s.trail.Checkpoint()
}

// rebuild relê a trilha (já conferida pelo audit.Open no segmento atual) e refaz a memória e o estado por sujeito.
func (s *Store) rebuild() error {
	dir, keys := filepath.Join(s.cfg.Dir, "trail"), audit.Keys{s.cfg.SignKID: s.cfg.SignKey.Key()}
	lines, rep, err := ReadTrail(dir, keys)
	if err != nil {
		return err
	}
	if rep.BrokenAt != 0 && rep.Err != ErrTail && rep.Err != errAnchor && s.recordOldGap(lines, keys) {
		lines, rep, err = ReadTrail(dir, keys)
		if err != nil {
			return err
		}
	}
	if rep.BrokenAt != 0 {
		s.cfg.Events.Emit("history.source_chain_broken", map[string]any{"source": "history_trail", "line": int64(rep.BrokenAt)})
		return errors.New("history: trail does not verify: " + rep.Err)
	}
	now := s.cfg.Clock()
	for i, l := range lines {
		e, err := EntryFromLine(l)
		if err != nil {
			lines[i] = ""
			continue // linha de outro tipo (segmento, checkpoint, retenção, congelamento)
		}
		st := s.subj[e.Subject()]
		if st == nil {
			st = &subjState{}
			s.subj[e.Subject()] = st
		}
		st.lastHash, st.ses = e.Hash, e.Ses
		if e.At.After(st.lastAt) {
			st.lastAt = e.At
		}
		if !Expired(e.At, now, s.cfg.Retention) {
			s.mem = append(s.mem, memLine{e: e, text: strings.Clone(l)}) // cópia: a linha solta não prende o segmento inteiro
			if len(s.mem) >= 2*s.cfg.MaxMemory {                         // o teto vale também ao subir (BK-DH09)
				s.count.MemoryDropped += len(s.mem) - s.cfg.MaxMemory
				s.mem = append([]memLine(nil), s.mem[len(s.mem)-s.cfg.MaxMemory:]...)
			}
		}
		lines[i] = ""
	}
	if over := len(s.mem) - s.cfg.MaxMemory; over > 0 {
		s.count.MemoryDropped += over
		s.mem = append([]memLine(nil), s.mem[over:]...)
	}
	return nil
}

// recordOldGap registra, pelo caminho normal da retenção (linha audit.retention coberta por checkpoint assinado), os
// segmentos mais antigos que sumiram do disco sem registro enquanto o serviço estava parado: limpeza do sistema
// (systemd-tmpfiles de instalações anteriores), cópia restaurada sem o começo. Só quando todo o resto da trilha confere
// e o segmento mais antigo que ficou abriu antes da retenção: tudo o que sumiu é mais velho que ela e já teria saído pelo
// expurgo. Um começo removido ainda dentro da retenção, ou um buraco no meio, continua recusando a subida (ST-155).
func (s *Store) recordOldGap(lines []string, keys audit.Keys) bool {
	if len(lines) == 0 {
		return false
	}
	first, err := jsonstrict.ParseObject(lines[0])
	if err != nil {
		return false
	}
	start, _ := first["prev"].(string)
	seq, ok := first["seq"].(int64)
	ts, _ := first["ts"].(string)
	at, terr := time.Parse(time.RFC3339Nano, ts)
	if start == "" || start == audit.Genesis(TrailID) || !ok || seq < 2 || terr != nil || at.After(s.cfg.Clock().Add(-s.cfg.Retention)) {
		return false
	}
	if audit.VerifyLinesPQ(start, lines, keys, false).BrokenAt != 0 {
		return false
	}
	if _, err := s.trail.AppendLine("audit.retention", []audit.Field{{K: "removed", V: "unrecorded"},
		{K: "through_seq", V: seq - 1}, {K: "through_hash", V: start}, {K: "cause", V: "unrecorded"}}); err != nil {
		return false
	}
	if s.trail.Checkpoint() != nil {
		return false
	}
	s.cfg.Events.Emit("history.capacity", map[string]any{"what": "unrecorded_removal", "count": int64(1)})
	return true
}

// EntryFromLine lê uma linha history.request da trilha.
func EntryFromLine(line string) (Entry, error) {
	_, _, h, ok := SplitLine(line)
	if !ok {
		return Entry{}, ErrLine
	}
	m, err := jsonstrict.ParseObject(line)
	if err != nil || m["type"] != "history.request" {
		return Entry{}, ErrLine
	}
	// A lista fechada de campos vale também na leitura: tipo errado ou campo desconhecido recusa a linha, em vez
	// de virar valor padrão calado (BK-DH01, BK-DH02). O envelope da trilha (v, seq, ts, type, prev, hash) fica fora.
	fields := make(map[string]any, len(m))
	for k, v := range m {
		switch k {
		case "v", "seq", "ts", "type", "prev", "hash":
		default:
			fields[k] = v
		}
	}
	if ValidateFields(fields) != nil {
		return Entry{}, ErrLine
	}
	at, err := time.Parse(time.RFC3339Nano, sv(m, "at"))
	if err != nil || at.IsZero() {
		return Entry{}, ErrLine
	}
	seq, ok := iv(m, "seq")
	if !ok || seq < 1 {
		return Entry{}, ErrLine
	}
	e := Entry{At: at, Seq: uint64(seq), LatencyMS: -1, Hash: h}
	e.Method, e.Route, e.Path, e.Decision, e.Reason, e.Mode = sv(m, "method"), sv(m, "route"), sv(m, "path"), sv(m, "decision"), sv(m, "reason"), sv(m, "mode")
	e.FlowLevel, e.FlowReason, e.WAFRules, e.WAFMode = sv(m, "flow_level"), sv(m, "flow_reason"), sv(m, "waf_rules"), sv(m, "waf_mode")
	e.ReqSize, e.RespSize = sv(m, "req_size"), sv(m, "resp_size")
	e.Dev, e.Cert, e.DKey, e.Acct, e.IP, e.Ses = sv(m, "dev"), sv(m, "cert"), sv(m, "dkey"), sv(m, "acct"), sv(m, "ip"), sv(m, "ses")
	e.DLHash, e.SPrev = sv(m, "dl_hash"), sv(m, "sprev")
	// Só a ausência preserva o valor padrão. Campo presente fora do contrato recusa a linha.
	if v, present := m["status"]; present {
		n, ok := v.(int64)
		if !ok || n < 100 || n > 599 {
			return Entry{}, ErrLine
		}
		e.Status = int(n)
	}
	if v, present := m["latency_ms"]; present {
		n, ok := v.(int64)
		if !ok || n < 0 || n > 600_000 {
			return Entry{}, ErrLine
		}
		e.LatencyMS = int(n)
	}
	if v, present := m["dl_seq"]; present {
		n, ok := v.(int64)
		if !ok || n < 1 {
			return Entry{}, ErrLine
		}
		e.DLSeq = n
	}
	if b, ok := m["waf_block"].(bool); ok {
		e.WAFSeen, e.WAFBlock = true, b
	}
	e.Divert, _ = m["divert"].(bool)
	if e.Subject() == "" {
		return Entry{}, ErrLine
	}
	return e, nil
}

// ---------------------------------------------------------------- junção (§2, BK-DH10)

func (s *Store) pendingFor(rid string, now time.Time) *pending {
	if p := s.pend[rid]; p != nil {
		return p
	}
	if len(s.pend) >= s.cfg.MaxPending {
		// a junção mais antiga sai agora com o que tem, para a nova caber
		for len(s.order) > 0 && len(s.pend) >= s.cfg.MaxPending {
			old := s.order[0]
			s.order = s.order[1:]
			if p := s.pend[old]; p != nil {
				delete(s.pend, old)
				s.count.PendingDropped++
				s.emitLocked(p, now)
			}
		}
	}
	p := &pending{rid: rid, first: now, rules: map[string]bool{}}
	s.pend[rid] = p
	s.order = append(s.order, rid)
	return p
}

// LinesLost conta o aviso do gate de linhas perdidas antes desta, também numa linha que a leitura recusou.
func (s *Store) LinesLost(n, line int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.linesLostLocked(n, line)
}

func (s *Store) linesLostLocked(n, line int64) {
	switch {
	case n < 0:
		// aviso ilegível: houve perda, de tamanho desconhecido; conta pelo menos uma
		s.count.SourceLinesLost++
		s.cfg.Events.Emit("history.source_lines_lost", map[string]any{"source": "decision_log", "line": line, "lost": "unknown"})
	case n > 0:
		// o gate avisa que perdeu linhas antes desta: a história tem um buraco, e isso vai ao SIEM
		s.count.SourceLinesLost += int(n)
		s.cfg.Events.Emit("history.source_lines_lost", map[string]any{"source": "decision_log", "line": line, "lost": n})
	}
}

// ChainBroken conta uma quebra da cadeia numa linha que a leitura recusou: a recusa não esconde a quebra.
func (s *Store) ChainBroken(line int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chainBrokenLocked(line)
}

func (s *Store) chainBrokenLocked(line int64) {
	s.count.ChainBreaks++
	s.cfg.Events.Emit("history.source_chain_broken", map[string]any{"source": "decision_log", "line": line})
}

// AddDecision junta uma linha do log de decisão. Uma quebra da cadeia vai ao SIEM (BK-DH06).
func (s *Store) AddDecision(d Decision, broken bool, line int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if broken {
		s.chainBrokenLocked(line)
	}
	s.linesLostLocked(d.DroppedBefore, line)
	s.count.FieldsBlanked += d.Blanked
	if d.Event || !ridRe.MatchString(d.RID) {
		return
	}
	dd := d
	s.pendingFor(d.RID, s.cfg.Clock()).dec = &dd
}

// AddFeed junta o caminho normalizado do gate.
func (s *Store) AddFeed(f Feed) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ff := f
	s.pendingFor(f.RID, s.cfg.Clock()).feed = &ff
}

// AddWAF junta um casamento de regra do WAF (tx = rid).
//
// Devolve falso quando a linha não pôde entrar inteira (id, regra ou modo ilegível, ou regras além do limite), para
// quem lê contar a recusa: nada some calado.
func (s *Store) AddWAF(rid, rule, mode string, blocking bool) bool {
	if !ridRe.MatchString(rid) || !rulesRe.MatchString(rule) || strings.Contains(rule, ",") || mode != "" && !wafModes[mode] {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pend[rid] == nil {
		if j, ok := s.recent[rid]; ok {
			// casamento que chegou depois de a junção fechar: o pedido já está gravado; bloqueio (modo desconhecido
			// conta como bloqueando) ainda congela
			if blocking && mode != "monitor" {
				s.lateFreezeLocked(j, "waf_block", "waf.INTERRUPTED")
			}
			s.count.Orphans++ // a regra não entra na entrada já gravada: contada
			return true
		}
	}
	p := s.pendingFor(rid, s.cfg.Clock())
	p.wafBlock = p.wafBlock || blocking
	if mode != "" {
		p.wafMode = mode
	}
	if len(p.rules) >= 16 && !p.rules[rule] {
		return false
	}
	p.rules[rule] = true
	return true
}

// AddAccess junta a linha do access log: é o fim do pedido.
func (s *Store) AddAccess(a Access) {
	s.mu.Lock()
	defer s.mu.Unlock()
	aa := a
	s.pendingFor(a.RID, s.cfg.Clock()).acc = &aa
}

// AddDivert junta um desvio para o engano.
func (s *Store) AddDivert(rid string) {
	if !ridRe.MatchString(rid) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if j, ok := s.recent[rid]; ok && s.pend[rid] == nil {
		s.lateFreezeLocked(j, "divert", "deceive.DIVERT")
		return
	}
	s.pendingFor(rid, s.cfg.Clock()).divert = true
}

// lateFreezeLocked congela o sujeito de uma junção já gravada por um gatilho que chegou depois.
func (s *Store) lateFreezeLocked(j recentJoin, kind, reason string) {
	// a sessão do pedido, não a atual: o aparelho pode ter começado outra antes de o gatilho chegar
	if _, err := s.freezeSessionLocked(j.subj, j.ses, kind, reason, "system", j.at); err != nil && !errors.Is(err, errDeduplicated) {
		s.count.FreezesCapped++
	}
}

// rememberLocked guarda a junção gravada por lateWindow, com teto de MaxPending.
func (s *Store) rememberLocked(rid, subj, ses string, at, now time.Time) {
	if rid == "" || subj == "" {
		return
	}
	k := 0
	for _, id := range s.recentIDs {
		if j, ok := s.recent[id]; ok && now.Sub(j.seen) < lateWindow && len(s.recentIDs)-k <= s.cfg.MaxPending {
			break
		}
		delete(s.recent, id)
		k++
	}
	s.recentIDs = s.recentIDs[k:]
	if _, ok := s.recent[rid]; !ok {
		s.recentIDs = append(s.recentIDs, rid)
	}
	s.recent[rid] = recentJoin{subj: subj, ses: ses, at: at, seen: now}
}

// Flush grava as junções completas (decisão e access log) e as que passaram da janela.
func (s *Store) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock()
	keep := s.order[:0]
	for _, rid := range s.order {
		p := s.pend[rid]
		if p == nil {
			continue
		}
		if (p.dec != nil && p.acc != nil) || now.Sub(p.first) >= s.cfg.Join {
			delete(s.pend, rid)
			s.emitLocked(p, now)
			continue
		}
		keep = append(keep, rid)
	}
	s.order = keep
}

// emitLocked transforma uma junção numa entrada e grava.
func (s *Store) emitLocked(p *pending, now time.Time) {
	if p.dec == nil && p.acc == nil && len(p.rules) == 0 {
		s.count.Orphans++ // só feed ou desvio, sem pedido visto: nada a contar
		return
	}
	e := Entry{At: now, LatencyMS: -1}
	k := s.cfg.Keyring
	if d := p.dec; d != nil {
		if !d.At.IsZero() {
			e.At = d.At
		}
		e.Method = keepIf(methodRe, d.Method)
		e.Route = keepIf(routeRe, d.Route)
		e.Status = d.Status
		if decisions[d.Decision] {
			e.Decision = d.Decision
		}
		e.Reason = keepIf(reasonRe, d.Reason)
		e.Mode = keepIf(modeRe, d.Mode)
		if flowLevels[d.FlowLevel] {
			e.FlowLevel = d.FlowLevel
			e.FlowReason = keepIf(reasonRe, d.FlowReason)
		}
		if d.DeviceID != "" {
			e.Dev = k.Pseudonym("device", d.DeviceID)
		}
		if d.X5t != "" {
			e.Cert = k.Pseudonym("cert", d.X5t)
		}
		if d.JKT != "" {
			e.DKey = k.Pseudonym("key", d.JKT)
		}
		if d.SubHash != "" {
			e.Acct = k.Pseudonym("account", d.SubHash)
		}
		if d.Seq > 0 && hashRe.MatchString(d.Hash) {
			e.DLSeq, e.DLHash = d.Seq, d.Hash
		}
	}
	if p.feed != nil {
		path, names := SplitNormalized(p.feed.Path)
		e.Path = NormalizePath(path, append(names, p.feed.Params...))
	}
	if len(p.rules) > 0 {
		rs := make([]string, 0, len(p.rules))
		for r := range p.rules {
			rs = append(rs, r)
		}
		sort.Strings(rs)
		e.WAFRules, e.WAFMode, e.WAFSeen, e.WAFBlock = strings.Join(rs, ","), p.wafMode, true, p.wafBlock
	}
	e.Divert = p.divert
	if a := p.acc; a != nil {
		if a.Code > 0 {
			e.Status = a.Code
		}
		if a.DurationMS >= 0 {
			e.LatencyMS = int(min(a.DurationMS, 600000))
			if a.DurationMS > 600000 {
				s.count.LatencyCapped++ // a entrada guarda o teto; a contagem diz que houve corte
			}
		}
		e.ReqSize, e.RespSize = Band(a.BytesIn), Band(a.BytesOut)
		if ip := canonicalIP(a.Source); ip != "" {
			e.IP = k.Pseudonym("ip", ip)
		}
		if e.Cert == "" && a.PeerCert != "" {
			e.Cert = k.Pseudonym("cert", a.PeerCert)
		}
	}
	s.recordLocked(e) // pedido interrompido antes do gate fica sem método: o access log de referência não o traz
	subj := e.Subject()
	ses := ""
	if st := s.subj[subj]; st != nil {
		ses = st.ses
	}
	s.rememberLocked(p.rid, subj, ses, e.At, now)
	if subj == "" || !mayReach(e.Decision) {
		return
	}
	// bloqueio de saída visto com a junção aberta, ou antes de as linhas do pedido chegarem (atrasadas)
	at := p.egress
	for _, g := range s.egress {
		if !e.At.Before(g.from) && !e.At.After(g.to) {
			at = g.at
		}
	}
	if !at.IsZero() {
		if _, err := s.freezeLocked(subj, "egress_block", "sensor.EGRESS_BLOCKED", "system", at); err != nil &&
			!errors.Is(err, errDeduplicated) {
			s.count.FreezesCapped++
		}
	}
}

func keepIf(re *regexp.Regexp, v string) string {
	if re.MatchString(v) {
		return v
	}
	return ""
}

// recordLocked grava uma entrada: sessão, sprev, validação, trilha, memória e gatilhos.
func (s *Store) recordLocked(e Entry) {
	subj := e.Subject()
	if subj == "" {
		s.count.Orphans++
		return
	}
	if s.stopped {
		s.count.StoppedDropped++ // expurgo falhou: nada entra até ele voltar a funcionar (BK-DH08)
		return
	}
	st := s.subj[subj]
	if st == nil || e.At.Sub(st.lastAt) >= s.cfg.Idle {
		ses := s.cfg.Keyring.Pseudonym("session", subj+"|"+e.At.UTC().Format(TimeLayout))
		if st == nil {
			st = &subjState{}
			s.subj[subj] = st
		}
		st.ses = ses
	}
	e.Ses, e.SPrev = st.ses, st.lastHash
	if err := ValidateFields(e.Map()); err != nil {
		s.count.Refused++ // defesa em profundidade: a montagem acima já deixa de fora o que não confere
		return
	}
	l, err := s.trail.AppendLine("history.request", e.Fields())
	if err != nil {
		s.count.Refused++
		return
	}
	e.Seq, e.Hash = l.Seq, l.Hash
	st.lastHash = l.Hash
	if e.At.After(st.lastAt) {
		st.lastAt = e.At
	}
	s.mem = append(s.mem, memLine{e: e, text: l.Text})
	if over := len(s.mem) - s.cfg.MaxMemory; over > 0 {
		clear(s.mem[:over]) // solta o que saiu; reatribuir a fatia não copia o resto a cada pedido
		s.mem = s.mem[over:]
		s.count.MemoryDropped += over
	}
	for _, kind := range e.Triggers() {
		reason := ""
		switch kind {
		case "flow_high":
			reason = e.FlowReason
		case "waf_block":
			reason = "waf.INTERRUPTED"
		case "divert":
			reason = "deceive.DIVERT"
		}
		if _, err := s.freezeLocked(subj, kind, reason, "system", e.At); err != nil && !errors.Is(err, errDeduplicated) {
			s.count.FreezesCapped++
		}
	}
}

// ---------------------------------------------------------------- congelamento (§5, BK-DH12, BK-DH13)

var errDeduplicated = errors.New("history: frozen recently")

// ErrNoEntries diz que o sujeito não tem entrada na memória.
var ErrNoEntries = errors.New("history: no entries for this subject")

func randomID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Freeze congela a sessão atual do sujeito (manual).
func (s *Store) Freeze(subject, kind, reason, by string) (*Package, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.freezeLocked(subject, kind, reason, by, s.cfg.Clock())
}

func (s *Store) freezeLocked(subj, kind, reason, by string, at time.Time) (*Package, error) {
	return s.freezeSessionLocked(subj, "", kind, reason, by, at)
}

// freezeSessionLocked congela a sessão ses do sujeito ("" = a atual).
func (s *Store) freezeSessionLocked(subj, ses, kind, reason, by string, at time.Time) (*Package, error) {
	now := s.cfg.Clock()
	st := s.subj[subj]
	if st == nil {
		return nil, ErrNoEntries
	}
	if ses == "" {
		ses = st.ses
	}
	key := subj + "|" + ses + "|" + kind
	if last, ok := s.frozen[key]; ok && now.Sub(last) < s.cfg.Dedup {
		return nil, errDeduplicated
	}
	recent := s.freezes[:0]
	for _, t := range s.freezes {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	s.freezes = recent
	if len(s.freezes) >= s.cfg.MaxFreezesPerHour || s.holds.Bytes() >= s.cfg.MaxHoldBytes {
		s.cfg.Events.Emit("history.freeze_capped", map[string]any{"trigger": kind, "count": int64(len(s.freezes))})
		return nil, errors.New("history: freeze ceiling reached")
	}
	var lines []string
	var first, last uint64
	for _, m := range s.mem {
		if m.e.Subject() == subj && m.e.Ses == ses {
			lines = append(lines, m.text)
			if first == 0 {
				first = m.e.Seq
			}
			last = m.e.Seq
		}
	}
	if len(lines) == 0 {
		return nil, ErrNoEntries
	}
	p := &Package{Format: PackageFormat, ID: "ev-" + now.UTC().Format("20060102T150405Z") + "-" + randomID(),
		Created: now.UTC().Format(TimeLayout), Trigger: Trigger{Kind: kind, At: at.UTC().Format(TimeLayout), Reason: reason, By: by},
		Subject: subj, Session: ses, HoldUntil: now.Add(time.Duration(s.cfg.HoldDays) * 24 * time.Hour).UTC().Format(TimeLayout), Lines: lines}
	if err := p.Sign(s.cfg.SignKID, s.cfg.SignKey); err != nil {
		return nil, err
	}
	if err := s.holds.Put(p); err != nil {
		return nil, err
	}
	s.frozen[key] = now
	s.freezes = append(s.freezes, now)
	fields := []audit.Field{{K: "id", V: p.ID}, {K: "trigger", V: kind}, {K: "by", V: by}, {K: "subject", V: subj}, {K: "session", V: ses},
		{K: "lines", V: len(lines)}, {K: "first_seq", V: first}, {K: "last_seq", V: last}, {K: "digest", V: p.Digest()}, {K: "hold_until", V: p.HoldUntil}}
	if _, err := s.trail.Append("history.freeze", fields); err != nil {
		return p, err
	}
	s.cfg.Events.Emit("history.freeze", map[string]any{"id": p.ID, "trigger": kind, "subject": subj, "session": ses,
		"lines": int64(len(lines)), "digest": p.Digest(), "hold_until": p.HoldUntil})
	return p, nil
}

// EgressBlocked é o gatilho egress_block (BK-DH12): o sensor de um servidor legado bloqueou uma saída. O evento não
// diz qual aparelho causou; congela a sessão de cada sujeito cujo pedido pode ter chegado ao backend (allow,
// monitor-allow ou decisão desconhecida: "não sei" não vale como "não chegou")
// na janela antes do bloqueio, do mais recente para o mais antigo, sob os mesmos tetos dos outros gatilhos.
func (s *Store) EgressBlocked(at time.Time, sensor string) {
	s.EgressBlock(EgressBlock{At: at, From: at, To: at, Sensor: sensor, Known: true})
}

// EgressBlock é o gatilho com as horas reais dos bloqueios; sem hora lida, vale a hora da leitura.
func (s *Store) EgressBlock(b EgressBlock) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock()
	if b.At.IsZero() {
		b.At, b.From, b.To = now, now, now
	}
	at, sensor := b.At, b.Sensor
	from, to := b.From.Add(-s.cfg.EgressWindow), b.To.Add(5*time.Second)
	keep := s.egress[:0]
	for _, g := range s.egress {
		if now.Sub(g.seen) < lateWindow {
			keep = append(keep, g)
		}
	}
	s.egress = append(keep, egressSpan{from: from, to: to, at: at, seen: now})
	if len(s.egress) > 256 {
		s.egress = s.egress[len(s.egress)-256:]
	}
	seen := map[string]bool{}
	var subjects []string
	for i := len(s.mem) - 1; i >= 0; i-- {
		e := &s.mem[i].e
		if e.At.Before(from) || e.At.After(to) || !mayReach(e.Decision) || seen[e.Subject()] {
			continue
		}
		seen[e.Subject()] = true
		subjects = append(subjects, e.Subject())
	}
	// Pedidos ainda em andamento (junção aberta, sem access log) também podem ter chegado ao backend: congelam
	// quando a junção fecha e o sujeito é conhecido.
	open := 0
	for _, p := range s.pend {
		if p.first.Before(from) || p.first.After(to) || p.dec != nil && !mayReach(p.dec.Decision) {
			continue
		}
		if at.After(p.egress) {
			p.egress = at
		}
		open++
	}
	frozen := 0
	for _, subj := range subjects {
		if _, err := s.freezeLocked(subj, "egress_block", "sensor.EGRESS_BLOCKED", "system", at); err == nil {
			frozen++
		} else if !errors.Is(err, errDeduplicated) {
			s.count.FreezesCapped++
		}
	}
	_, _ = s.trail.Append("history.trigger", []audit.Field{{K: "kind", V: "egress_block"}, {K: "sensor", V: sensor},
		{K: "at", V: at.UTC().Format(TimeLayout)}, {K: "subjects", V: len(subjects)}, {K: "frozen", V: frozen}, {K: "open", V: open}})
}

// mayReach: decisão que pode ter deixado o pedido chegar ao backend (allow, monitor-allow ou desconhecida).
func mayReach(decision string) bool {
	return decision != "deny" && decision != "challenge" && decision != "respond"
}

var (
	byRe       = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	requestRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}\.json$`)
	maxRequest = int64(4096)
)

// CleanReason devolve o motivo sem caracteres de controle e com no máximo 256 bytes; "" se não serve.
func CleanReason(r string) string {
	if !utf8.ValidString(r) || len(r) > 256 {
		return ""
	}
	for _, c := range r {
		if c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f) {
			return ""
		}
	}
	return strings.TrimSpace(r)
}

// WriteRequest grava um pedido de congelamento manual em requests/ (CLI e console, BK-DH17).
func WriteRequest(dir, subject, reason, by string) error {
	if !IsPseudonym(subject) || !byRe.MatchString(by) || CleanReason(reason) == "" {
		return errors.New("history: request needs a pseudonym, an operator and a reason")
	}
	b := []byte(`{"subject":` + quote(subject) + `,"reason":` + quote(CleanReason(reason)) + `,"by":` + quote(by) + "}\n")
	return writePrivate(filepath.Join(filepath.Clean(dir), "req-"+randomID()+".json"), b)
}

// ProcessRequests congela os pedidos manuais em requests/ e os remove. Pedido inválido é removido e contado.
func (s *Store) ProcessRequests() {
	dir := filepath.Join(s.cfg.Dir, "requests")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !requestRe.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, e.Name()) // nome achado na listagem do diretório de pedidos
		subject, reason, by, ok := readRequest(path)
		_ = RemoveAt(path) // um pedido é processado uma vez, válido ou não
		if !ok {
			s.mu.Lock()
			s.count.BadRequests++
			s.mu.Unlock()
			continue
		}
		res := "frozen"
		if _, err := s.Freeze(subject, "manual", reason, by); err != nil {
			res = "refused"
			if errors.Is(err, ErrNoEntries) {
				res = "no_entries"
			} else if errors.Is(err, errDeduplicated) {
				res = "deduplicated"
			}
		}
		s.mu.Lock()
		_, _ = s.trail.Append("history.freeze_request", []audit.Field{{K: "subject", V: subject}, {K: "by", V: by}, {K: "result", V: res}})
		s.mu.Unlock()
	}
}

func readRequest(path string) (subject, reason, by string, ok bool) {
	st, err := StatAt(path)
	if err != nil || st.Size() > maxRequest {
		return "", "", "", false
	}
	b, err := ReadFileAt(path) // pedido em requests/, nome da listagem
	if err != nil {
		return "", "", "", false
	}
	m, err := jsonstrict.ParseObject(strings.TrimSpace(string(b)))
	if err != nil || len(m) != 3 {
		return "", "", "", false
	}
	subject, reason, by = sv(m, "subject"), CleanReason(sv(m, "reason")), sv(m, "by")
	return subject, reason, by, IsPseudonym(subject) && reason != "" && byRe.MatchString(by)
}

// ---------------------------------------------------------------- expurgo (§4, BK-DH08, BK-DH09, BK-DH15)

// Purge tira da memória o que passou da retenção, fecha o segmento velho, assina e remove os segmentos vencidos,
// aplica o teto de disco e remove os pacotes vencidos. Se falhar, a entrada para até o próximo expurgo dar certo.
func (s *Store) Purge() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock()
	s.lastPurge = now
	kept := s.mem[:0]
	for _, m := range s.mem {
		if !Expired(m.e.At, now, s.cfg.Retention) {
			kept = append(kept, m)
		}
	}
	for i := len(kept); i < len(s.mem); i++ {
		s.mem[i] = memLine{} // solta o texto para o coletor de lixo
	}
	s.mem = kept
	for k, st := range s.subj {
		if Expired(st.lastAt, now, s.cfg.Retention) {
			delete(s.subj, k)
		}
	}
	for k, t := range s.frozen {
		if now.Sub(t) >= s.cfg.Dedup {
			delete(s.frozen, k)
		}
	}
	err := s.purgeDiskLocked(now)
	if err != nil {
		if !s.stopped {
			s.cfg.Events.Emit("history.purge_failed", map[string]any{"cause": "disk"})
		}
		s.stopped = true
		return err
	}
	s.stopped = false
	s.reportLocked()
	return nil
}

func (s *Store) purgeDiskLocked(now time.Time) error {
	if err := s.trail.RotateOlderThan(SegmentMaxAge); err != nil {
		return err
	}
	if err := s.trail.Checkpoint(); err != nil {
		return err
	}
	if _, err := s.trail.Retain(s.cfg.Retention - segmentSlack); err != nil {
		return err
	}
	removed, err := s.trail.RetainBytes(s.cfg.MaxDisk)
	if err != nil {
		return err
	}
	if len(removed) > 0 {
		s.cfg.Events.Emit("history.capacity", map[string]any{"what": "disk", "count": int64(len(removed))})
	}
	if _, _, err := s.holds.Purge(now); err != nil {
		return err
	}
	return nil
}

// reportLocked manda ao SIEM o que foi descartado desde o último relato.
func (s *Store) reportLocked() {
	c, r := s.count, s.reported
	for what, d := range map[string]int{"memory": c.MemoryDropped - r.MemoryDropped, "pending": c.PendingDropped - r.PendingDropped,
		"stopped": c.StoppedDropped - r.StoppedDropped, "refused": c.Refused - r.Refused, "fields_blanked": c.FieldsBlanked - r.FieldsBlanked,
		"orphans": c.Orphans - r.Orphans, "freezes_capped": c.FreezesCapped - r.FreezesCapped, "bad_requests": c.BadRequests - r.BadRequests,
		"latency_capped": c.LatencyCapped - r.LatencyCapped} {
		if d > 0 {
			s.cfg.Events.Emit("history.capacity", map[string]any{"what": what, "count": int64(d)})
		}
	}
	for src, n := range s.srcRef {
		s.cfg.Events.Emit("history.capacity", map[string]any{"what": "source_refused", "source": src, "count": int64(n)})
	}
	clear(s.srcRef)
	s.reported = s.count
}

// SourceRefused conta uma linha de fonte recusada na leitura; sai ao SIEM no próximo relato.
func (s *Store) SourceRefused(src string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count.SourceRefused++
	s.srcRef[src]++
}

// Tick junta, processa pedidos e expurga a cada minuto.
func (s *Store) Tick() {
	s.Flush()
	s.ProcessRequests()
	s.mu.Lock()
	due := s.cfg.Clock().Sub(s.lastPurge) >= time.Minute || s.stopped
	s.mu.Unlock()
	if due {
		_ = s.Purge() // a falha já foi para o SIEM e parou a entrada
	}
}

// Counts devolve as contagens.
func (s *Store) Counts() Counters {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

// Close junta o que falta, assina e fecha as trilhas.
func (s *Store) Close() error {
	s.mu.Lock()
	for _, rid := range s.order {
		if p := s.pend[rid]; p != nil {
			s.emitLocked(p, s.cfg.Clock())
		}
	}
	s.pend, s.order = map[string]*pending{}, nil
	s.mu.Unlock()
	err := s.trail.Close()
	if e := s.access.Close(); err == nil {
		err = e
	}
	return err
}

// ---------------------------------------------------------------- consulta (§6)

// Timeline devolve as linhas da memória em que o sujeito aparece (qualquer pseudônimo), desde since, até max.
func (s *Store) Timeline(subject string, since time.Time, max int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, m := range s.mem {
		if len(out) >= max {
			break
		}
		if m.e.At.Before(since) {
			continue
		}
		for _, x := range m.e.Subjects() {
			if x == subject {
				out = append(out, m.text)
				break
			}
		}
	}
	return out
}

// SubjectInfo é um sujeito com gatilho nas últimas 24 horas.
type SubjectInfo struct {
	Subject  string   `json:"subject"`
	Last     string   `json:"last"`
	Entries  int      `json:"entries"`
	Triggers []string `json:"triggers"`
}

// Subjects lista os sujeitos com gatilho, os mais recentes primeiro, até max.
func (s *Store) Subjects(max int) []SubjectInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SubjectsOf(s.entriesLocked(), max)
}

func (s *Store) entriesLocked() []Entry {
	out := make([]Entry, len(s.mem))
	for i, m := range s.mem {
		out[i] = m.e
	}
	return out
}

// SubjectsOf resume as entradas por sujeito principal, só os que têm gatilho.
func SubjectsOf(es []Entry, max int) []SubjectInfo { return subjectsOf(es, max, true) }

// RecentSubjectsOf resume os sujeitos vistos por último, com ou sem gatilho.
func RecentSubjectsOf(es []Entry, max int) []SubjectInfo { return subjectsOf(es, max, false) }

func subjectsOf(es []Entry, max int, onlyTriggered bool) []SubjectInfo {
	idx := map[string]*SubjectInfo{}
	trig := map[string]map[string]bool{}
	for _, e := range es {
		subj := e.Subject()
		si := idx[subj]
		if si == nil {
			si = &SubjectInfo{Subject: subj}
			idx[subj] = si
			trig[subj] = map[string]bool{}
		}
		si.Entries++
		if at := e.At.UTC().Format(TimeLayout); at > si.Last {
			si.Last = at
		}
		for _, t := range e.Triggers() {
			trig[subj][t] = true
		}
	}
	var out []SubjectInfo
	for subj, si := range idx {
		for t := range trig[subj] {
			si.Triggers = append(si.Triggers, t)
		}
		if onlyTriggered && len(si.Triggers) == 0 {
			continue
		}
		sort.Strings(si.Triggers)
		out = append(out, *si)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Last > out[j].Last || (out[i].Last == out[j].Last && out[i].Subject < out[j].Subject)
	})
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// Holds dá acesso aos pacotes.
func (s *Store) Holds() *Holds { return s.holds }

// Access é a trilha de acesso (endpoint administrativo).
func (s *Store) Access() *audit.Trail { return s.access }

// Verify confere a trilha inteira com a chave pública de assinatura, e o fim dela também contra o último checkpoint que
// este processo assinou: apagar a âncora do disco não esconde o corte.
func (s *Store) Verify() audit.Report {
	last := s.trail.LastCheckpoint() // antes da leitura
	lines, rep, err := ReadTrail(filepath.Join(s.cfg.Dir, "trail"), audit.Keys{s.cfg.SignKID: s.cfg.SignKey.Key()})
	if err != nil {
		return audit.Report{BrokenAt: 1, Err: "unreadable"}
	}
	checkTail(&rep, lines, last)
	return rep
}
