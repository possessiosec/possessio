// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package audit é a trilha de auditoria à prova de adulteração da suíte (telemetry.md §6, BK-T40..T44): linhas JSON
// encadeadas por hash no mesmo formato do log de decisão do gate (BK-X31), checkpoints assinados com Ed25519,
// segmentos por tamanho e retenção só do que um checkpoint posterior cobre. Só biblioteca padrão e jsonstrict.
package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// Hash é o elo da cadeia: base64url(SHA-256(prev + LF + body)). É o mesmo do log de decisão do gate.
func Hash(prev, body string) string {
	s := sha256.Sum256([]byte(prev + "\n" + body))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// Genesis é o elo inicial de uma trilha.
func Genesis(trail string) string { return "possessio-audit/1:" + trail }

// split separa uma linha em corpo (até o prev, inclusive) e hash. ok é falso se o formato não é o da cadeia.
func split(ln string) (body, hash string, ok bool) {
	k := strings.LastIndex(ln, `,"hash":"`)
	if k < 0 || !strings.HasSuffix(ln, `"}`) || k+len(`,"hash":"`) > len(ln)-2 {
		return "", "", false
	}
	return ln[:k], ln[k+len(`,"hash":"`) : len(ln)-2], true
}

// VerifyChain confere só a cadeia (sem checkpoints) a partir de genesis; devolve o número da primeira linha
// quebrada (1 = primeira) ou 0. É o verificador do log de decisão do gate (gate.VerifyChain delega para cá).
func VerifyChain(genesis string, lines []string) int {
	prev := genesis
	for i, ln := range lines {
		body, got, ok := split(ln)
		if !ok || !strings.HasSuffix(body, `"prev":`+server.Quote(prev)) || Hash(prev, body) != got {
			return i + 1
		}
		prev = got
	}
	return 0
}

// Field é um membro de uma linha: string, inteiro ou booleano.
type Field struct {
	K string
	V any
}

var keyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
var typeRe = regexp.MustCompile(`^[a-z]+\.[a-z0-9_]{1,40}$`)
var reserved = map[string]bool{"v": true, "seq": true, "ts": true, "type": true, "prev": true, "hash": true}

// Signer assina checkpoints. A interface deixa a chave ficar num KMS (BK-H40); NewEd25519Signer é o do laboratório.
type Signer interface {
	KeyID() string
	Sign(msg []byte) ([]byte, error)
}

type edSigner struct {
	id string
	k  ed25519.PrivateKey
}

// NewEd25519Signer assina com uma chave em memória.
func NewEd25519Signer(id string, k ed25519.PrivateKey) Signer { return &edSigner{id, k} }

func (s *edSigner) KeyID() string                   { return s.id }
func (s *edSigner) Sign(msg []byte) ([]byte, error) { return ed25519.Sign(s.k, msg), nil }

// CheckpointContext é o contexto da assinatura composta dos checkpoints (S-0057).
const CheckpointContext = "possessio-audit-checkpoint/1"

type pqSigner struct {
	id string
	k  pqc.Signer
}

// NewCompositeSigner assina checkpoints com ML-DSA-65 + Ed25519 (RFC 10073, BK-PQ02).
func NewCompositeSigner(id string, k *pqc.PrivateKey) Signer { return &pqSigner{id, k} }

// NewKeySigner assina com a chave que o operador configurou: composta, ou Ed25519 legada até a rotação.
func NewKeySigner(id string, k pqc.Signer) Signer { return &pqSigner{id, k} }

func (s *pqSigner) KeyID() string                   { return s.id }
func (s *pqSigner) Sign(msg []byte) ([]byte, error) { return s.k.Sign(msg, CheckpointContext) }

// Checkpoint é o que a linha audit.checkpoint assina e o que vai para o SIEM como âncora (BK-T41).
type Checkpoint struct {
	Trail  string
	AtSeq  uint64
	AtHash string
	TS     string
	Key    string
	Sig    []byte
}

// Message é a mensagem assinada.
func (c Checkpoint) Message() []byte {
	return []byte("possessio-audit-checkpoint/1\n" + c.Trail + "\n" + strconv.FormatUint(c.AtSeq, 10) + "\n" + c.AtHash + "\n" + c.TS)
}

// Verify confere a assinatura com uma chave Ed25519 legada.
func (c Checkpoint) Verify(pub ed25519.PublicKey) bool { return c.VerifyKey(pqc.ClassicKey(pub)) }

// VerifyKey confere a assinatura com o algoritmo que o tipo da chave fixa (BK-PQ03).
func (c Checkpoint) VerifyKey(k pqc.Key) bool {
	return pqc.VerifyKey(k, c.Message(), CheckpointContext, c.Sig)
}

// Options configura a trilha. Zeros viram os padrões de telemetry.md §6.
type Options struct {
	ID                 string
	Signer             Signer
	CheckpointEvery    int           // padrão 1000 linhas
	CheckpointInterval time.Duration // padrão 5 minutos
	MaxSegmentBytes    int64         // padrão 64 MiB
	MaxSegmentAge      time.Duration // 0 = sem limite; com limite, o segmento fecha por idade (a história do aparelho, BK-DH08)
	Clock              func() time.Time
	OnCheckpoint       func(Checkpoint) // chamada depois que o checkpoint está no disco; nunca pode bloquear
}

// Trail é uma trilha só de acréscimo num diretório. Seguro para uso concorrente.
type Trail struct {
	mu      sync.Mutex
	dir     string
	o       Options
	f       *os.File
	seg     int
	size    int64
	segLine int
	segAt   time.Time // abertura do segmento atual (MaxSegmentAge)
	prev    string
	seq     uint64
	since   int
	lastCP  time.Time
	cp      Checkpoint
	closed  bool
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

const tsLayout = "2006-01-02T15:04:05.000Z07:00"

// Open abre ou continua a trilha. A cadeia do segmento atual é conferida; adulterada, Open recusa (quem continua
// uma trilha quebrada esconde a quebra). Uma última linha cortada por queda é removida e registrada (audit.torn_tail).
func Open(dir string, o Options) (*Trail, error) {
	if !idRe.MatchString(o.ID) || o.Signer == nil {
		return nil, errors.New("audit: id and signer are required")
	}
	if o.CheckpointEvery <= 0 {
		o.CheckpointEvery = 1000
	}
	if o.CheckpointInterval <= 0 {
		o.CheckpointInterval = 5 * time.Minute
	}
	if o.MaxSegmentBytes <= 0 {
		o.MaxSegmentBytes = 64 << 20
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	t := &Trail{dir: dir, o: o, prev: Genesis(o.ID), lastCP: o.Clock()}
	segs, err := t.segments()
	if err != nil {
		return nil, err
	}
	if len(segs) == 0 {
		return t, t.newSegment(1)
	}
	last := segs[len(segs)-1]
	torn, err := cutTornTail(last.path)
	if err != nil {
		return nil, err
	}
	lines, err := readSegmentLines(last.path)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, errors.New("audit: empty segment " + filepath.Base(last.path))
	}
	start, err := firstPrev(lines[0])
	if err != nil {
		return nil, err
	}
	if n := VerifyChain(start, lines); n != 0 {
		return nil, fmt.Errorf("audit: segment %s broken at line %d", filepath.Base(last.path), n)
	}
	m, err := jsonstrict.ParseObject(lines[len(lines)-1])
	if err != nil {
		return nil, err
	}
	t.seq, _ = asUint(m["seq"])
	_, t.prev, _ = split(lines[len(lines)-1])
	t.segAt = o.Clock()
	if f, err := jsonstrict.ParseObject(lines[0]); err == nil {
		if ts, ok := f["ts"].(string); ok {
			if at, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				t.segAt = at
			}
		}
	}
	t.seg = last.n
	if t.f, err = os.OpenFile(last.path, os.O_WRONLY|os.O_APPEND, 0o600); err != nil {
		return nil, err
	}
	st, err := t.f.Stat()
	if err != nil {
		_ = t.f.Close() // o erro que importa é o do Stat
		return nil, err
	}
	t.size, t.segLine = st.Size(), len(lines)
	if torn > 0 {
		if _, err := t.appendLocked("audit.torn_tail", []Field{{"bytes", int64(torn)}, {"segment", int64(t.seg)}}); err != nil {
			return nil, err
		}
	}
	return t, nil
}

type segment struct {
	n    int
	path string
}

func (t *Trail) segments() ([]segment, error) {
	paths, err := filepath.Glob(filepath.Join(t.dir, t.o.ID+"-*.log"))
	if err != nil {
		return nil, err
	}
	var out []segment
	for _, p := range paths {
		s := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), t.o.ID+"-"), ".log")
		if n, err := strconv.Atoi(s); err == nil && len(s) == 6 {
			out = append(out, segment{n, p})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].n < out[j].n })
	return out, nil
}

func (t *Trail) segPath(n int) string {
	return filepath.Join(t.dir, fmt.Sprintf("%s-%06d.log", t.o.ID, n))
}

func (t *Trail) newSegment(n int) error {
	// O próximo segmento abre antes de o atual fechar: se não der para criar o arquivo (disco, permissão), a trilha
	// continua no segmento atual em vez de ficar com um arquivo fechado.
	f, err := os.OpenFile(t.segPath(n), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if t.f != nil {
		// O segmento que fecha precisa estar no disco antes de a cadeia seguir no próximo.
		err := t.f.Sync()
		if cerr := t.f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = f.Close()               // o erro que importa é o do segmento anterior
			_ = os.Remove(t.segPath(n)) // segmento novo, vazio, ainda fora da cadeia
			return err
		}
	}
	t.f, t.seg, t.size, t.segLine, t.segAt = f, n, 0, 0, t.o.Clock()
	_, err = t.write("audit.segment", []Field{{"trail", t.o.ID}, {"segment", int64(n)}})
	return err
}

// Rotate fecha o segmento atual e abre o próximo, para que Retain alcance as linhas dele (Retain nunca remove o
// segmento atual). Um segmento que só tem a linha de abertura fica como está.
func (t *Trail) Rotate() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("audit: closed")
	}
	if t.segLine <= 1 {
		return nil
	}
	return t.newSegment(t.seg + 1)
}

// RotateOlderThan é Rotate só quando o segmento atual tem pelo menos age.
func (t *Trail) RotateOlderThan(age time.Duration) error {
	t.mu.Lock()
	old := !t.closed && t.o.Clock().Sub(t.segAt) >= age
	t.mu.Unlock()
	if !old {
		return nil
	}
	return t.Rotate()
}

// Append acrescenta uma linha e devolve o seq. Escreve um checkpoint quando a contagem ou o intervalo vencem.
func (t *Trail) Append(typ string, fields []Field) (uint64, error) {
	l, err := t.AppendLine(typ, fields)
	return l.Seq, err
}

// Line é uma linha escrita: o seq, o prev, o hash e o texto exato que foi para o disco (sem a quebra de linha).
type Line struct {
	Seq              uint64
	Prev, Hash, Text string
}

// AppendLine é Append que devolve a linha escrita.
func (t *Trail) AppendLine(typ string, fields []Field) (Line, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.appendLocked(typ, fields)
}

func (t *Trail) appendLocked(typ string, fields []Field) (Line, error) {
	if t.closed {
		return Line{}, errors.New("audit: closed")
	}
	if typ == "audit.checkpoint" {
		return Line{}, errors.New("audit: checkpoint lines are written by the trail")
	}
	if t.since > 0 && t.o.Clock().Sub(t.lastCP) >= t.o.CheckpointInterval {
		if err := t.checkpoint(); err != nil {
			return Line{}, err
		}
	}
	l, err := t.write(typ, fields)
	if err != nil {
		return Line{}, err
	}
	if t.since >= t.o.CheckpointEvery {
		if err := t.checkpoint(); err != nil {
			return l, err
		}
	}
	return l, nil
}

func render(seq uint64, ts, typ string, fields []Field, prev string) (string, error) {
	if !typeRe.MatchString(typ) {
		return "", errors.New("audit: bad type")
	}
	var b strings.Builder
	b.WriteString(`{"v":1,"seq":`)
	b.WriteString(strconv.FormatUint(seq, 10))
	b.WriteString(`,"ts":`)
	b.WriteString(server.Quote(ts))
	b.WriteString(`,"type":`)
	b.WriteString(server.Quote(typ))
	seen := map[string]bool{}
	for _, f := range fields {
		if !keyRe.MatchString(f.K) || reserved[f.K] || seen[f.K] {
			return "", errors.New("audit: bad field " + strconv.Quote(f.K))
		}
		seen[f.K] = true
		b.WriteString(",")
		b.WriteString(server.Quote(f.K))
		b.WriteString(":")
		switch v := f.V.(type) {
		case string:
			b.WriteString(server.Quote(v))
		case int64:
			b.WriteString(strconv.FormatInt(v, 10))
		case int:
			b.WriteString(strconv.Itoa(v))
		case uint64:
			b.WriteString(strconv.FormatUint(v, 10))
		case bool:
			b.WriteString(strconv.FormatBool(v))
		default:
			return "", errors.New("audit: bad value for " + f.K)
		}
	}
	b.WriteString(`,"prev":`)
	b.WriteString(server.Quote(prev))
	return b.String(), nil
}

func (t *Trail) write(typ string, fields []Field) (Line, error) {
	now := t.o.Clock()
	ts := now.UTC().Format(tsLayout)
	body, err := render(t.seq+1, ts, typ, fields, t.prev)
	if err != nil {
		return Line{}, err
	}
	h := Hash(t.prev, body)
	line := body + `,"hash":` + server.Quote(h) + "}\n"
	full := t.size+int64(len(line)) > t.o.MaxSegmentBytes
	old := t.o.MaxSegmentAge > 0 && now.Sub(t.segAt) >= t.o.MaxSegmentAge
	if typ != "audit.segment" && typ != "audit.checkpoint" && t.segLine > 1 && (full || old) {
		if err := t.newSegment(t.seg + 1); err != nil {
			return Line{}, err
		}
		return t.write(typ, fields)
	}
	if _, err := io.WriteString(t.f, line); err != nil {
		return Line{}, err
	}
	l := Line{Seq: t.seq + 1, Prev: t.prev, Hash: h, Text: line[:len(line)-1]}
	t.seq++
	t.prev = h
	t.size += int64(len(line))
	t.segLine++
	if typ != "audit.checkpoint" {
		t.since++
	}
	return l, nil
}

func (t *Trail) checkpoint() error {
	c := Checkpoint{Trail: t.o.ID, AtSeq: t.seq, AtHash: t.prev, TS: t.o.Clock().UTC().Format(tsLayout), Key: t.o.Signer.KeyID()}
	sig, err := t.o.Signer.Sign(c.Message())
	if err != nil {
		return err
	}
	c.Sig = sig
	if _, err := t.write("audit.checkpoint", []Field{{"trail", c.Trail}, {"at_seq", c.AtSeq}, {"at_hash", c.AtHash},
		{"cp_ts", c.TS}, {"key", c.Key}, {"sig", base64.RawURLEncoding.EncodeToString(sig)}}); err != nil {
		return err
	}
	if err := t.f.Sync(); err != nil {
		return err
	}
	t.since, t.lastCP, t.cp = 0, t.o.Clock(), c
	if t.o.OnCheckpoint != nil {
		func() {
			defer func() { _ = recover() }()
			t.o.OnCheckpoint(c)
		}()
	}
	return nil
}

// Checkpoint força um checkpoint se houver linhas desde o último.
func (t *Trail) Checkpoint() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.since == 0 || t.closed {
		return nil
	}
	return t.checkpoint()
}

// LastCheckpoint devolve o último checkpoint escrito por este processo.
func (t *Trail) LastCheckpoint() Checkpoint {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cp
}

// Close escreve o checkpoint pendente e fecha.
func (t *Trail) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	var err error
	if t.since > 0 {
		err = t.checkpoint()
	}
	t.closed = true
	if e := t.f.Close(); err == nil {
		err = e
	}
	return err
}

// Retain remove os segmentos mais antigos cuja última linha é mais velha que keep e que um checkpoint num segmento
// posterior cobre (BK-T43). Nunca remove o segmento atual nem abre buraco. A remoção vira a linha audit.retention.
func (t *Trail) Retain(keep time.Duration) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := t.o.Clock().Add(-keep)
	return t.retain(func(at time.Time, _ int64) bool { return at.Before(cutoff) },
		[]Field{{"keep_days", int64(keep / (24 * time.Hour))}})
}

// RetainBytes remove os segmentos fechados mais antigos, cobertos por checkpoint, enquanto o tamanho de todos os
// segmentos passar de max (teto de disco). A remoção vira a linha audit.retention com cause=capacity.
func (t *Trail) RetainBytes(max int64) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	segs, err := t.segments()
	if err != nil {
		return nil, err
	}
	var total int64
	for _, s := range segs {
		if st, err := os.Stat(s.path); err == nil {
			total += st.Size()
		}
	}
	return t.retain(func(_ time.Time, size int64) bool {
		if total <= max {
			return false
		}
		total -= size
		return true
	}, []Field{{"cause", "capacity"}})
}

// retain remove, do mais antigo para o mais novo, os segmentos fechados que drop aceita e que um checkpoint cobre;
// para no primeiro que fica.
func (t *Trail) retain(drop func(last time.Time, size int64) bool, extra []Field) ([]string, error) {
	segs, err := t.segments()
	if err != nil {
		return nil, err
	}
	var removed []string
	var throughSeq uint64
	var throughHash string
	for _, s := range segs {
		if s.n == t.seg {
			break
		}
		lines, err := readSegmentLines(s.path)
		if err != nil || len(lines) == 0 {
			break
		}
		m, err := jsonstrict.ParseObject(lines[len(lines)-1])
		if err != nil {
			break
		}
		lastSeq, _ := asUint(m["seq"])
		ts, _ := m["ts"].(string)
		at, err := time.Parse(time.RFC3339Nano, ts)
		st, serr := os.Stat(s.path)
		if err != nil || serr != nil || t.cp.AtSeq <= lastSeq || !drop(at, st.Size()) {
			break
		}
		_, h, _ := split(lines[len(lines)-1])
		if err := os.Remove(s.path); err != nil {
			return removed, err
		}
		removed = append(removed, filepath.Base(s.path))
		throughSeq, throughHash = lastSeq, h
	}
	if len(removed) == 0 {
		return nil, nil
	}
	fields := append([]Field{{"removed", strings.Join(removed, ",")}, {"through_seq", throughSeq}, {"through_hash", throughHash}}, extra...)
	if _, err = t.appendLocked("audit.retention", fields); err != nil {
		return removed, err
	}
	// a retenção só vale coberta por checkpoint assinado (verify); assina já, para a trilha aberta verificar.
	if t.since > 0 {
		err = t.checkpoint()
	}
	return removed, err
}

func readSegmentLines(path string) ([]string, error) {
	b, err := os.ReadFile(filepath.Clean(path)) // segmento da trilha no diretório dela (segPath ou glob)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil, nil
	}
	return strings.Split(s, "\n"), nil
}

func cutTornTail(path string) (int, error) {
	b, err := os.ReadFile(filepath.Clean(path)) // segmento da trilha no diretório dela
	if err != nil {
		return 0, err
	}
	if len(b) == 0 || b[len(b)-1] == '\n' {
		return 0, nil
	}
	k := bytes.LastIndexByte(b, '\n') + 1
	return len(b) - k, os.Truncate(path, int64(k))
}

func firstPrev(ln string) (string, error) {
	m, err := jsonstrict.ParseObject(ln)
	if err != nil {
		return "", errors.New("audit: unreadable first line")
	}
	p, ok := m["prev"].(string)
	if !ok {
		return "", errors.New("audit: first line without prev")
	}
	return p, nil
}

func asUint(v any) (uint64, bool) {
	n, ok := v.(int64)
	if !ok || n < 0 {
		return 0, false
	}
	return uint64(n), true
}

// Report é o resultado de uma verificação.
type Report struct {
	Lines                int
	Checkpoints          int
	LastCheckpointSeq    uint64
	LastHash             string
	BrokenAt             int    // 1 = primeira linha; 0 = íntegra
	Err                  string // motivo da quebra
	StartsAfterRetention bool   // os segmentos mais antigos foram removidos por retenção registrada
}

// Keys são as chaves de checkpoint por identificador; o tipo de cada uma fixa o algoritmo.
type Keys map[string]pqc.Key

// ClassicKeys converte chaves Ed25519 legadas.
func ClassicKeys(m map[string]ed25519.PublicKey) Keys {
	k := Keys{}
	for id, p := range m {
		k[id] = pqc.ClassicKey(p)
	}
	return k
}

// VerifyLines confere cadeia, sequência e checkpoints a partir de genesis (chaves Ed25519 legadas).
func VerifyLines(genesis string, lines []string, keys map[string]ed25519.PublicKey) Report {
	return verify(genesis, lines, ClassicKeys(keys), false, false)
}

// VerifyLinesPQ confere com chaves compostas ou legadas. Depois do primeiro checkpoint composto válido, ou com
// requireHybrid, um checkpoint clássico quebra a trilha (BK-PQ04).
func VerifyLinesPQ(genesis string, lines []string, keys Keys, requireHybrid bool) Report {
	return verify(genesis, lines, keys, false, requireHybrid)
}

// VerifyFiles confere segmentos em ordem. Se o primeiro não começa da gênese, ele precisa começar exatamente onde
// uma linha audit.retention diz que a retenção parou.
func VerifyFiles(genesis string, paths []string, keys map[string]ed25519.PublicKey) Report {
	return VerifyFilesPQ(genesis, paths, ClassicKeys(keys), false)
}

// VerifyFilesPQ é VerifyFiles com chaves compostas ou legadas e a catraca de VerifyLinesPQ.
func VerifyFilesPQ(genesis string, paths []string, keys Keys, requireHybrid bool) Report {
	var all []string
	for _, p := range paths {
		ls, err := readSegmentLines(p)
		if err != nil {
			return Report{BrokenAt: len(all) + 1, Err: "unreadable " + filepath.Base(p)}
		}
		all = append(all, ls...)
	}
	if len(all) == 0 {
		return Report{BrokenAt: 1, Err: "empty"}
	}
	start, err := firstPrev(all[0])
	if err != nil {
		return Report{BrokenAt: 1, Err: err.Error()}
	}
	if start == genesis {
		return verify(genesis, all, keys, false, requireHybrid)
	}
	return verify(start, all, keys, true, requireHybrid)
}

func verify(start string, lines []string, keys Keys, afterRetention, requireHybrid bool) Report {
	r := Report{StartsAfterRetention: afterRetention}
	ratchet := pqc.Ratchet{RequireHybrid: requireHybrid}
	prev := start
	var prevSeq uint64
	retentionOK := !afterRetention
	retentionSeen := false // linha audit.retention que explica o início, ainda à espera de um checkpoint que a cubra
	fail := func(i int, why string) Report { r.BrokenAt, r.Err = i+1, why; return r }
	for i, ln := range lines {
		body, got, ok := split(ln)
		if !ok || !strings.HasSuffix(body, `"prev":`+server.Quote(prev)) || Hash(prev, body) != got {
			return fail(i, "chain")
		}
		m, err := jsonstrict.ParseObject(ln)
		if err != nil {
			return fail(i, "json")
		}
		seq, ok := asUint(m["seq"])
		if !ok || (i > 0 && seq != prevSeq+1) {
			return fail(i, "sequence")
		}
		switch m["type"] {
		case "audit.checkpoint":
			c := Checkpoint{}
			c.Trail, _ = m["trail"].(string)
			c.AtSeq, _ = asUint(m["at_seq"])
			c.AtHash, _ = m["at_hash"].(string)
			c.TS, _ = m["cp_ts"].(string)
			c.Key, _ = m["key"].(string)
			sig, _ := m["sig"].(string)
			c.Sig, err = base64.RawURLEncoding.DecodeString(sig)
			if err != nil || i == 0 || c.AtSeq != prevSeq || c.AtHash != prev {
				return fail(i, "checkpoint does not cover the previous line")
			}
			pub, known := keys[c.Key]
			if !known {
				return fail(i, "checkpoint by unknown key "+strconv.Quote(c.Key))
			}
			if !ratchet.Allow(pub) {
				return fail(i, "classical checkpoint after hybrid (downgrade)")
			}
			if !c.VerifyKey(pub) {
				return fail(i, "checkpoint signature")
			}
			ratchet.Verified(pub)
			r.Checkpoints++
			r.LastCheckpointSeq = c.AtSeq
			if retentionSeen {
				retentionOK = true // BK-T43: o checkpoint assinado cobre a linha de retenção pela cadeia
			}
		case "audit.retention":
			// recalcular o hash de uma linha forjada não precisa de chave: sozinha ela não autoriza nada.
			if h, _ := m["through_hash"].(string); afterRetention && h == start {
				retentionSeen = true
			}
		}
		prev, prevSeq = got, seq
		r.Lines++
	}
	r.LastHash = prev
	if !retentionOK {
		r.BrokenAt, r.Err = 1, "older segments missing without a retention record"
	}
	return r
}
