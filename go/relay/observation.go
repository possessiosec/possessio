// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// MaxObservationAge é a idade máxima da última passagem registrada para o block aceitar a observação (BK-RY23).
const MaxObservationAge = 30 * 24 * time.Hour

// MaxObservationFile limita o arquivo lido.
const MaxObservationFile = 64 << 10

// Identity diz de que aplicação é a observação: audiência e emissor da marca e origem pública.
type Identity struct {
	Audience, Issuer, Origin string
}

// Record é o que o relay em observe guarda no arquivo de observação (BK-RY21).
type Record struct {
	Identity
	Since, Last     time.Time
	Passed          int64
	WouldRefuse     map[string]int64
	LastWouldRefuse time.Time
}

// Observation acumula o Record e o grava no arquivo.
type Observation struct {
	mu    sync.Mutex
	path  string
	rec   Record
	dirty bool
}

// OpenObservation lê o arquivo de observação ou começa um novo. Arquivo de outra aplicação (audiência, emissor ou
// origem diferentes) recomeça do zero, e reset diz isso: observação de outra coisa não conta para o block.
func OpenObservation(path string, id Identity, now time.Time) (o *Observation, reset bool, err error) {
	rec, err := ReadRecord(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		rec = Record{Identity: id, Since: now, WouldRefuse: map[string]int64{}}
	case err != nil:
		return nil, false, err
	case rec.Identity != id:
		rec, reset = Record{Identity: id, Since: now, WouldRefuse: map[string]int64{}}, true
	}
	return &Observation{path: path, rec: rec, dirty: true}, reset, nil
}

// Pass registra um pedido que passaria em block.
func (o *Observation) Pass(now time.Time) {
	o.mu.Lock()
	o.rec.Passed++
	o.rec.Last, o.dirty = now, true
	o.mu.Unlock()
}

// Refuse registra um pedido que o block recusaria.
func (o *Observation) Refuse(reason string, now time.Time) {
	o.mu.Lock()
	if len(o.rec.WouldRefuse) < 64 || o.rec.WouldRefuse[reason] > 0 {
		o.rec.WouldRefuse[reason]++
	}
	o.rec.LastWouldRefuse, o.dirty = now, true
	o.mu.Unlock()
}

// Snapshot devolve uma cópia do Record.
func (o *Observation) Snapshot() Record {
	o.mu.Lock()
	defer o.mu.Unlock()
	r := o.rec
	r.WouldRefuse = make(map[string]int64, len(o.rec.WouldRefuse))
	for k, v := range o.rec.WouldRefuse {
		r.WouldRefuse[k] = v
	}
	return r
}

// Flush grava o arquivo se mudou: arquivo temporário no mesmo diretório e rename, 0600.
func (o *Observation) Flush() error {
	o.mu.Lock()
	if !o.dirty {
		o.mu.Unlock()
		return nil
	}
	b, err := encodeRecord(o.rec)
	o.dirty = false
	o.mu.Unlock()
	if err != nil {
		return err
	}
	dir := filepath.Dir(o.path)
	f, err := os.CreateTemp(dir, ".relay-observation-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	merr := f.Chmod(0o600)
	_, werr := f.Write(b)
	cerr := f.Close()
	if merr != nil || werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return errors.Join(merr, werr, cerr)
	}
	return os.Rename(tmp, o.path)
}

func encodeRecord(r Record) ([]byte, error) {
	type out struct {
		Version         int              `json:"version"`
		Audience        string           `json:"audience"`
		Issuer          string           `json:"issuer"`
		Origin          string           `json:"origin"`
		Since           string           `json:"since"`
		Last            string           `json:"last,omitempty"`
		Passed          int64            `json:"passed"`
		WouldRefuse     map[string]int64 `json:"wouldRefuse"`
		LastWouldRefuse string           `json:"lastWouldRefuse,omitempty"`
	}
	v := out{Version: 1, Audience: r.Audience, Issuer: r.Issuer, Origin: r.Origin, Since: stamp(r.Since),
		Last: stamp(r.Last), Passed: r.Passed, WouldRefuse: r.WouldRefuse, LastWouldRefuse: stamp(r.LastWouldRefuse)}
	if v.WouldRefuse == nil {
		v.WouldRefuse = map[string]int64{}
	}
	b, err := json.MarshalIndent(v, "", "  ")
	return append(b, '\n'), err
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// ReadRecord lê o arquivo de observação com jsonstrict: campo desconhecido, tipo errado ou duplicado recusa.
func ReadRecord(path string) (Record, error) {
	f, err := os.Open(filepath.Clean(path)) // caminho dado pelo operador na linha de comando
	if err != nil {
		return Record{}, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxObservationFile+1))
	if err != nil {
		return Record{}, err
	}
	if len(b) > MaxObservationFile {
		return Record{}, fmt.Errorf("observação %s maior que %d bytes", path, MaxObservationFile)
	}
	return ParseRecord(b)
}

// ParseRecord decodifica o arquivo de observação.
func ParseRecord(b []byte) (Record, error) {
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return Record{}, fmt.Errorf("observação: %w", err)
	}
	known := map[string]bool{"version": true, "audience": true, "issuer": true, "origin": true, "since": true, "last": true,
		"passed": true, "wouldRefuse": true, "lastWouldRefuse": true}
	for k := range m {
		if !known[k] {
			return Record{}, fmt.Errorf("observação: campo desconhecido %q", k)
		}
	}
	if v, ok := m["version"].(int64); !ok || v != 1 {
		return Record{}, errors.New("observação: version deve ser 1")
	}
	var r Record
	var ok bool
	if r.Audience, ok = m["audience"].(string); !ok || r.Audience == "" {
		return Record{}, errors.New("observação: audience")
	}
	if r.Issuer, ok = m["issuer"].(string); !ok || r.Issuer == "" {
		return Record{}, errors.New("observação: issuer")
	}
	if r.Origin, ok = m["origin"].(string); !ok || r.Origin == "" {
		return Record{}, errors.New("observação: origin")
	}
	if r.Since, err = parseStamp(m, "since", true); err != nil {
		return Record{}, err
	}
	if r.Last, err = parseStamp(m, "last", false); err != nil {
		return Record{}, err
	}
	if r.LastWouldRefuse, err = parseStamp(m, "lastWouldRefuse", false); err != nil {
		return Record{}, err
	}
	if r.Passed, ok = m["passed"].(int64); !ok || r.Passed < 0 {
		return Record{}, errors.New("observação: passed")
	}
	wr, ok := m["wouldRefuse"].(map[string]any)
	if !ok || len(wr) > 64 {
		return Record{}, errors.New("observação: wouldRefuse")
	}
	r.WouldRefuse = make(map[string]int64, len(wr))
	for k, v := range wr {
		n, ok := v.(int64)
		if !ok || n < 0 || k == "" || len(k) > 32 {
			return Record{}, fmt.Errorf("observação: wouldRefuse[%q]", k)
		}
		r.WouldRefuse[k] = n
	}
	return r, nil
}

func parseStamp(m map[string]any, k string, required bool) (time.Time, error) {
	v, has := m[k]
	if !has {
		if required {
			return time.Time{}, fmt.Errorf("observação: falta %s", k)
		}
		return time.Time{}, nil
	}
	s, ok := v.(string)
	if !ok {
		return time.Time{}, fmt.Errorf("observação: %s", k)
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("observação: %s: %w", k, err)
	}
	return t, nil
}

// ReadyForBlock diz se a observação permite ligar o block (BK-RY23): da mesma aplicação; com pelo menos uma
// passagem (a marca do gate chega e confere: o block não corta a aplicação inteira por chave, origem ou audiência
// erradas); observada por pelo menos minSpan; e com passagem nos últimos 30 dias. Devolve o resumo para o log.
func ReadyForBlock(r Record, id Identity, now time.Time, minSpan time.Duration) (string, error) {
	sum := Summary(r)
	switch {
	case r.Identity != id:
		return sum, errors.New("a observação é de outra aplicação (audiência, emissor ou origem)")
	case r.Passed < 1:
		return sum, errors.New("nenhum pedido passou na observação: a marca do gate não chegou ou não confere (rota em enforce? chave? origem?)")
	case now.Sub(r.Since) < minSpan:
		return sum, fmt.Errorf("observação de %s, menos que %s", now.Sub(r.Since).Round(time.Minute), minSpan)
	case now.Sub(r.Last) > MaxObservationAge:
		return sum, errors.New("a última passagem observada tem mais de 30 dias")
	}
	return sum, nil
}

// Summary é uma linha com o que a observação viu.
func Summary(r Record) string {
	keys := make([]string, 0, len(r.WouldRefuse))
	for k := range r.WouldRefuse {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, r.WouldRefuse[k]))
	}
	wr := "nenhuma"
	if len(parts) > 0 {
		wr = strings.Join(parts, " ")
	}
	return fmt.Sprintf("desde %s, %d passaram, recusaria: %s", stamp(r.Since), r.Passed, wr)
}
