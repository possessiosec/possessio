// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"context"
	"encoding/base64"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Nomes dos arquivos no diretório de estado (0700; arquivos 0600).
const (
	tokenFile = "license.jws"
	usageFile = "usage.json"
)

// Motivos de recusa de uma troca de token (BK-LC12).
const (
	ReasonRollback = "license.ROLLBACK"
	ReasonCustomer = "license.CUSTOMER_MISMATCH"
)

// Fetcher busca o token renovado; cpsync.HTTPFetcher serve, pelo mesmo mTLS do sync.
type Fetcher interface {
	Fetch(ctx context.Context) ([]byte, error)
}

// Sink recebe os eventos para o SIEM; no gate é o log de decisão JSON.
type Sink interface {
	Event(kind string, fields map[string]string)
}

// Options monta o Manager.
type Options struct {
	Roots    *Roots
	StateDir string        // license.jws e usage.json; vazio: nada é gravado
	Renew    Fetcher       // nil: sem renovação automática
	Report   cpsync.Pusher // nil: o relatório de uso não sai do gate
	Sink     Sink          // nil: só o log do processo
	Origin   func(string) string
	Clock    func() time.Time // padrão time.Now
	Gate     string           // identificador do gate no relatório (a org do certificado do sync, ou "")
}

// Manager guarda o token, conta o uso e avisa. Não tem referência ao gate nem a nenhuma decisão (BK-LC01).
type Manager struct {
	o       Options
	mu      sync.Mutex
	lic     *License
	refusal string
	meter   *Meter
	last    string    // último status avisado
	warned  time.Time // último aviso repetido
}

// NewManager carrega o token e o uso gravados, se houver.
func NewManager(o Options) *Manager {
	if o.Clock == nil {
		o.Clock = time.Now
	}
	m := &Manager{o: o}
	if o.StateDir != "" {
		if b, err := os.ReadFile(filepath.Join(o.StateDir, tokenFile)); err == nil {
			m.lic, m.refusal = m.verify(strings.TrimSpace(string(b)))
		}
	}
	m.meter = NewMeter(m.salt(), o.Origin, o.Clock)
	if o.StateDir != "" {
		if b, err := os.ReadFile(filepath.Join(o.StateDir, usageFile)); err == nil {
			if s, ok := ParseSnapshot(b); ok {
				m.meter.Restore(s)
			}
		}
	}
	return m
}

func (m *Manager) verify(token string) (*License, string) {
	l, err := Verify(token, m.o.Roots)
	if err != nil {
		return nil, ReasonOf(err)
	}
	return l, ""
}

func (m *Manager) salt() string {
	if m.lic != nil {
		return m.lic.ID
	}
	return ""
}

// Meter é o gate.DecisionLog que conta o uso; ligue com cpsync.Tee ao log de decisão.
func (m *Manager) Meter() *Meter { return m.meter }

// Token é o token em vigor (para o cabeçalho do sync), ou "".
func (m *Manager) Token() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lic == nil {
		return ""
	}
	return m.lic.Token
}

// Install troca o token em vigor por um novo, conferido. Recusa outro cliente e token mais antigo que o atual
// (BK-LC12); o token anterior continua valendo quando o novo é recusado.
func (m *Manager) Install(token string) error {
	l, reason := m.verify(strings.TrimSpace(token))
	if l == nil {
		return refused(reason)
	}
	m.mu.Lock()
	cur := m.lic
	if cur != nil {
		if l.Customer != cur.Customer {
			m.mu.Unlock()
			return refused(ReasonCustomer)
		}
		if l.Issued.Before(cur.Issued) {
			m.mu.Unlock()
			return refused(ReasonRollback)
		}
		if l.Token == cur.Token {
			m.mu.Unlock()
			return nil
		}
	}
	m.lic, m.refusal = l, ""
	m.mu.Unlock()
	m.meter.SetSalt(l.ID)
	if m.o.StateDir != "" {
		if err := writeAtomic(m.o.StateDir, tokenFile, []byte(l.Token+"\n")); err != nil {
			return err
		}
	}
	m.event("license.installed", map[string]string{"license": l.ID, "tier": l.Tier, "expires": l.Expires.Format(time.RFC3339)})
	return nil
}

// Evaluate é o estado agora, com o uso do mês corrente.
func (m *Manager) Evaluate() Evaluation {
	u := m.meter.Current().Usage()
	m.mu.Lock()
	l, r := m.lic, m.refusal
	m.mu.Unlock()
	return Evaluate(l, r, u, m.o.Clock())
}

func (m *Manager) event(kind string, f map[string]string) {
	if m.o.Sink != nil {
		m.o.Sink.Event(kind, f)
	}
}

// warn avisa na mudança de estado e repete o aviso uma vez por dia enquanto ele durar (BK-LC11).
func (m *Manager) warn(e Evaluation, now time.Time) {
	m.mu.Lock()
	changed := e.Status != m.last
	repeat := len(e.Warnings) > 0 && now.Sub(m.warned) >= 24*time.Hour
	if changed || repeat {
		m.last, m.warned = e.Status, now
	}
	m.mu.Unlock()
	if !changed && !repeat {
		return
	}
	f := map[string]string{"status": e.Status, "protection": "unchanged", "entitled": strconv.FormatBool(e.Entitled)}
	if e.Reason != "" {
		f["reason"] = e.Reason
	}
	if e.License != nil {
		f["license"], f["expires"] = e.License.ID, e.License.Expires.Format(time.RFC3339)
	}
	for _, w := range e.Warnings {
		log.Printf("possessio-license: AVISO %s (a proteção continua igual; sem serviço pago enquanto durar)", w)
		f["severity"] = "warning"
		m.event(w, f)
	}
	if len(e.Warnings) == 0 {
		m.event("license.status", f)
	}
}

// Tick faz um ciclo: renova, grava o uso, avisa e envia os relatórios. Nenhum erro aqui chega ao gate.
func (m *Manager) Tick(ctx context.Context) Evaluation {
	now := m.o.Clock()
	if m.o.Renew != nil {
		if b, err := m.o.Renew.Fetch(ctx); err == nil && len(b) > 0 && len(b) <= MaxTokenBytes {
			if err := m.Install(string(b)); err != nil {
				m.event("license.renew_refused", map[string]string{"reason": ReasonOf(err)})
			}
		}
	}
	cur := m.meter.Current()
	if m.o.StateDir != "" {
		if err := writeAtomic(m.o.StateDir, usageFile, cur.JSON()); err != nil {
			log.Printf("possessio-license: uso não gravado: %v", err)
		}
	}
	e := m.Evaluate()
	m.warn(e, now)
	if m.o.Report != nil {
		closed := m.meter.TakeClosed()
		for i, s := range closed {
			if err := m.o.Report.Push(ctx, m.report(s, true, e, now)); err != nil {
				// mês encerrado que não saiu volta para a fila do próximo ciclo
				for _, back := range closed[i:] {
					m.meter.requeue(back)
				}
				break
			}
		}
		_ = m.o.Report.Push(ctx, m.report(cur, false, e, now)) // parcial do mês: o próximo ciclo manda de novo
	}
	return e
}

// Run repete Tick a cada interval até ctx acabar.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		m.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Meter) requeue(s Snapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = append(m.closed, s)
}

// report é o relatório de uso de um mês, em JSON canônico (licensing §5). Leva os registradores, para o serviço
// juntar réplicas, e as aplicações só como identificador opaco.
func (m *Manager) report(s Snapshot, final bool, e Evaluation, now time.Time) []byte {
	ids := make([]any, 0, len(s.Apps))
	for _, a := range s.Apps {
		ids = append(ids, AppID(s.Salt, a))
	}
	u := s.Usage()
	v := map[string]any{"v": int64(1), "lic": s.Salt, "month": s.Month, "final": final, "gate": m.o.Gate,
		"at": now.UTC().Format("2006-01-02T15:04:05Z"), "status": e.Status, "devices": u.Devices, "apps": u.Apps,
		"appIds": ids, "hll": map[string]any{"p": int64(Precision), "registers": base64.RawURLEncoding.EncodeToString(s.Registers)}}
	out, err := cpsync.Canonical(v)
	if err != nil {
		return nil
	}
	return []byte(out)
}

// JSON é o estado gravado do mês: {"apps":[...],"month","registers","salt","v":1}.
func (s Snapshot) JSON() []byte {
	apps := make([]any, len(s.Apps))
	for i, a := range s.Apps {
		apps[i] = a
	}
	out, _ := cpsync.Canonical(map[string]any{"v": int64(1), "salt": s.Salt, "month": s.Month, "apps": apps,
		"registers": base64.RawURLEncoding.EncodeToString(s.Registers)})
	return []byte(out)
}

// ParseSnapshot lê o estado gravado; qualquer desvio do esquema é ignorado (o mês recomeça).
func ParseSnapshot(b []byte) (Snapshot, bool) {
	if len(b) > 256<<10 {
		return Snapshot{}, false
	}
	p, err := jsonstrict.ParseObject(string(b))
	if err != nil || len(p) != 5 || p["v"] != int64(1) {
		return Snapshot{}, false
	}
	var s Snapshot
	var ok bool
	if s.Salt, ok = p["salt"].(string); !ok {
		return s, false
	}
	if s.Month, ok = p["month"].(string); !ok || len(s.Month) != 7 {
		return s, false
	}
	reg, ok := p["registers"].(string)
	if !ok {
		return s, false
	}
	if s.Registers, err = base64.RawURLEncoding.Strict().DecodeString(reg); err != nil || len(s.Registers) != registers {
		return s, false
	}
	apps, ok := p["apps"].([]any)
	if !ok || len(apps) > 4096 {
		return s, false
	}
	for _, a := range apps {
		x, ok := a.(string)
		if !ok {
			return s, false
		}
		s.Apps = append(s.Apps, x)
	}
	return s, true
}

func writeAtomic(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+"-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

// syncDir grava no disco a entrada do diretório de estado (o rename acima), abrindo o diretório pelo os.Root dele.
func syncDir(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

var errNoState = errors.New("license: sem diretório de estado")

// LoadTokenFile instala o token de um arquivo do operador (POSSESSIO_LICENSE_FILE), a ativação manual.
func (m *Manager) LoadTokenFile(path string) error {
	if path == "" {
		return errNoState
	}
	b, err := os.ReadFile(filepath.Clean(path)) // arquivo do operador
	if err != nil {
		return err
	}
	if len(b) > MaxTokenBytes+2 {
		return refused(ReasonMalformed)
	}
	return m.Install(string(b))
}
