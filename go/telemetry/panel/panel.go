// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package panel é a API de configuração dos destinos SIEM que o painel chama (telemetry.md §8, BK-T60..T66):
// CRUD com If-Match, validate, test, JSON estrito, segredos só por referência e toda mudança auditada.
package panel

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

// Entry é um destino com a versão (ETag).
type Entry struct {
	syslog.Destination
	Version int64 `json:"version"`
}

// Store guarda os destinos num arquivo JSON 0600, escrito por troca atômica. O arquivo é local e escrito só por
// este processo; a entrada não confiável (o corpo HTTP) passa pelo jsonstrict antes de chegar aqui.
type Store struct {
	mu   sync.Mutex
	path string
	m    map[string]Entry
}

type fileFormat struct {
	Destinations []Entry `json:"destinations"`
}

// OpenStore abre ou cria o arquivo.
func OpenStore(path string) (*Store, error) {
	path = filepath.Clean(path) // arquivo dos destinos na configuração do operador do possessio-telemetry
	s := &Store{path: path, m: map[string]Entry{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var f fileFormat
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, errors.New("panel: unreadable store")
	}
	for _, e := range f.Destinations {
		s.m[e.ID] = e
	}
	return s, nil
}

// List devolve os destinos em ordem de ID.
func (s *Store) List() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, 0, len(s.m))
	for _, e := range s.m {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) get(id string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[id]
	return e, ok
}

// put grava com a versão esperada (0 = criar). Devolve a entrada nova.
func (s *Store) put(d syslog.Destination, expect int64, del bool) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.m[d.ID]
	switch {
	case expect == 0 && exists:
		return Entry{}, errExists
	case expect == 0 && len(s.m) >= syslog.MaxDestinations:
		return Entry{}, errTooMany
	case expect != 0 && !exists:
		return Entry{}, errNotFound
	case expect != 0 && cur.Version != expect:
		return Entry{}, errVersion
	}
	next := map[string]Entry{}
	for k, v := range s.m {
		next[k] = v
	}
	e := Entry{Destination: d, Version: cur.Version + 1}
	if del {
		delete(next, d.ID)
	} else {
		next[d.ID] = e
	}
	if err := s.write(next); err != nil {
		return Entry{}, err
	}
	s.m = next
	return e, nil
}

func (s *Store) write(m map[string]Entry) error {
	f := fileFormat{Destinations: []Entry{}}
	for _, e := range m {
		f.Destinations = append(f.Destinations, e)
	}
	sort.Slice(f.Destinations, func(i, j int) bool { return f.Destinations[i].ID < f.Destinations[j].ID })
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".siem-*.tmp")
	if err != nil {
		return err
	}
	// depois do Rename o temporário não existe mais e o Remove falha sem dano; antes dele, é limpeza
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close() // o erro que importa é o do Chmod
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close() // o erro que importa é o da escrita
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // o erro que importa é o do Sync
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

var (
	errExists   = errors.New("exists")
	errTooMany  = errors.New("too many")
	errNotFound = errors.New("not found")
	errVersion  = errors.New("version")
)

// Options liga o handler ao resto do processo.
type Options struct {
	Store        *Store
	Emit         func(telemetry.Raw)                 // bus.Emit
	Announce     func(telemetry.Raw) bool            // bus.EmitWait: o evento da troca chega aos destinos antigos antes (S-0019)
	Actor        func(*http.Request) (string, error) // padrão: subject do certificado do cliente (mTLS)
	Apply        func([]syslog.Destination)          // manda a configuração nova aos Senders
	Probe        func(syslog.Destination) error      // validate: conexão e handshake
	Test         func(id string) error               // test: um telemetry.test pelo pipeline do destino
	Lab          bool                                // libera referências file:
	AllowedHosts []string                            // vazio = qualquer; ".dominio" casa subdomínios
	Clock        func() time.Time
}

// ActorFromClientCert é o autor padrão: o subject do certificado verificado do cliente (BK-T64).
func ActorFromClientCert(r *http.Request) (string, error) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", errors.New("panel: client certificate required")
	}
	return r.TLS.VerifiedChains[0][0].Subject.String(), nil
}

// DelegatedActorHeader carries the operator a trusted client (the console)
// acted for. Only clients named in ActorDelegatedBy may set it.
const DelegatedActorHeader = "Possessio-Actor"

var delegatedRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ActorDelegatedBy is ActorFromClientCert that also accepts, from a client
// certificate whose CN is in trusted, the operator named in
// DelegatedActorHeader: the trail then records "<subject> via <operator>".
// A trusted client can name any operator; the console records the same change
// in its own trail with the operator it authenticated (S-0041).
func ActorDelegatedBy(trusted []string) func(*http.Request) (string, error) {
	ok := map[string]bool{}
	for _, cn := range trusted {
		ok[cn] = true
	}
	return func(r *http.Request) (string, error) {
		subject, err := ActorFromClientCert(r)
		if err != nil {
			return "", err
		}
		op := r.Header.Get(DelegatedActorHeader)
		if op == "" || !ok[r.TLS.VerifiedChains[0][0].Subject.CommonName] {
			return subject, nil
		}
		if !delegatedRe.MatchString(op) {
			return "", errors.New("panel: malformed delegated actor")
		}
		return subject + " via " + op, nil
	}
}

type handler struct {
	o      Options
	rateMu sync.Mutex
	rate   map[string]time.Time
}

// Handler devolve o http.Handler de /v1/siem/destinations.
func Handler(o Options) http.Handler {
	if o.Actor == nil {
		o.Actor = ActorFromClientCert
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	if o.Emit == nil {
		o.Emit = func(telemetry.Raw) {}
	}
	return &handler{o: o, rate: map[string]time.Time{}}
}

const prefix = "/v1/siem/destinations"

type response struct {
	Destinations []view           `json:"destinations,omitempty"`
	Destination  *view            `json:"destination,omitempty"`
	Alerts       []string         `json:"alerts,omitempty"`
	Errors       []syslog.Problem `json:"errors,omitempty"`
	Result       string           `json:"result,omitempty"`
}

type view struct {
	Entry
	Alerts []string `json:"alerts,omitempty"`
}

func viewOf(e Entry) view { return view{e, e.Alerts()} }

func writeJSON(w http.ResponseWriter, status int, v response) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, code, field string) {
	writeJSON(w, status, response{Errors: []syslog.Problem{{Code: code, Field: field}}})
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	actor, err := h.o.Actor(r)
	if err != nil || actor == "" {
		problem(w, http.StatusUnauthorized, "siem.UNAUTHENTICATED", "")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	if rest == r.URL.Path {
		problem(w, http.StatusNotFound, "siem.NOT_FOUND", "")
		return
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	switch {
	case rest == "" || rest == "/":
		switch r.Method {
		case http.MethodGet:
			h.list(w)
		case http.MethodPost:
			h.create(w, r, actor)
		default:
			w.Header().Set("Allow", "GET, POST")
			problem(w, http.StatusMethodNotAllowed, "siem.METHOD", "")
		}
	case len(parts) == 1:
		switch r.Method {
		case http.MethodGet:
			h.get(w, parts[0])
		case http.MethodPut:
			h.replace(w, r, actor, parts[0])
		case http.MethodDelete:
			h.delete(w, r, actor, parts[0])
		default:
			w.Header().Set("Allow", "GET, PUT, DELETE")
			problem(w, http.StatusMethodNotAllowed, "siem.METHOD", "")
		}
	case len(parts) == 2 && (parts[1] == "pause" || parts[1] == "resume"):
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			problem(w, http.StatusMethodNotAllowed, "siem.METHOD", "")
			return
		}
		h.toggle(w, r, actor, parts[0], parts[1] == "resume")
	case len(parts) == 2 && (parts[1] == "validate" || parts[1] == "test"):
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			problem(w, http.StatusMethodNotAllowed, "siem.METHOD", "")
			return
		}
		h.action(w, actor, parts[0], parts[1])
	default:
		problem(w, http.StatusNotFound, "siem.NOT_FOUND", "")
	}
}

// globalAlerts: audit_export_off quando nenhum destino ligado recebe auditoria (BK-T65).
func globalAlerts(es []Entry) []string {
	for _, e := range es {
		if e.TakesAudit() {
			return nil
		}
	}
	return []string{"audit_export_off"}
}

func (h *handler) list(w http.ResponseWriter) {
	es := h.o.Store.List()
	out := response{Destinations: []view{}, Alerts: globalAlerts(es)}
	for _, e := range es {
		out.Destinations = append(out.Destinations, viewOf(e))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) get(w http.ResponseWriter, id string) {
	e, ok := h.o.Store.get(id)
	if !ok {
		problem(w, http.StatusNotFound, "siem.NOT_FOUND", "id")
		return
	}
	v := viewOf(e)
	w.Header().Set("ETag", etag(e.Version))
	writeJSON(w, http.StatusOK, response{Destination: &v})
}

func etag(v int64) string { return `"` + strconv.FormatInt(v, 10) + `"` }

func ifMatch(r *http.Request) (int64, bool) {
	s := strings.TrimSpace(r.Header.Get("If-Match"))
	if len(s) < 3 || s[0] != '"' || s[len(s)-1] != '"' {
		return 0, false
	}
	n, err := strconv.ParseInt(s[1:len(s)-1], 10, 64)
	return n, err == nil && n > 0
}

const maxBody = 64 << 10

func (h *handler) read(w http.ResponseWriter, r *http.Request) (syslog.Destination, *syslog.Problem, int) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return syslog.Destination{}, &syslog.Problem{Code: "siem.READ"}, http.StatusBadRequest
	}
	if len(b) > maxBody {
		return syslog.Destination{}, &syslog.Problem{Code: "siem.TOO_LARGE"}, http.StatusRequestEntityTooLarge
	}
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return syslog.Destination{}, &syslog.Problem{Code: "siem.JSON"}, http.StatusUnprocessableEntity
	}
	d, p := decode(m)
	if p != nil {
		return d, p, http.StatusUnprocessableEntity
	}
	d.Defaults()
	return d, nil, 0
}

// decode copia campo a campo; membro desconhecido ou de tipo errado é recusado (BK-T61).
func decode(m map[string]any) (syslog.Destination, *syslog.Problem) {
	var d syslog.Destination
	str := map[string]*string{"id": &d.ID, "name": &d.Name, "transport": &d.Transport, "host": &d.Host, "server_name": &d.ServerName,
		"ca_ref": &d.CARef, "client_cert_ref": &d.ClientCertRef, "client_key_ref": &d.ClientKeyRef, "format": &d.Format,
		"hostname": &d.Hostname, "min_severity": &d.MinSeverity}
	ints := map[string]*int{"port": &d.Port, "facility": &d.Facility, "pen": &d.PEN, "max_message": &d.MaxMessage, "queue_size": &d.QueueSize}
	bools := map[string]*bool{"enabled": &d.Enabled, "allow_plaintext": &d.AllowPlaintext, "bom": &d.BOM}
	lists := map[string]*[]string{"sources": &d.Sources, "types": &d.Types}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := m[k]
		bad := &syslog.Problem{Code: "siem.TYPE", Field: k}
		switch {
		case str[k] != nil:
			s, ok := v.(string)
			if !ok {
				return d, bad
			}
			*str[k] = s
		case ints[k] != nil:
			n, ok := v.(int64)
			if !ok || n < -1<<31 || n > 1<<31-1 {
				return d, bad
			}
			*ints[k] = int(n)
		case k == "spool_bytes":
			n, ok := v.(int64)
			if !ok {
				return d, bad
			}
			d.SpoolBytes = n
		case bools[k] != nil:
			b, ok := v.(bool)
			if !ok {
				return d, bad
			}
			*bools[k] = b
		case lists[k] != nil:
			a, ok := v.([]any)
			if !ok || len(a) > 64 {
				return d, bad
			}
			for _, x := range a {
				s, ok := x.(string)
				if !ok {
					return d, bad
				}
				*lists[k] = append(*lists[k], s)
			}
		default:
			return d, &syslog.Problem{Code: "siem.UNKNOWN_FIELD", Field: k}
		}
	}
	return d, nil
}

func (h *handler) hostAllowed(host string) bool {
	if len(h.o.AllowedHosts) == 0 {
		return true
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	for _, a := range h.o.AllowedHosts {
		a = strings.ToLower(a)
		if host == a || (strings.HasPrefix(a, ".") && strings.HasSuffix(host, a)) {
			return true
		}
	}
	return false
}

func (h *handler) check(d syslog.Destination) *syslog.Problem {
	if ps := d.Validate(h.o.Lab); len(ps) > 0 {
		return &ps[0]
	}
	if !h.hostAllowed(d.Host) {
		return &syslog.Problem{Code: "siem.HOST_NOT_ALLOWED", Field: "host"}
	}
	return nil
}

func (h *handler) refused(actor, id, op string) {
	h.o.Emit(telemetry.Raw{Source: "panel", Type: "panel.siem_change_refused", Outcome: "refused", Reason: "panel.REFUSED",
		At: h.o.Clock(), Attrs: map[string]any{"actor": actor, "destination": id, "op": op}})
}

func (h *handler) changed(actor, op string, before, after *Entry, all []Entry) {
	attrs := map[string]any{"actor": actor, "op": op}
	level := ""
	var id string
	switch {
	case after != nil:
		id = after.ID
		attrs["after"] = after.Digest()
		attrs["version"] = after.Version
		if len(after.Alerts()) > 0 {
			level = "warning"
		}
	case before != nil:
		id = before.ID
	}
	attrs["destination"] = id
	if before != nil {
		attrs["before"] = before.Digest()
		if after != nil {
			attrs["fields"] = strings.Join(syslog.ChangedFields(before.Destination, after.Destination), ",")
		}
	}
	if op == "delete" || len(globalAlerts(all)) > 0 {
		level = "warning"
	}
	ev := telemetry.Raw{Source: "panel", Type: "panel.siem_destination_changed", Outcome: "change",
		Reason: "panel." + strings.ToUpper(op), Level: level, At: h.o.Clock(), Attrs: attrs}
	if h.o.Announce != nil {
		h.o.Announce(ev) // no prazo ou não, a troca segue; o evento também fica na trilha encadeada
	} else {
		h.o.Emit(ev)
	}
	if h.o.Apply != nil {
		ds := make([]syslog.Destination, 0, len(all))
		for _, e := range all {
			ds = append(ds, e.Destination)
		}
		h.o.Apply(ds)
	}
}

func storeError(w http.ResponseWriter, err error) {
	switch err {
	case errExists:
		problem(w, http.StatusConflict, "siem.EXISTS", "id")
	case errTooMany:
		problem(w, http.StatusConflict, "siem.TOO_MANY", "")
	case errNotFound:
		problem(w, http.StatusNotFound, "siem.NOT_FOUND", "id")
	case errVersion:
		problem(w, http.StatusPreconditionFailed, "siem.VERSION", "If-Match")
	default:
		problem(w, http.StatusInternalServerError, "siem.STORE", "")
	}
}

func (h *handler) respond(w http.ResponseWriter, status int, e Entry) {
	v := viewOf(e)
	w.Header().Set("ETag", etag(e.Version))
	writeJSON(w, status, response{Destination: &v, Alerts: globalAlerts(h.o.Store.List())})
}

func (h *handler) create(w http.ResponseWriter, r *http.Request, actor string) {
	d, p, status := h.read(w, r)
	if p == nil {
		p = h.check(d)
		status = http.StatusUnprocessableEntity
	}
	if p != nil {
		h.refused(actor, d.ID, "create")
		problem(w, status, p.Code, p.Field)
		return
	}
	e, err := h.o.Store.put(d, 0, false)
	if err != nil {
		h.refused(actor, d.ID, "create")
		storeError(w, err)
		return
	}
	h.changed(actor, "create", nil, &e, h.o.Store.List())
	h.respond(w, http.StatusCreated, e)
}

func (h *handler) replace(w http.ResponseWriter, r *http.Request, actor, id string) {
	v, ok := ifMatch(r)
	if !ok {
		h.refused(actor, id, "replace")
		problem(w, http.StatusPreconditionRequired, "siem.IF_MATCH_REQUIRED", "If-Match")
		return
	}
	d, p, status := h.read(w, r)
	if p == nil && d.ID != id {
		p, status = &syslog.Problem{Code: "siem.ID", Field: "id"}, http.StatusUnprocessableEntity
	}
	if p == nil {
		p, status = h.check(d), http.StatusUnprocessableEntity
	}
	if p != nil {
		h.refused(actor, id, "replace")
		problem(w, status, p.Code, p.Field)
		return
	}
	before, _ := h.o.Store.get(id)
	e, err := h.o.Store.put(d, v, false)
	if err != nil {
		h.refused(actor, id, "replace")
		storeError(w, err)
		return
	}
	h.changed(actor, "replace", &before, &e, h.o.Store.List())
	h.respond(w, http.StatusOK, e)
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, actor, id string) {
	v, ok := ifMatch(r)
	if !ok {
		h.refused(actor, id, "delete")
		problem(w, http.StatusPreconditionRequired, "siem.IF_MATCH_REQUIRED", "If-Match")
		return
	}
	before, exists := h.o.Store.get(id)
	if !exists {
		storeError(w, errNotFound)
		return
	}
	if _, err := h.o.Store.put(before.Destination, v, true); err != nil {
		h.refused(actor, id, "delete")
		storeError(w, err)
		return
	}
	h.changed(actor, "delete", &before, nil, h.o.Store.List())
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) action(w http.ResponseWriter, actor, id, what string) {
	e, ok := h.o.Store.get(id)
	if !ok {
		problem(w, http.StatusNotFound, "siem.NOT_FOUND", "id")
		return
	}
	now := h.o.Clock()
	h.rateMu.Lock()
	last, seen := h.rate[actor]
	if seen && now.Sub(last) < time.Second {
		h.rateMu.Unlock()
		problem(w, http.StatusTooManyRequests, "siem.RATE_LIMITED", "")
		return
	}
	h.rate[actor] = now
	h.rateMu.Unlock()
	if !h.hostAllowed(e.Host) {
		problem(w, http.StatusUnprocessableEntity, "siem.HOST_NOT_ALLOWED", "host")
		return
	}
	var err error
	status, result := http.StatusOK, "ok"
	switch what {
	case "validate":
		if ps := e.Validate(h.o.Lab); len(ps) > 0 {
			err = errors.New(ps[0].Code)
		} else if h.o.Probe != nil {
			err = h.o.Probe(e.Destination)
		}
	case "test":
		status, result = http.StatusAccepted, "queued"
		if h.o.Test != nil {
			err = h.o.Test(id)
		}
	}
	if err != nil {
		status, result = http.StatusBadGateway, "failed"
	}
	h.o.Emit(telemetry.Raw{Source: "panel", Type: "panel.siem_test", Outcome: "info", Reason: "panel." + strings.ToUpper(what),
		At: now, Attrs: map[string]any{"actor": actor, "destination": id, "result": what + ":" + result}})
	writeJSON(w, status, response{Result: result})
}

// toggle pauses or resumes a destination: the same versioned change as a
// replace that only flips enabled, announced and audited as pause/resume.
func (h *handler) toggle(w http.ResponseWriter, r *http.Request, actor, id string, on bool) {
	op := "pause"
	if on {
		op = "resume"
	}
	v, ok := ifMatch(r)
	if !ok {
		h.refused(actor, id, op)
		problem(w, http.StatusPreconditionRequired, "siem.IF_MATCH_REQUIRED", "If-Match")
		return
	}
	before, exists := h.o.Store.get(id)
	if !exists {
		storeError(w, errNotFound)
		return
	}
	d := before.Destination
	d.Enabled = on
	e, err := h.o.Store.put(d, v, false)
	if err != nil {
		h.refused(actor, id, op)
		storeError(w, err)
		return
	}
	h.changed(actor, op, &before, &e, h.o.Store.List())
	h.respond(w, http.StatusOK, e)
}
