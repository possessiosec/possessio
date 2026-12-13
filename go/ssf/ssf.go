// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package ssf avisa o IdP do cliente pelo OpenID Shared Signals Framework (S-0059): quando o cadastro revoga um
// aparelho, o IdP recebe CAEP session-revoked e encerra as sessões do usuário; quando um aparelho novo é
// matriculado, recebe CAEP credential-change (create). Cada aviso é um Security Event Token (RFC 8417) assinado
// com a chave do serviço e entregue por push (RFC 8935). Desligado sem configuração; falha de entrega nunca
// desfaz a escrita no cadastro.
package ssf

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/keys"
	"possessiosec.com/possessio/go/server"
)

// Kind é o tipo de evento CAEP.
type Kind string

const (
	SessionRevoked Kind = "session-revoked"
	DeviceEnrolled Kind = "credential-change"
)

const caep = "https://schemas.openid.net/secevent/caep/event-type/"

const (
	// WellKnown é o caminho dos metadados do transmissor (SSF 1.0 §7.1).
	WellKnown = "/.well-known/ssf-configuration"
	// JWKSPath é onde o receptor busca a chave pública que assina os SETs.
	JWKSPath = "/.well-known/ssf-jwks.json"
	// MaxAttempts é o número de tentativas de entrega de cada SET a cada receptor.
	MaxAttempts = 6
	maxQueue    = 100_000
)

// Receiver é um destino de push (RFC 8935).
type Receiver struct {
	URL, Audience string
	// AuthorizationFile é o arquivo com o valor do cabeçalho Authorization, quando o receptor exige; o comando o lê
	// e põe em Authorization, que nunca vem do JSON.
	AuthorizationFile string
	Authorization     string
}

// Config do transmissor.
type Config struct {
	Issuer        string // origem pública deste serviço (iss dos SETs e base dos metadados)
	SubjectIssuer string // emissor dos tokens do IdP: o sujeito vai como iss_sub (iss deste emissor, sub do token)
	Receivers     []Receiver
	QueueSize     int // padrão 1000; cheia, descarta o mais antigo e conta
}

// Event é um aviso na fila.
type Event struct {
	Kind    Kind
	Subject string
	At      time.Time
}

// Stats são os contadores do transmissor, para o log e as métricas.
type Stats struct{ Queued, Delivered, Failed, Dropped uint64 }

// Transmitter implementa enroll.DeviceNotifier e entrega os SETs em segundo plano.
type Transmitter struct {
	cfg     Config
	signer  keys.Signer
	clock   func() time.Time
	client  *http.Client
	backoff func(attempt int) time.Duration

	mu   sync.Mutex
	q    []Event
	wake chan struct{}

	queued, delivered, failed, dropped atomic.Uint64
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

// ParseConfig lê a configuração (JSON estrito):
//
//	{"issuer":"https://enroll.example.com","subjectIssuer":"https://idp.example.com","queueSize":1000,
//	 "receivers":[{"url":"https://idp.example.com/ssf/push","audience":"https://idp.example.com",
//	               "authorizationFile":"/etc/possessio/ssf-idp.token"}]}
func ParseConfig(text string) (Config, error) {
	var c Config
	m, err := jsonstrict.ParseObject(text)
	if err != nil {
		return c, err
	}
	c.Issuer, _ = m["issuer"].(string)
	c.SubjectIssuer, _ = m["subjectIssuer"].(string)
	c.QueueSize = 1000
	if v, has := m["queueSize"]; has {
		n, ok := v.(int64)
		if !ok || n < 1 || n > maxQueue {
			return c, fmt.Errorf("ssf: queueSize entre 1 e %d", maxQueue)
		}
		c.QueueSize = int(n)
	}
	list, _ := m["receivers"].([]any)
	for _, x := range list {
		r, ok := x.(map[string]any)
		if !ok {
			return c, errors.New("ssf: receptor precisa ser objeto")
		}
		u, _ := r["url"].(string)
		a, _ := r["audience"].(string)
		f, _ := r["authorizationFile"].(string)
		c.Receivers = append(c.Receivers, Receiver{URL: u, Audience: a, AuthorizationFile: f})
	}
	return c, c.validate()
}

func (c Config) validate() error {
	switch {
	case !httpsURL(c.Issuer) || !httpsURL(c.SubjectIssuer):
		return errors.New("ssf: issuer e subjectIssuer precisam ser https")
	case len(c.Receivers) == 0 || len(c.Receivers) > 8:
		return errors.New("ssf: de 1 a 8 receptores")
	}
	seen := map[string]bool{}
	for _, r := range c.Receivers {
		if !httpsURL(r.URL) || r.Audience == "" || seen[r.URL] {
			return errors.New("ssf: receptor precisa de url https única e audience")
		}
		seen[r.URL] = true
	}
	return nil
}

func noRedirect(*http.Request, []*http.Request) error {
	return errors.New("ssf: redirecionamento recusado")
}

// New monta o transmissor. client nil: TLS com grupos híbridos oferecidos primeiro, 10 s, sem redirecionamento.
func New(c Config, s keys.Signer, clock func() time.Time, client *http.Client) (*Transmitter, error) {
	if c.QueueSize == 0 {
		c.QueueSize = 1000
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	if s == nil || clock == nil {
		return nil, errors.New("ssf: chave e relógio são obrigatórios")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: pqc.Prefer(&tls.Config{MinVersion: tls.VersionTLS12}), ResponseHeaderTimeout: 10 * time.Second}}
	}
	cl := *client
	cl.CheckRedirect = noRedirect
	return &Transmitter{cfg: c, signer: s, clock: clock, client: &cl, wake: make(chan struct{}, 1),
		backoff: func(a int) time.Duration { return min(time.Second<<a, time.Minute) }}, nil
}

// NewDevice avisa credential-change (create): o usuário ganhou um aparelho.
func (t *Transmitter) NewDevice(subject, _ string, _ []string) { t.enqueue(DeviceEnrolled, subject) }

// Revoked avisa session-revoked: o IdP encerra as sessões do usuário, inclusive as do aparelho revogado.
func (t *Transmitter) Revoked(subject, _ string, _ []string) { t.enqueue(SessionRevoked, subject) }

func (t *Transmitter) enqueue(k Kind, subject string) {
	if subject == "" || len(subject) > 255 {
		return
	}
	t.mu.Lock()
	if len(t.q) >= t.cfg.QueueSize {
		t.q = t.q[1:]
		t.dropped.Add(1)
	}
	t.q = append(t.q, Event{Kind: k, Subject: subject, At: t.clock()})
	t.mu.Unlock()
	t.queued.Add(1)
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *Transmitter) pending() []Event {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Event(nil), t.q...)
}

func (t *Transmitter) next() (Event, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.q) == 0 {
		return Event{}, false
	}
	e := t.q[0]
	t.q = t.q[1:]
	return e, true
}

// Stats devolve os contadores.
func (t *Transmitter) Stats() Stats {
	return Stats{Queued: t.queued.Load(), Delivered: t.delivered.Load(), Failed: t.failed.Load(), Dropped: t.dropped.Load()}
}

// Run entrega a fila até ctx acabar.
func (t *Transmitter) Run(ctx context.Context) {
	for {
		t.drain(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.wake:
		}
	}
}

func (t *Transmitter) drain(ctx context.Context) {
	for ctx.Err() == nil {
		e, ok := t.next()
		if !ok {
			return
		}
		for _, r := range t.cfg.Receivers {
			set, err := t.build(e, r)
			if err == nil {
				err = t.push(ctx, r, set)
			}
			if err != nil {
				t.failed.Add(1)
				continue
			}
			t.delivered.Add(1)
		}
	}
}

var errPermanent = errors.New("ssf: receptor recusou o SET")

func (t *Transmitter) push(ctx context.Context, r Receiver, set string) error {
	var err error
	for a := 0; a < MaxAttempts; a++ {
		if a > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(t.backoff(a)):
			}
		}
		if err = t.once(ctx, r, set); err == nil || errors.Is(err, errPermanent) {
			return err
		}
	}
	return err
}

func (t *Transmitter) once(ctx context.Context, r Receiver, set string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, strings.NewReader(set))
	if err != nil {
		return errPermanent
	}
	req.Header.Set("content-type", "application/secevent+jwt")
	req.Header.Set("accept", "application/json")
	if r.Authorization != "" {
		req.Header.Set("authorization", r.Authorization)
	}
	resp, err := t.client.Do(req) // receptor da configuração do operador, só https, sem redirecionamento
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	_ = resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusBadRequest: // RFC 8935 §2.3: o receptor não vai aceitar este SET
		return errPermanent
	}
	return fmt.Errorf("ssf: receptor respondeu %d", resp.StatusCode)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// build monta e assina o SET (RFC 8417, SSF 1.0, CAEP 1.0). Sem exp; sub_id iss_sub; só o evento, sem dado do
// aparelho (id, chave, certificado ou nome).
func (t *Transmitter) build(e Event, r Receiver) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	at := e.At
	if at.IsZero() {
		at = t.clock()
	}
	ts := strconv.FormatInt(at.Unix(), 10)
	var body string
	switch e.Kind {
	case SessionRevoked:
		body = `{"event_timestamp":` + ts + `,"initiating_entity":"system","reason_admin":{"en":"Device revoked in the device registry"}}`
	case DeviceEnrolled:
		body = `{"event_timestamp":` + ts + `,"initiating_entity":"user","change_type":"create","credential_type":"x509"}`
	default:
		return "", errors.New("ssf: evento desconhecido")
	}
	header := `{"alg":"ES256","typ":"secevent+jwt","kid":` + server.Quote(t.signer.KeyID()) + `}`
	claims := `{"iss":` + server.Quote(t.cfg.Issuer) + `,"iat":` + strconv.FormatInt(t.clock().Unix(), 10) +
		`,"jti":` + server.Quote(hex.EncodeToString(jti)) + `,"aud":` + server.Quote(r.Audience) +
		`,"sub_id":{"format":"iss_sub","iss":` + server.Quote(t.cfg.SubjectIssuer) + `,"sub":` + server.Quote(e.Subject) + `}` +
		`,"events":{` + server.Quote(caep+string(e.Kind)) + `:` + body + `}}`
	input := b64([]byte(header)) + "." + b64([]byte(claims))
	d := sha256.Sum256([]byte(input))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sig, err := t.signer.SignDigest(ctx, d[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64(sig), nil
}

// Handler serve os metadados do transmissor e a chave pública (só GET).
func (t *Transmitter) Handler() http.Handler {
	pub := t.signer.Public()
	raw, err := pub.Bytes()           // 0x04 || X || Y, 32 bytes cada em P-256
	if err != nil || len(raw) != 65 { // chave do próprio transmissor: só falha se a configuração estiver quebrada
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "ssf: transmitter key unusable", http.StatusInternalServerError)
		})
	}
	x, y := raw[1:33], raw[33:65]
	jwks := `{"keys":[{"kty":"EC","crv":"P-256","x":"` + b64(x) + `","y":"` + b64(y) + `","kid":` + server.Quote(t.signer.KeyID()) +
		`,"use":"sig","alg":"ES256"}]}`
	meta := `{"spec_version":"1_0","issuer":` + server.Quote(t.cfg.Issuer) + `,"jwks_uri":` + server.Quote(strings.TrimSuffix(t.cfg.Issuer, "/")+JWKSPath) +
		`,"delivery_methods_supported":["urn:ietf:rfc:8935"],"critical_subject_members":["iss","sub"]}`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var out string
		switch r.URL.Path {
		case WellKnown:
			out = meta
		case JWKSPath:
			out = jwks
		default:
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "max-age=300")
		_, _ = io.Copy(w, bytes.NewReader([]byte(out)))
	})
}

// ReceiverAuthorization devolve o Authorization configurado do receptor i (para conferência na partida).
func (t *Transmitter) ReceiverAuthorization(i int) string { return t.cfg.Receivers[i].Authorization }
