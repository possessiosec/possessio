// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Cabeçalhos que o gate manda à zona.
const (
	SessionHeader = "possessio-deceive-session"
	SourceHeader  = "possessio-deceive-source"
	JA4Header     = "possessio-deceive-ja4"
	SignalHeader  = "possessio-deceive-signal"
)

// readTimeout limita a leitura do pedido inteiro, corpo incluído: quem manda o corpo devagar não segura a vaga lendo.
// A demora proposital da zona fica na escrita da resposta, que não tem tempo-limite.
var readTimeout = 15 * time.Second

var reSession = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

var notFoundBody = []byte(`{"error":"not_found"}`)

// Server é o servidor HTTP de referência da zona (biblioteca padrão). Fica atrás do gate, na rede isolada: só o
// gate o alcança, e o gate manda o id opaco da sessão em SessionHeader. Sem esse cabeçalho, 404. Sem vaga, 503
// imediato (BK-V13). Só escuta; não abre conexão de saída.
type Server struct {
	ln  net.Listener
	srv *http.Server
}

// Start escuta em addr (por exemplo, "127.0.0.1:0"). sleep é trocável nos testes (time.Sleep em produção).
func Start(addr string, z *Zone, capacity *CapacityLimiter, sleep func(time.Duration)) (*Server, error) {
	return StartRecording(addr, z, capacity, sleep, nil, 0)
}

// RecordedRequest é o pedido desviado como o cofre de evidências o recebe (S-0043, BK-EV01): aqui pode haver corpo,
// porque é tráfego do atacante dentro da zona falsa. O corpo vem cortado em maxBody bytes (Truncated).
type RecordedRequest struct {
	At        time.Time
	Method    string
	Target    string
	Headers   [][2]string
	Body      []byte
	Truncated bool
}

// Recorder recebe cada pedido desviado e a resposta da zona. Falha ou pânico aqui nunca muda a resposta.
type Recorder interface {
	Record(session string, req RecordedRequest, resp FakeResponse)
}

// StartRecording é Start com o gravador do cofre de evidências: cada pedido (corpo até maxBody bytes) e a resposta
// vão para rec antes de a resposta sair. rec nil grava nada.
func StartRecording(addr string, z *Zone, capacity *CapacityLimiter, sleep func(time.Duration), rec Recorder, maxBody int) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if maxBody <= 0 {
		maxBody = 64 << 10
	}
	srv := &http.Server{
		Handler:           Handler(z, capacity, sleep, rec, maxBody),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       readTimeout,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          nil,
	}
	go func() { _ = srv.Serve(ln) }()
	return &Server{ln: ln, srv: srv}, nil
}

// Handler é o tratamento HTTP da zona sem o servidor, para quem já tem o próprio (o subdomínio isca, S-0066, que
// põe o id da sessão a partir do endereço do cliente antes de chamar a zona). As mesmas regras de Start: sem
// SessionHeader válido, 404; sem vaga, 503 imediato. maxBody <= 0 vale 64 KiB.
func Handler(z *Zone, capacity *CapacityLimiter, sleep func(time.Duration), rec Recorder, maxBody int) http.Handler {
	if maxBody <= 0 {
		maxBody = 64 << 10
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handle(w, r, z, capacity, sleep, rec, maxBody) })
}

// Addr é o endereço em que o servidor escuta.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Stop fecha o servidor e as conexões presas.
func (s *Server) Stop() { _ = s.srv.Close() }

func handle(w http.ResponseWriter, r *http.Request, z *Zone, capacity *CapacityLimiter, sleep func(time.Duration), rec Recorder, maxBody int) {
	defer func() { _ = recover() }() // atacante que fecha a conexão no meio é normal aqui
	session := r.Header.Get(SessionHeader)
	if !reSession.MatchString(session) {
		send(w, 404, notFoundBody, false)
		return
	}
	source := r.Header.Get(SourceHeader)
	if source == "" {
		source = "unknown"
	}
	permit, ok := capacity.TryAcquire(source)
	if !ok {
		send(w, 503, closedBody, true)
		return
	}
	defer permit.Close()
	path := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	// corpo do atacante, só até o teto: serve à marca de valor mascarado e ao cofre de evidências, lido uma vez
	body, cut := readBody(r, maxBody)
	h := z.Handle(ZoneRequest{SessionID: session, Source: source, JA4: r.Header.Get(JA4Header), Signal: r.Header.Get(SignalHeader),
		Method: r.Method, PathAndQuery: path, Accept: r.Header.Get("Accept"), Prior: r.Header.Get(PriorHeader),
		UserAgent: r.Header.Get("user-agent"), Decoy: r.Header.Get(DecoyHeader), Body: body})
	if rec != nil {
		record(rec, session, r, path, body, cut, h.Response)
	}
	drip := fitDrip(h.Plan.DripBytesPerSecond, len(h.Response.Body), h.Plan.Latency)
	// bomba de compressão só no transporte (BK-TRAP22): depois de gravar o conteúdo real no cofre, troca o corpo por
	// um gzip que infla até um teto na memória de quem descomprime. Mandamos o corpo pequeno de uma vez.
	if sq := z.Squeeze(); sq != nil {
		if squeezed, ok := sq.Apply(r.Header.Get("Accept-Encoding"), h.Response); ok {
			h.Response, drip = squeezed, 0
		}
	}
	sleep(h.Plan.Latency)
	for k, v := range h.Response.Headers {
		w.Header().Set(k, v)
	}
	if drip <= 0 {
		w.Header().Set("content-length", strconv.Itoa(len(h.Response.Body)))
	}
	w.WriteHeader(h.Response.Status)
	_ = Drip(w, h.Response.Body, drip, sleep)
}

func send(w http.ResponseWriter, status int, body []byte, closeConn bool) {
	w.Header().Set("content-type", "application/json")
	w.Header().Set("content-length", strconv.Itoa(len(body)))
	if closeConn {
		w.Header().Set("connection", "close")
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// record entrega o pedido e a resposta ao gravador; nada daqui volta para a resposta.
// readBody lê o corpo do atacante uma vez, só até o teto; a zona inspeciona e o cofre grava a mesma cópia.
func readBody(r *http.Request, maxBody int) ([]byte, bool) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, int64(maxBody)+1))
	if len(body) > maxBody {
		return body[:maxBody], true
	}
	return body, false
}

func record(rec Recorder, session string, r *http.Request, target string, body []byte, cut bool, resp FakeResponse) {
	defer func() { _ = recover() }()
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	var hs [][2]string
	for _, k := range names {
		for _, v := range r.Header[k] {
			hs = append(hs, [2]string{strings.ToLower(k), v})
		}
	}
	rec.Record(session, RecordedRequest{At: time.Now().UTC(), Method: r.Method, Target: target, Headers: hs, Body: body, Truncated: cut}, resp)
}
