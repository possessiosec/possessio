// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/internal/pqc"
	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/secretref"
)

// SenderOptions configura um Sender.
type SenderOptions struct {
	Secrets      secretref.Resolver
	Lab          bool
	Drops        *telemetry.Drops
	SpoolDir     string // o spool do destino fica em SpoolDir/<id>
	MinBackoff   time.Duration
	MaxBackoff   time.Duration
	WriteTimeout time.Duration
	ProcID       string
}

// Stats são os contadores de um destino.
type Stats struct {
	Sent, Spooled, Queued int64
	Connected             bool
}

// Sender é um destino: fila própria, spool próprio, reconexão com recuo (BK-T32, BK-T53). É um telemetry.Sink.
type Sender struct {
	d       Destination
	o       SenderOptions
	tlsCfg  *tls.Config
	q       chan telemetry.Event
	sp      *spool
	conn    net.Conn
	fails   int
	retryAt time.Time
	done    chan struct{}
	once    sync.Once
	started atomic.Bool
	sent    atomic.Int64
	spooled atomic.Int64
	up      atomic.Bool
	pending atomic.Int64 // aceitos e ainda nem enviados nem no spool
}

// NewSender valida o destino, resolve as referências de TLS e abre o spool.
func NewSender(d Destination, o SenderOptions) (*Sender, error) {
	d.Defaults()
	if ps := d.Validate(o.Lab); len(ps) > 0 {
		return nil, errors.New("syslog: invalid destination: " + ps[0].Code + " " + ps[0].Field)
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = time.Minute
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = 5 * time.Second
	}
	if o.Drops == nil {
		o.Drops = &telemetry.Drops{}
	}
	// A fila é alocada pelo tamanho configurado: fora de 1..MaxQueue recusa, mesmo sem passar pelo Validate.
	if d.QueueSize < 1 || d.QueueSize > MaxQueue {
		return nil, errors.New("syslog: queue_size fora de 1..1000000")
	}
	s := &Sender{d: d, o: o, q: make(chan telemetry.Event, d.QueueSize), done: make(chan struct{})}
	if d.Transport == "tls" {
		cfg, err := tlsConfig(d, o.Secrets)
		if err != nil {
			return nil, err
		}
		s.tlsCfg = cfg
	}
	if d.Transport != "udp" {
		if o.SpoolDir == "" {
			return nil, errors.New("syslog: spool directory required")
		}
		sp, err := openSpool(filepath.Join(o.SpoolDir, d.ID), d.SpoolBytes)
		if err != nil {
			return nil, err
		}
		s.sp = sp
		s.spooled.Store(int64(sp.records()))
	}
	return s, nil
}

func tlsConfig(d Destination, sec secretref.Resolver) (*tls.Config, error) {
	// O SIEM é de terceiro: híbrido primeiro, clássico aceito (BK-PQ05).
	cfg := pqc.Prefer(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: d.ServerName})
	if cfg.ServerName == "" {
		cfg.ServerName = d.Host
	}
	if d.CARef != "" || d.ClientCertRef != "" {
		if sec == nil {
			return nil, errors.New("syslog: no secret resolver")
		}
	}
	if d.CARef != "" {
		pem, err := sec.Resolve(d.CARef)
		if err != nil {
			return nil, errors.New("syslog: ca_ref: " + err.Error())
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("syslog: ca_ref holds no certificate")
		}
		cfg.RootCAs = pool
	}
	if d.ClientCertRef != "" {
		c, err1 := sec.Resolve(d.ClientCertRef)
		k, err2 := sec.Resolve(d.ClientKeyRef)
		if err1 != nil || err2 != nil {
			return nil, errors.New("syslog: client certificate reference unreadable")
		}
		pair, err := tls.X509KeyPair(c, k)
		if err != nil {
			return nil, errors.New("syslog: client certificate and key do not match")
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

// Name é o ID do destino.
func (s *Sender) Name() string { return s.d.ID }

// Destination devolve a configuração em uso.
func (s *Sender) Destination() Destination { return s.d }

// Offer aplica os filtros e enfileira sem bloquear.
func (s *Sender) Offer(e telemetry.Event) bool {
	if !s.d.Accepts(e) {
		return true
	}
	defer func() { _ = recover() }() // fila fechada no Close
	s.pending.Add(1)
	select {
	case s.q <- e:
		return true
	default:
		s.pending.Add(-1)
		s.o.Drops.Add(s.d.ID, "queue_full", 1)
		return false
	}
}

// Stats devolve os contadores.
func (s *Sender) Stats() Stats {
	return Stats{Sent: s.sent.Load(), Spooled: s.spooled.Load(), Queued: int64(len(s.q)), Connected: s.up.Load()}
}

// Start liga a goroutine do destino.
func (s *Sender) Start() {
	if s.started.Swap(true) {
		return
	}
	go s.loop()
}

// Close para; o que ainda está na fila vai para o spool (UDP: perdido e contado).
func (s *Sender) Close() {
	s.once.Do(func() { close(s.q) })
	if s.started.Load() {
		<-s.done
	}
}

func (s *Sender) loop() {
	defer close(s.done)
	tick := time.NewTicker(s.o.MinBackoff)
	defer tick.Stop()
	for {
		select {
		case e, ok := <-s.q:
			if !ok {
				s.shutdown()
				return
			}
			s.handle(e)
			s.pending.Add(-1)
		case <-tick.C:
			if s.sp != nil && !s.sp.empty() {
				s.drain()
			}
		}
	}
}

func (s *Sender) shutdown() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.up.Store(false)
	}
}

func (s *Sender) handle(e telemetry.Event) {
	msg, err := Format(e, s.d, s.o.ProcID)
	if err != nil {
		s.o.Drops.Add(s.d.ID, "format", 1)
		return
	}
	if s.d.Transport == "udp" {
		s.sendUDP(msg)
		return
	}
	if len(msg) > s.d.MaxMessage {
		s.o.Drops.Add(s.d.ID, "too_large", 1)
		return
	}
	if !s.sp.empty() {
		s.toSpool(msg)
		s.drain()
		return
	}
	if time.Now().Before(s.retryAt) {
		s.toSpool(msg)
		return
	}
	if err := s.write(msg); err != nil {
		s.fail()
		s.toSpool(msg)
		return
	}
	s.sent.Add(1)
}

func (s *Sender) toSpool(msg []byte) {
	lost, err := s.sp.add(msg)
	if lost > 0 {
		s.o.Drops.Add(s.d.ID, "spool_full", uint64(lost))
	}
	if err != nil {
		s.o.Drops.Add(s.d.ID, "spool_write", 1)
	}
	s.spooled.Store(int64(s.sp.records()))
}

func (s *Sender) drain() {
	if time.Now().Before(s.retryAt) {
		return
	}
	for {
		msg, err := s.sp.peek()
		if err != nil {
			s.spooled.Store(int64(s.sp.records()))
			return
		}
		if err := s.write(msg); err != nil {
			s.fail()
			return
		}
		s.sp.ack()
		s.sent.Add(1)
		s.spooled.Store(int64(s.sp.records()))
	}
}

func (s *Sender) fail() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
	s.up.Store(false)
	s.fails++
	d := s.o.MinBackoff << min(s.fails-1, 16)
	if d > s.o.MaxBackoff || d <= 0 {
		d = s.o.MaxBackoff
	}
	// jitter de até 50 %, uniforme em [0, d/2]; d > 0 aqui (MinBackoff e MaxBackoff > 0 desde New)
	if j, err := rand.Int(rand.Reader, big.NewInt(int64(d/2)+1)); err == nil {
		d += time.Duration(j.Int64())
	}
	s.retryAt = time.Now().Add(d)
}

func (s *Sender) addr() string {
	return net.JoinHostPort(trimBrackets(s.d.Host), strconv.Itoa(s.d.Port))
}

func trimBrackets(h string) string {
	if len(h) > 1 && h[0] == '[' && h[len(h)-1] == ']' {
		return h[1 : len(h)-1]
	}
	return h
}

func (s *Sender) dial() (net.Conn, error) {
	dl := &net.Dialer{Timeout: 5 * time.Second}
	if s.d.Transport == "tls" {
		return tls.DialWithDialer(dl, "tcp", s.addr(), s.tlsCfg)
	}
	return dl.Dial("tcp", s.addr())
}

// write manda uma mensagem com contagem de octetos (RFC 6587 §3.4.1; RFC 5425 §4.3).
func (s *Sender) write(msg []byte) error {
	if s.conn == nil {
		c, err := s.dial()
		if err != nil {
			return err
		}
		s.conn = c
		s.up.Store(true)
	}
	frame := append([]byte(strconv.Itoa(len(msg))+" "), msg...)
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.o.WriteTimeout)); err != nil { // sem prazo, a escrita pode travar
		return err
	}
	if _, err := s.conn.Write(frame); err != nil {
		return err
	}
	s.fails = 0
	return nil
}

func (s *Sender) sendUDP(msg []byte) {
	if len(msg) > s.d.MaxMessage {
		msg = msg[:s.d.MaxMessage]
		s.o.Drops.Add(s.d.ID, "truncated", 1)
	}
	if s.conn == nil {
		c, err := net.Dial("udp", s.addr())
		if err != nil {
			s.o.Drops.Add(s.d.ID, "udp", 1)
			return
		}
		s.conn = c
	}
	if _, err := s.conn.Write(msg); err != nil {
		s.o.Drops.Add(s.d.ID, "udp", 1)
		_ = s.conn.Close()
		s.conn = nil
		return
	}
	s.sent.Add(1)
}

// Probe valida o destino e, para TCP e TLS, conecta e faz o handshake (BK-T60 validate).
func Probe(d Destination, sec secretref.Resolver, lab bool, timeout time.Duration) error {
	d.Defaults()
	if ps := d.Validate(lab); len(ps) > 0 {
		return errors.New(ps[0].Code)
	}
	if d.Transport == "udp" {
		return nil
	}
	dl := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(trimBrackets(d.Host), strconv.Itoa(d.Port))
	if d.Transport == "tcp" {
		c, err := dl.Dial("tcp", addr)
		if err != nil {
			return err
		}
		return c.Close()
	}
	cfg, err := tlsConfig(d, sec)
	if err != nil {
		return err
	}
	c, err := tls.DialWithDialer(dl, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	return c.Close()
}
