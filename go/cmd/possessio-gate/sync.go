// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/l7"
)

// syncSetup é o sync do plano de controle montado a partir de POSSESSIO_SYNC_CONFIG (control-plane-sync §7).
// nil quando desligado: sem a variável, ou com "enabled": false no arquivo.
type syncSetup struct {
	cfg       *cpsync.Config
	floor     *cpsync.Floor
	baseline  *cpsync.State
	fetcher   *cpsync.HTTPFetcher
	pusher    *cpsync.HTTPPusher
	crl       *cpsync.CRLExtension
	telemetry *cpsync.Telemetry
	// postureRoot é a raiz da camada de runtime do possessio-l7 (challenge.postureRuntimeRoot): a postura de cada
	// bundle aplicado é escrita lá, e o desafio e o Envoy a leem (BK-O10). Vazio: a postura do bundle não é aplicada.
	postureRoot string
	runner      atomic.Pointer[cpsync.Runner]
	// cert e pool servem também à renovação da licença e ao relatório de uso (licensing §6), pelo mesmo mTLS.
	cert tls.Certificate
	pool *x509.CertPool
}

func loadSync(path, gateConfigText string, now time.Time) (*syncSetup, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // POSSESSIO_SYNC_CONFIG, do operador
	if err != nil {
		return nil, err
	}
	c, err := cpsync.ParseConfig(string(raw))
	if err != nil {
		return nil, err
	}
	if !c.Enabled {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := readInDir(c.ServerCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("CA do control plane sem certificado PEM")
	}
	s := &syncSetup{cfg: c, crl: cpsync.NewCRLExtension(), cert: cert, pool: pool}
	if s.fetcher, err = cpsync.NewHTTPFetcher(c.URL, cert, pool); err != nil {
		return nil, err
	}
	// a org vem do certificado do gate (BK-R10), nunca do arquivo nem da requisição
	if s.floor, err = cpsync.FloorFromJSON(c.Floor, s.fetcher.Org()); err != nil {
		return nil, err
	}
	if s.baseline, err = cpsync.BaselineFromGateConfig(gateConfigText); err != nil {
		return nil, errors.New("rotas de possessio-gate.json fora do esquema do bundle")
	}
	if c.Telemetry.Enabled {
		if s.pusher, err = cpsync.NewHTTPPusher(c.Telemetry.URL, cert, pool); err != nil {
			return nil, err
		}
		s.telemetry = cpsync.NewTelemetry(now)
	}
	return s, nil
}

// jwks usa o JWKS do bundle aplicado e, sem ele, a fonte local.
func (s *syncSetup) jwks(local func() (string, error)) func() (string, error) {
	return func() (string, error) {
		if r := s.runner.Load(); r != nil {
			if j := r.JWKS(); j != "" {
				return j, nil
			}
		}
		return local()
	}
}

type eventSink struct{ log *gate.JSONDecisionLog }

func (e eventSink) Event(kind string, fields map[string]string) {
	e.log.Event(gate.Event{At: time.Now(), Kind: kind, Fields: fields})
}

// start monta o executor (recarrega o bundle gravado antes de o gate atender) e começa os ciclos.
func (s *syncSetup) start(ctx context.Context, g *gate.Gate, audit *gate.JSONDecisionLog) error {
	changes, err := cpsync.OpenChangeLog(filepath.Join(s.cfg.StateDir, "changes.jsonl"))
	if err != nil {
		return err
	}
	r, err := cpsync.NewRunner(cpsync.RunnerOptions{Floor: s.floor, Baseline: s.baseline, Store: cpsync.NewStore(s.cfg.StateDir),
		Fetcher: s.fetcher, Target: g, Sink: eventSink{audit}, Changes: changes, CRL: s.crl, Clock: time.Now,
		Posture: postureWriter(s.postureRoot)})
	if err != nil {
		return err
	}
	s.runner.Store(r)
	go r.Run(ctx, s.cfg.Interval)
	if s.telemetry != nil {
		go cpsync.RunTelemetry(ctx, s.telemetry, s.pusher, s.cfg.Telemetry.Interval, time.Now)
	}
	return nil
}

// readInDir lê path (absoluto e limpo, cpsync.ParseConfig já conferiu) pela raiz do diretório que o contém: a leitura
// fica presa a esse diretório (os.Root recusa um link simbólico no nome que aponte para fora dele) e o nome lido é só
// o último componente do caminho que o operador declarou.
func readInDir(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("caminho não é absoluto e limpo")
	}
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // só leitura; nada a perder no fechamento
	return r.ReadFile(filepath.Base(path))
}

// postureWriter escreve a postura verificada na camada de runtime do l7, com o perfil de referência de paranoia.
func postureWriter(root string) func(cpsync.PostureSpec) error {
	if root == "" {
		return nil
	}
	return func(p cpsync.PostureSpec) error {
		posture := l7.Normal
		if p.Paranoia() {
			posture = l7.Paranoia
		}
		return l7.WriteRuntime(root, posture, l7.Reference(l7.Paranoia))
	}
}
