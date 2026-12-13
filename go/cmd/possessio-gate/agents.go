// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"log"
	"time"

	"possessiosec.com/possessio/go/botauth"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

// agents é a conferência de agentes de IA que assinam os pedidos (S-0058). O diretório de chaves é um arquivo
// local (o possessio-agents fetch o atualiza fora do gate); o gate nunca busca chave pela rede no caminho do pedido.
type agents struct {
	v    *botauth.Verifier
	path string
}

// newAgents monta a conferência com o bloco agents ligado; nil com ele desligado. Diretório inválido na partida
// impede o gate de subir: ligado sem chaves, o operador acharia que confere.
func newAgents(c gate.AgentsConfig, clock server.Clock, replay server.ReplayCache) (*agents, error) {
	if c.Mode == "off" {
		return nil, nil
	}
	text, err := readInDir(c.Directory) // agents.directory, do operador: absoluto e limpo
	if err != nil {
		return nil, err
	}
	d, err := botauth.ParseDirectory(string(text))
	if err != nil {
		return nil, err
	}
	v, err := botauth.New(botauth.Config{Clock: clock, Replay: replay, MaxAge: c.MaxAge}, d)
	if err != nil {
		return nil, err
	}
	return &agents{v: v, path: c.Directory}, nil
}

// reload relê o diretório; arquivo ilegível ou inválido mantém o último bom e avisa.
func (a *agents) reload() bool {
	text, err := readInDir(a.path)
	if err == nil {
		var d *botauth.Directory
		if d, err = botauth.ParseDirectory(string(text)); err == nil {
			a.v.SetDirectory(d)
			return true
		}
	}
	log.Printf("possessio-gate: diretório de agentes %s não recarregado, segue o último bom: %v", a.path, err)
	return false
}

func (a *agents) run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.reload()
		}
	}
}
