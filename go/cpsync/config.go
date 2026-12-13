// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"errors"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Config é o arquivo do sync no gate (POSSESSIO_SYNC_CONFIG). Sem o arquivo, ou com enabled false, o sync fica
// desligado e o gate usa só possessio-gate.json, como antes.
type Config struct {
	Enabled      bool
	URL          string
	CertFile     string
	KeyFile      string
	ServerCAFile string
	StateDir     string
	Interval     time.Duration
	Floor        map[string]any // lido por FloorFromJSON quando a org do certificado é conhecida
	Telemetry    TelemetryConfig
}

// TelemetryConfig é a telemetria upstream: desligada a menos que enabled seja true (BK-R16).
type TelemetryConfig struct {
	Enabled  bool
	URL      string
	Interval time.Duration
}

var errConfig = errors.New("cpsync: configuração do sync inválida")

// ParseConfig lê e valida. Membro desconhecido é recusado.
func ParseConfig(text string) (*Config, error) {
	m, err := jsonstrict.ParseObject(text)
	if err != nil || extra(m, set("enabled", "url", "certFile", "keyFile", "serverCaFile", "stateDir", "intervalSeconds", "floor", "telemetry")) {
		return nil, errConfig
	}
	c := &Config{Interval: 5 * time.Minute, Telemetry: TelemetryConfig{Interval: time.Hour}}
	if v, has := m["enabled"]; has {
		b, ok := v.(bool)
		if !ok {
			return nil, errConfig
		}
		c.Enabled = b
	}
	if !c.Enabled {
		return c, nil
	}
	var ok bool
	for k, dst := range map[string]*string{"url": &c.URL, "certFile": &c.CertFile, "keyFile": &c.KeyFile, "serverCaFile": &c.ServerCAFile, "stateDir": &c.StateDir} {
		if *dst, ok = m[k].(string); !ok || *dst == "" {
			return nil, errConfig
		}
	}
	if !strings.HasPrefix(c.URL, "https://") {
		return nil, errConfig
	}
	// arquivos e diretório do sync: caminho absoluto já na forma limpa, para que o gate não leia nada relativo ao
	// diretório em que foi iniciado nem um caminho com .. escondido
	for _, p := range []string{c.CertFile, c.KeyFile, c.ServerCAFile, c.StateDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return nil, errConfig
		}
	}
	if v, has := m["intervalSeconds"]; has {
		n, ok := v.(int64)
		if !ok || n < 10 || n > 86400 {
			return nil, errConfig
		}
		c.Interval = time.Duration(n) * time.Second
	}
	if c.Floor, ok = m["floor"].(map[string]any); !ok {
		return nil, errConfig
	}
	if _, err := FloorFromJSON(c.Floor, "probe"); err != nil {
		return nil, err
	}
	if v, has := m["telemetry"]; has {
		t, ok := v.(map[string]any)
		if !ok || extra(t, set("enabled", "url", "intervalSeconds")) {
			return nil, errConfig
		}
		if e, has := t["enabled"]; has {
			if c.Telemetry.Enabled, ok = e.(bool); !ok {
				return nil, errConfig
			}
		}
		if c.Telemetry.Enabled {
			if c.Telemetry.URL, ok = t["url"].(string); !ok || !strings.HasPrefix(c.Telemetry.URL, "https://") {
				return nil, errConfig
			}
			if v, has := t["intervalSeconds"]; has {
				n, ok := v.(int64)
				if !ok || n < 60 || n > 86400 {
					return nil, errConfig
				}
				c.Telemetry.Interval = time.Duration(n) * time.Second
			}
		}
	}
	return c, nil
}
