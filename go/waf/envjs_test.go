// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import "testing"

// O CRS recusa ".env" em qualquer ponto do caminho (regra 930130, lista de arquivos restritos), também em .env.js e
// .env.json, que o desvio para a jaula deixa passar (BK-TRAP24). Fica assim de propósito (BK-WAF69): um .env.js pode
// guardar segredo do servidor. A configuração pública do front com outro nome passa.
func TestEnvFilesInPathAreRestricted(t *testing.T) {
	const restricted = 930130
	enforce, sink := newInspector(t, ModeEnforce)
	monitor, msink := newInspector(t, ModeMonitor)
	logged := func(s *logSink) bool {
		for _, l := range s.lines {
			if m, ok := ParseWAFLine(l); ok && m.Rule == restricted {
				return true
			}
		}
		return false
	}
	for _, p := range []string{"/static/.env.js", "/.env.js", "/app/.env.json", "/static/%2eenv.js"} {
		sink.lines, msink.lines = nil, nil
		if v := enforce.Inspect(get(p)); !v.Block || v.Status != 403 || !logged(sink) {
			t.Errorf("enforce %s: %+v\n%s", p, v, sink.all())
		}
		if v := monitor.Inspect(get(p)); v.Block || !v.WouldBlock || !logged(msink) {
			t.Errorf("monitor %s: %+v\n%s", p, v, msink.all())
		}
	}
	for _, p := range []string{"/static/env.js", "/static/__env.js", "/static/env-config.js", "/config.js", "/downloads/data.zip"} {
		if v := enforce.Inspect(get(p)); v.Block || v.WouldBlock {
			t.Errorf("legitimate %s refused: %+v", p, v)
		}
	}
}
