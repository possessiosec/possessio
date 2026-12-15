// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"

	"possessiosec.com/possessio/go/bsig"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// browserSig monta a assinatura do navegador (S-0046) a partir de POSSESSIO_BSIG_CONFIG (JSON do operador) e
// POSSESSIO_BSIG_TICKET_KEY (base64url, ≥ 32 bytes, igual em todas as réplicas). nil sem POSSESSIO_BSIG_CONFIG.
//
//	{"sessionCookies": ["SESSIONID"], "sessionHeaders": ["authorization"], "sessionCookiePath": "/",
//	 "appWorkers": ["/sw.js"], "crossOrigins": ["https://api.example.com"], "insecureCookies": false}
//
// sessionHeaders (opcional): cabeçalhos que levam a credencial de sessão da aplicação, como o Authorization de
// uma aplicação de página única; ficam vinculados à chave do navegador como os cookies (BK-BS34).
//
// insecureCookies (cookies sem Secure) só é aceito no laboratório, para http://localhost.
func browserSig(lookup func(string) (string, bool), lab bool, clock server.Clock, replay server.ReplayCache) (*bsig.Service, error) {
	path, ok := lookup("POSSESSIO_BSIG_CONFIG")
	if !ok || path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // POSSESSIO_BSIG_CONFIG, do operador
	if err != nil {
		return nil, err
	}
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, err
	}
	strs := func(k string) ([]string, error) {
		v, has := m[k]
		if !has || v == nil {
			return nil, nil
		}
		l, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("%s não é lista", k)
		}
		out := make([]string, 0, len(l))
		for _, x := range l {
			s, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("%s tem item que não é texto", k)
			}
			out = append(out, s)
		}
		return out, nil
	}
	c := bsig.Config{Clock: clock, Replay: replay}
	if c.SessionCookies, err = strs("sessionCookies"); err != nil {
		return nil, err
	}
	if c.SessionHeaders, err = strs("sessionHeaders"); err != nil {
		return nil, err
	}
	if c.AppWorkers, err = strs("appWorkers"); err != nil {
		return nil, err
	}
	if c.CrossOrigins, err = strs("crossOrigins"); err != nil {
		return nil, err
	}
	c.SessionCookiePath, _ = m["sessionCookiePath"].(string)
	if b, _ := m["insecureCookies"].(bool); b {
		if !lab {
			return nil, fmt.Errorf("insecureCookies só no laboratório")
		}
		c.Insecure = true
	}
	if v, _ := lookup("POSSESSIO_BSIG_TICKET_KEY"); v != "" {
		k, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(k) < 32 {
			return nil, fmt.Errorf("POSSESSIO_BSIG_TICKET_KEY precisa ser base64url sem padding com ao menos 32 bytes")
		}
		c.TicketKey = k
	}
	return bsig.New(c)
}
