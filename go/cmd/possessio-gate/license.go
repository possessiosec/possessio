// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"

	"possessiosec.com/possessio/go/cpsync"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/license"
)

// setupLicense monta a licença e a medição (licensing §6):
//   - POSSESSIO_LICENSE_DIR: diretório de estado (token e uso do mês, 0600); sem ele nada é gravado;
//   - POSSESSIO_LICENSE_FILE: token de ativação entregue pelo registro (ativação manual);
//   - POSSESSIO_LICENSE_URL e POSSESSIO_USAGE_URL: renovação do token e relatório de uso, só com o sync ligado,
//     pelo mesmo certificado mTLS do gate.
//
// Nenhum erro de token derruba o gate: token ruim vira aviso e o gate sobe protegendo igual (BK-LC01). Só um
// ambiente inconsistente (URL sem o sync, URL que não é https) recusa subir, como qualquer erro de configuração.
func setupLicense(lookup func(string) (string, bool), s *syncSetup, sink license.Sink, origin func(string) string) (*license.Manager, error) {
	roots, err := license.EmbeddedRoots()
	if err != nil {
		return nil, err
	}
	o := license.Options{Roots: roots, Sink: sink, Origin: origin}
	if dir, ok := lookup("POSSESSIO_LICENSE_DIR"); ok && dir != "" {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
			return nil, errors.New("POSSESSIO_LICENSE_DIR precisa ser absoluto e limpo")
		}
		o.StateDir = dir
	}
	renewURL, _ := lookup("POSSESSIO_LICENSE_URL")
	usageURL, _ := lookup("POSSESSIO_USAGE_URL")
	if (renewURL != "" || usageURL != "") && s == nil {
		return nil, errors.New("POSSESSIO_LICENSE_URL e POSSESSIO_USAGE_URL usam o mTLS do sync: ligue POSSESSIO_SYNC_CONFIG")
	}
	if renewURL != "" {
		f, err := cpsync.NewHTTPFetcher(renewURL, s.cert, s.pool)
		if err != nil {
			return nil, err
		}
		o.Renew = f
	}
	if usageURL != "" {
		p, err := cpsync.NewHTTPPusher(usageURL, s.cert, s.pool)
		if err != nil {
			return nil, err
		}
		o.Report = p
	}
	if s != nil {
		o.Gate = s.fetcher.Org()
	}
	m := license.NewManager(o)
	if path, ok := lookup("POSSESSIO_LICENSE_FILE"); ok && path != "" {
		if err := m.LoadTokenFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("possessio-gate: token de licença recusado (%s); o gate protege igual, sem serviço pago", license.ReasonOf(err))
		}
	}
	if s != nil {
		// o serviço da Possessio decide o que entrega a partir do token; a verificação do bundle não muda (BK-LC31)
		s.fetcher.SetHeader("possessio-license", m.Token)
	}
	return m, nil
}

// routeOrigin resolve a origem da rota pela configuração em vigor do gate (que o bundle do sync pode trocar).
func routeOrigin(ref *atomic.Pointer[gate.Gate]) func(string) string {
	return func(id string) string {
		g := ref.Load()
		if g == nil {
			return ""
		}
		c := g.Config()
		for _, r := range c.Routes {
			if r.ID == id {
				return r.Origin
			}
		}
		if id == "default" {
			return c.DefaultOrigin
		}
		return ""
	}
}
