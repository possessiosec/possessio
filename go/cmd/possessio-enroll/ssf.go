// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"possessiosec.com/possessio/go/keys"
	"possessiosec.com/possessio/go/ssf"
)

// sharedSignals monta o aviso ao IdP do cliente (S-0059) a partir de POSSESSIO_SSF_CONFIG (JSON do operador) e
// POSSESSIO_SSF_KEY (referência de chave de go/keys: kms, vault, softkms; "generate" só no laboratório). nil sem
// POSSESSIO_SSF_CONFIG.
func sharedSignals(lookup func(string) (string, bool), lab bool, clock func() time.Time) (*ssf.Transmitter, error) {
	path, ok := lookup("POSSESSIO_SSF_CONFIG")
	if !ok || path == "" {
		return nil, nil
	}
	raw, err := readFile(path) // POSSESSIO_SSF_CONFIG, do operador
	if err != nil {
		return nil, err
	}
	c, err := ssf.ParseConfig(string(raw))
	if err != nil {
		return nil, err
	}
	for i, r := range c.Receivers {
		if r.AuthorizationFile == "" {
			continue
		}
		b, err := readFile(r.AuthorizationFile) // authorizationFile, do operador
		if err != nil {
			return nil, err
		}
		c.Receivers[i].Authorization = strings.TrimSpace(string(b))
	}
	spec, _ := lookup("POSSESSIO_SSF_KEY")
	if spec == "" {
		return nil, errors.New("POSSESSIO_SSF_KEY é obrigatório com POSSESSIO_SSF_CONFIG")
	}
	signer, err := keys.Open(spec, keys.Options{Lab: lab})
	if err != nil {
		return nil, err
	}
	return ssf.New(c, signer, clock, nil)
}

// withSSF põe os metadados e a chave pública do transmissor na frente da API pública.
func withSSF(tr *ssf.Transmitter, api http.Handler) http.Handler {
	if tr == nil {
		return api
	}
	meta := tr.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == ssf.WellKnown || r.URL.Path == ssf.JWKSPath {
			meta.ServeHTTP(w, r)
			return
		}
		api.ServeHTTP(w, r)
	})
}
