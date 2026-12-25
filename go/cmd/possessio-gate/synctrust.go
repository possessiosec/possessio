// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"possessiosec.com/possessio/go/cpsync"
)

// syncTrust é `possessio-gate sync-trust -config POSSESSIO_SYNC_CONFIG -out arquivo` (BK-CO39): grava só as chaves
// públicas do piso (raízes, segundas partes, algoritmos) e a org do certificado do gate, para a console conferir a
// assinatura do bundle aplicado sem receber a configuração do sync. Lê o certificado, nunca a chave do gate.
func syncTrust(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync-trust", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "POSSESSIO_SYNC_CONFIG do gate")
	out := fs.String("out", "", "arquivo de confiança pública que a console lê (-sync-trust)")
	if err := fs.Parse(args); err != nil || *cfgPath == "" || *out == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: possessio-gate sync-trust -config POSSESSIO_SYNC_CONFIG -out FILE")
		return 2
	}
	text, err := buildSyncTrust(*cfgPath)
	if err == nil {
		err = writePublic(*out, text)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sync-trust:", err)
		return 1
	}
	return 0
}

// buildSyncTrust lê a configuração do sync e o certificado do gate e devolve o arquivo de confiança.
func buildSyncTrust(cfgPath string) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(cfgPath)) // POSSESSIO_SYNC_CONFIG, do operador
	if err != nil {
		return "", err
	}
	c, err := cpsync.ParseConfig(string(raw))
	if err != nil {
		return "", err
	}
	if !c.Enabled {
		return "", errors.New("sync desligado: sem piso para exportar")
	}
	certPEM, err := readInDir(c.CertFile)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", errors.New("certFile sem certificado PEM")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", err
	}
	org, err := cpsync.OrgFromCertificate(cert)
	if err != nil {
		return "", err
	}
	return cpsync.PublicTrust(c, org)
}

// writePublic grava por arquivo temporário e rename na mesma pasta, 0644: o conteúdo é público e a console lê com
// outro usuário.
func writePublic(path, text string) error {
	path = filepath.Clean(path)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sync-trust-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // depois do rename não existe mais
	if _, err := tmp.WriteString(text); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
