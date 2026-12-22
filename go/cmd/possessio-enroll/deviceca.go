// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/labca"
)

// errConfig é erro de configuração da CA de aparelhos: o serviço não sobe.
type errConfig struct {
	what string
	err  error
}

func (e *errConfig) Error() string {
	if e.err == nil {
		return e.what
	}
	return e.what + ": " + e.err.Error()
}

func (e *errConfig) Unwrap() error { return e.err }

func cfgErr(what string, err error) error { return &errConfig{what, err} }

// errKeyExposed é a chave da CA legível por grupo ou outros, ou fora de um arquivo comum.
var errKeyExposed = errors.New("chave da CA de aparelhos exposta")

// secretKeyFile confere a chave da CA de aparelhos antes de ler (compose.devices.yaml, BK-CD76): precisa existir, ser
// um arquivo comum (não link) e não ter permissão nenhuma para grupo e outros. O start.sh grava 0400 com o dono do
// contêiner; o segredo do Compose chega com o mesmo modo.
func secretKeyFile(path string) error {
	if path == "" {
		return errors.New("caminho vazio")
	}
	fi, err := os.Lstat(filepath.Clean(path))
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s não é um arquivo comum", errKeyExposed, path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s com modo %04o (use 0400)", errKeyExposed, path, fi.Mode().Perm())
	}
	return nil
}

// issuerFrom monta a CA de aparelhos pelo modo pedido em POSSESSIO_ENROLL_CA (getenv devolve o valor ou o padrão):
//
//	stepca  produção com step-ca (padrão);
//	file    produção sem step-ca: certificado da CA em arquivo e chave num segredo do host (0400, fora do contêiner),
//	        ambos gerados pelo deploy/container/devices.sh; a revogação é o estado no cadastro, que o gate confere a
//	        cada chamada, sem CRL (S-0006, compose-enroll fase A);
//	lab     CA local de laboratório, só com POSSESSIO_ENROLL_LAB=true.
//
// Devolve também o conjunto de certificados que confirmam o certificado de um aparelho.
func issuerFrom(lab bool, getenv func(k, d string) string, profile pki.DeviceProfile, clock func() time.Time) (pki.DeviceCertificateIssuer, func() *x509.Certificate, *x509.CertPool, error) {
	pool := x509.NewCertPool()
	switch mode := getenv("POSSESSIO_ENROLL_CA", "stepca"); mode {
	case "lab":
		if !lab {
			return nil, nil, nil, cfgErr("POSSESSIO_ENROLL_CA=lab só com POSSESSIO_ENROLL_LAB=true", nil)
		}
		var ca *labca.Issuer
		var err error
		if c, k := getenv("POSSESSIO_ENROLL_LAB_CA_CERT_FILE", ""), getenv("POSSESSIO_ENROLL_LAB_CA_KEY_FILE", ""); c != "" && k != "" {
			ca, err = labca.Load(c, k, profile)
		} else {
			ca, err = labca.Generate(clock(), 365*24*time.Hour, profile)
		}
		if err != nil {
			return nil, nil, nil, cfgErr("CA de laboratório", err)
		}
		if out := getenv("POSSESSIO_ENROLL_LAB_CA_OUT", ""); out != "" {
			if err := writeFile(out, ca.CAPEM()); err != nil { // certificado público da CA de laboratório
				return nil, nil, nil, cfgErr("gravar o certificado da CA de laboratório", err)
			}
		}
		log.Print("possessio-enroll: AVISO: CA de aparelhos LOCAL, só para laboratório")
		pool.AddCert(ca.CA())
		return ca, ca.CA, pool, nil
	case "file":
		cert, key := getenv("POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE", ""), getenv("POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE", "")
		if cert == "" {
			return nil, nil, nil, cfgErr("POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE é obrigatório com POSSESSIO_ENROLL_CA=file", nil)
		}
		if err := secretKeyFile(key); err != nil {
			return nil, nil, nil, cfgErr("POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE", err)
		}
		ca, err := labca.Load(cert, key, profile)
		if err != nil {
			return nil, nil, nil, cfgErr("CA de aparelhos em arquivo", err)
		}
		if now := clock(); now.Before(ca.CA().NotBefore) || now.After(ca.CA().NotAfter) {
			return nil, nil, nil, cfgErr("CA de aparelhos em arquivo fora da validade (devices.sh ensure estende)", nil)
		}
		pool.AddCert(ca.CA())
		return ca, ca.CA, pool, nil
	case "stepca":
		chain, err := pemCerts(getenv("POSSESSIO_ENROLL_DEVICE_CA_FILE", ""))
		if err != nil {
			return nil, nil, nil, cfgErr("POSSESSIO_ENROLL_DEVICE_CA_FILE (intermediária emissora, depois a raiz)", err)
		}
		for _, c := range chain {
			pool.AddCert(c)
		}
		key, err := ecKey(getenv("POSSESSIO_ENROLL_STEPCA_PROVISIONER_KEY_FILE", ""))
		if err != nil {
			return nil, nil, nil, cfgErr("POSSESSIO_ENROLL_STEPCA_PROVISIONER_KEY_FILE", err)
		}
		roots, err := pemCerts(getenv("POSSESSIO_ENROLL_STEPCA_ROOT_FILE", ""))
		if err != nil {
			return nil, nil, nil, cfgErr("POSSESSIO_ENROLL_STEPCA_ROOT_FILE", err)
		}
		caRoots := x509.NewCertPool()
		for _, c := range roots {
			caRoots.AddCert(c)
		}
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caRoots, MinVersion: tls.VersionTLS12}}}
		var signer crypto.Signer = key
		s, err := pki.NewStepCaIssuer(getenv("POSSESSIO_ENROLL_STEPCA_URL", ""), getenv("POSSESSIO_ENROLL_STEPCA_PROVISIONER", "possessio-enroll"),
			&key.PublicKey, signer, profile, client, clock)
		if err != nil {
			return nil, nil, nil, cfgErr("step-ca", err)
		}
		return s, func() *x509.Certificate { return chain[0] }, pool, nil
	default:
		return nil, nil, nil, cfgErr("POSSESSIO_ENROLL_CA precisa ser stepca, file ou lab (recebido "+fmt.Sprintf("%q", mode)+")", nil)
	}
}
