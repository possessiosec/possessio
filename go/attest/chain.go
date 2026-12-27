// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"bytes"
	"crypto/x509"
	"errors"
	"time"
)

// maxChain é o maior número de certificados aceito numa evidência.
const maxChain = 10

// anchors guarda as raízes configuradas (BK-B18): nunca o pool do sistema.
type anchors struct {
	roots []*x509.Certificate
	pool  *x509.CertPool
}

func newAnchors(roots []*x509.Certificate) (*anchors, error) {
	if len(roots) == 0 {
		return nil, errors.New("ao menos uma raiz configurada")
	}
	a := &anchors{pool: x509.NewCertPool()}
	for _, r := range roots {
		if r == nil {
			return nil, errors.New("raiz nula")
		}
		a.roots = append(a.roots, r)
		a.pool.AddCert(r)
	}
	return a, nil
}

func (a *anchors) isRoot(c *x509.Certificate) bool {
	for _, r := range a.roots {
		if bytes.Equal(r.Raw, c.Raw) {
			return true
		}
	}
	return false
}

// parseChain lê a cadeia (folha primeiro).
func parseChain(ders [][]byte) ([]*x509.Certificate, error) {
	if len(ders) == 0 || len(ders) > maxChain {
		return nil, refuse(Malformed)
	}
	out := make([]*x509.Certificate, 0, len(ders))
	for _, d := range ders {
		if len(d) == 0 {
			return nil, refuse(Malformed)
		}
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, refuse(Malformed)
		}
		out = append(out, c)
	}
	return out, nil
}

// reissued diz se c é outra emissão autoassinada de uma raiz configurada: mesmo nome e mesma chave pública. O Google
// reemitiu a raiz RSA da Key Attestation com novas validades, e o aparelho guarda a emissão da fábrica (moto g22, 2021).
// Serve só para tirar a cópia do fim da evidência: a âncora, com o prazo dela, continua a configurada (BK-B18).
func (a *anchors) reissued(c *x509.Certificate) bool {
	for _, r := range a.roots {
		if bytes.Equal(r.RawSubject, c.RawSubject) && bytes.Equal(c.RawIssuer, c.RawSubject) && bytes.Equal(r.RawSubjectPublicKeyInfo, c.RawSubjectPublicKeyInfo) {
			return true
		}
	}
	return false
}

// verify valida a cadeia na ordem em que veio: folha → ... → um certificado emitido por uma raiz configurada, com
// validade conferida em now. Cópias de uma raiz configurada, ou outras emissões dela, no fim da evidência saem do caminho; uma ordem
// diferente da enviada, ou um caminho que só fecha por outro arranjo dos certificados, é recusado.
func (a *anchors) verify(chain []*x509.Certificate, now time.Time) error {
	path := chain
	for len(path) > 1 && (a.isRoot(path[len(path)-1]) || a.reissued(path[len(path)-1])) {
		path = path[:len(path)-1]
	}
	inter := x509.NewCertPool()
	for _, c := range path[1:] {
		inter.AddCert(c)
	}
	chains, err := path[0].Verify(x509.VerifyOptions{Roots: a.pool, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return refuse(Chain)
	}
	for _, ch := range chains {
		if len(ch) != len(path)+1 || !a.isRoot(ch[len(ch)-1]) {
			continue
		}
		same := true
		for i, c := range path {
			if !bytes.Equal(ch[i].Raw, c.Raw) {
				same = false
				break
			}
		}
		if same {
			return nil
		}
	}
	return refuse(Chain)
}
