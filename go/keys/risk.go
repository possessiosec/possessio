// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// Aceite de risco do KMS virtual (S-0045, BK-KM03..KM05). O instalador e a console mostram RiskText inteiro,
// exigem marcar "de acordo com o risco" e registram quem e quando; a abertura da chave confere o aceite. Se o
// texto do risco mudar, o hash muda e o aceite antigo deixa de valer: a pessoa precisa ler e aceitar de novo.

// RiskTitle é o título do alerta.
const RiskTitle = "KMS virtual (chave em software): NÃO recomendado em produção"

// RiskText descreve o risco, em português simples. Mostrado inteiro antes do aceite.
const RiskText = `Com o KMS virtual, as chaves que assinam as asserções do gate, os certificados da CA (PKI) e os pacotes do sync ficam em software nesta máquina: num arquivo cifrado por senha, abertas na memória do processo enquanto ele roda. Não há HSM nem KMS de nuvem protegendo a chave.

O que pode acontecer:
1. Quem obtiver root nesta máquina, ou ler a memória do processo, copia a chave privada sem deixar rastro. Com a chave copiada, a pessoa assina asserções, emite certificados de aparelho válidos ou publica pacotes de política aceitos pelo gate, de qualquer lugar, até a chave ser trocada.
2. Quem obtiver o arquivo da chave e a senha juntos (backup, snapshot da VM, disco descartado) faz o mesmo.
3. A cópia não é detectável: não existe registro de uso da chave fora deste processo, ao contrário de um KMS ou HSM, que registra cada assinatura e não deixa a chave sair.
4. Uma chave que viveu em software não fica segura ao ser importada num HSM depois: ela pode já ter sido copiada. A migração para KMS ou HSM gera chaves novas no destino e troca (rotaciona) as antigas.

Uso aceitável: teste, homologação e ambiente pequeno com prazo para migrar. Para produção use AWS KMS ou CloudHSM, Google Cloud KMS ou Cloud HSM, OCI Vault ou Azure Key Vault ou Managed HSM, com chave não exportável.`

// RiskTextSHA256 identifica a versão do texto aceita.
func RiskTextSHA256() string {
	h := sha256.Sum256([]byte(RiskTitle + "\n\n" + RiskText))
	return hex.EncodeToString(h[:])
}

// Acceptance é o registro do aceite, gravado pelo instalador ou pelo possessio-keys (0644, dono root, em /etc/possessio/risk).
type Acceptance struct {
	Format     string   `json:"format"`      // possessio-software-key-risk/1
	RiskSHA256 string   `json:"risk_sha256"` // RiskTextSHA256 no momento do aceite
	AcceptedBy string   `json:"accepted_by"` // quem marcou "de acordo" (usuário do sistema ou operador da console)
	AcceptedAt string   `json:"accepted_at"` // RFC 3339, UTC
	Via        string   `json:"via"`         // installer, console ou cli
	Purposes   []string `json:"purposes"`    // usos cobertos (gate-assertion, pki-ca, sync)
	Backend    string   `json:"backend"`     // softkms ou vault-local
	Ref        string   `json:"ref,omitempty"`
}

const acceptanceFormat = "possessio-software-key-risk/1"

var (
	acceptorRE = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,128}$`)
	refRE      = regexp.MustCompile(`^[A-Za-z0-9._:/#-]{0,200}$`)
)

// NewAcceptance monta o aceite do texto atual. by é quem aceitou; via installer|console|cli.
func NewAcceptance(by, via, backend string, purposes []string, ref string, now time.Time) (*Acceptance, error) {
	a := &Acceptance{Format: acceptanceFormat, RiskSHA256: RiskTextSHA256(), AcceptedBy: by, AcceptedAt: now.UTC().Format(time.RFC3339),
		Via: via, Purposes: append([]string(nil), purposes...), Backend: backend, Ref: ref}
	sort.Strings(a.Purposes)
	return a, a.check()
}

func (a *Acceptance) check() error {
	if a.Format != acceptanceFormat {
		return fmt.Errorf("%w: aceite com formato %q", ErrRiskNotAccepted, a.Format)
	}
	if !acceptorRE.MatchString(a.AcceptedBy) {
		return fmt.Errorf("%w: aceite sem autor identificável", ErrRiskNotAccepted)
	}
	if _, err := time.Parse(time.RFC3339, a.AcceptedAt); err != nil {
		return fmt.Errorf("%w: aceite sem data", ErrRiskNotAccepted)
	}
	switch a.Via {
	case "installer", "console", "cli":
	default:
		return fmt.Errorf("%w: aceite por %q", ErrRiskNotAccepted, a.Via)
	}
	switch a.Backend {
	case "softkms", "vault-local":
	default:
		return fmt.Errorf("%w: backend %q", ErrRiskNotAccepted, a.Backend)
	}
	if len(a.Purposes) == 0 {
		return fmt.Errorf("%w: aceite sem uso de chave", ErrRiskNotAccepted)
	}
	for _, p := range a.Purposes {
		if !validPurpose(p) {
			return fmt.Errorf("%w: uso %q", ErrRiskNotAccepted, p)
		}
	}
	if !refRE.MatchString(a.Ref) {
		return fmt.Errorf("%w: referência do aceite inválida", ErrRiskNotAccepted)
	}
	return nil
}

// Covers confere que o aceite vale para o texto de risco atual e para o uso pedido.
func (a *Acceptance) Covers(purpose string) error {
	if err := a.check(); err != nil {
		return err
	}
	if a.RiskSHA256 != RiskTextSHA256() {
		return fmt.Errorf("%w: o texto do risco mudou desde o aceite de %s; leia e aceite de novo", ErrRiskNotAccepted, a.AcceptedAt)
	}
	for _, p := range a.Purposes {
		if p == purpose {
			return nil
		}
	}
	return fmt.Errorf("%w: aceite de %s não cobre %s", ErrRiskNotAccepted, a.AcceptedBy, purpose)
}

// ReadAcceptance lê o aceite (só campos conhecidos, até 16 KiB). Recusa arquivo gravável por grupo ou outros.
func ReadAcceptance(path string) (*Acceptance, error) {
	fh, err := os.Open(filepath.Clean(path)) // caminho da especificação do operador
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRiskNotAccepted, err)
	}
	defer func() { _ = fh.Close() }()
	if st, err := fh.Stat(); err != nil || st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%w: %s gravável por grupo ou outros", ErrRiskNotAccepted, path)
	}
	raw, err := io.ReadAll(io.LimitReader(fh, 16<<10+1))
	if err != nil || len(raw) > 16<<10 {
		return nil, fmt.Errorf("%w: aceite ilegível", ErrRiskNotAccepted)
	}
	a, err := parseAcceptance(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: aceite malformado", ErrRiskNotAccepted)
	}
	return a, a.check()
}

func parseAcceptance(raw string) (*Acceptance, error) {
	m, err := strictObject(raw, []string{"format", "risk_sha256", "accepted_by", "accepted_at", "via", "purposes", "backend"}, []string{"ref"})
	if err != nil {
		return nil, err
	}
	a := &Acceptance{}
	for k, dst := range map[string]*string{"format": &a.Format, "risk_sha256": &a.RiskSHA256, "accepted_by": &a.AcceptedBy,
		"accepted_at": &a.AcceptedAt, "via": &a.Via, "backend": &a.Backend, "ref": &a.Ref} {
		if *dst, err = strField(m, k); err != nil {
			return nil, err
		}
	}
	list, ok := m["purposes"].([]any)
	if !ok || len(list) > len(Purposes) {
		return nil, errShape
	}
	seen := map[string]bool{}
	for _, v := range list {
		p, ok := v.(string)
		if !ok || seen[p] {
			return nil, errShape
		}
		seen[p] = true
		a.Purposes = append(a.Purposes, p)
	}
	return a, nil
}

// WriteAcceptance grava o aceite em path (0644: não é segredo; o gate e a console leem), substituindo o anterior de forma atômica.
func WriteAcceptance(path string, a *Acceptance) error {
	if err := a.check(); err != nil {
		return err
	}
	out, _ := json.MarshalIndent(a, "", "  ")
	dir := filepath.Dir(filepath.Clean(path))
	tmp, err := os.CreateTemp(dir, ".risk-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(out, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Clean(path)); err != nil {
		return err
	}
	return syncDir(dir)
}
