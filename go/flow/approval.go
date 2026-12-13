// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"

	"possessiosec.com/possessio/go/jsonstrict"
)

// ApprovalFormat é o formato do arquivo de aprovação que acompanha o modelo (<modelo>.approval).
const ApprovalFormat = "possessio-flow-approval/1"

// ErrApproval é o erro de aprovação ausente, de outro modelo, malformada ou sem assinaturas válidas suficientes.
var ErrApproval = errors.New("aprovação do modelo de caminho inválida")

// Approval diz que pessoas aprovaram exatamente estes bytes de modelo. Previous aponta o modelo aprovado antes
// dele: a sequência de aprovações é o histórico de versões, e voltar atrás é reinstalar um modelo anterior com
// a aprovação dele.
type Approval struct {
	Format     string        `json:"format"`
	Model      string        `json:"model_sha256"`
	Previous   string        `json:"previous_sha256,omitempty"`
	Signatures []ApprovalSig `json:"signatures"`
}

// ApprovalSig é uma assinatura ES256 (P1363, 64 bytes em base64url) de uma pessoa, como no guard.
type ApprovalSig struct {
	Kid   string `json:"kid"`
	Role  string `json:"role"`
	Value string `json:"value"`
}

// Digest é o resumo SHA-256 dos bytes do modelo, em hexadecimal. O verificador nunca reserializa o modelo.
func Digest(model []byte) string {
	h := sha256.Sum256(model)
	return hex.EncodeToString(h[:])
}

func (a *Approval) signed() []byte {
	h := sha256.Sum256([]byte(ApprovalFormat + "\n" + a.Model + "\n" + a.Previous))
	return h[:]
}

// Approve devolve a aprovação com mais uma assinatura humana. existing pode ser nil (primeira assinatura) ou uma
// aprovação do mesmo modelo, para a segunda pessoa assinar.
func Approve(model []byte, previous string, existing *Approval, kid string, key *ecdsa.PrivateKey) (*Approval, error) {
	a := &Approval{Format: ApprovalFormat, Model: Digest(model), Previous: previous}
	if existing != nil {
		if existing.Model != a.Model || existing.Previous != previous {
			return nil, ErrApproval
		}
		a.Signatures = append(a.Signatures, existing.Signatures...)
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, a.signed())
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	a.Signatures = append(a.Signatures, ApprovalSig{Kid: kid, Role: "human", Value: base64.RawURLEncoding.EncodeToString(sig)})
	return a, nil
}

// Marshal grava a aprovação em JSON.
func (a *Approval) Marshal() []byte {
	b, _ := json.MarshalIndent(a, "", " ") // só strings: não falha
	return append(b, '\n')
}

// ParseApproval lê a aprovação com o parser estrito.
func ParseApproval(text string) (*Approval, error) {
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return nil, ErrApproval
	}
	a := &Approval{}
	var ok bool
	if a.Format, ok = root["format"].(string); !ok || a.Format != ApprovalFormat {
		return nil, ErrApproval
	}
	if a.Model, ok = root["model_sha256"].(string); !ok || !isDigest(a.Model) {
		return nil, ErrApproval
	}
	if p, has := root["previous_sha256"]; has {
		if a.Previous, ok = p.(string); !ok || !isDigest(a.Previous) {
			return nil, ErrApproval
		}
	}
	list, ok := root["signatures"].([]any)
	if !ok || len(list) == 0 || len(list) > 16 {
		return nil, ErrApproval
	}
	for _, x := range list {
		o, ok := x.(map[string]any)
		if !ok {
			return nil, ErrApproval
		}
		var s ApprovalSig
		s.Kid, _ = o["kid"].(string)
		s.Role, _ = o["role"].(string)
		s.Value, _ = o["value"].(string)
		if s.Kid == "" || s.Role == "" || s.Value == "" {
			return nil, ErrApproval
		}
		a.Signatures = append(a.Signatures, s)
	}
	return a, nil
}

func isDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// Verify confere que a aprovação é destes bytes de modelo e que tem pelo menos min assinaturas humanas válidas
// de pessoas distintas entre as chaves confiáveis. Devolve quem assinou.
func (a *Approval) Verify(model []byte, trusted map[string]*ecdsa.PublicKey, min int) ([]string, error) {
	if min < 1 {
		min = 1
	}
	if a.Model != Digest(model) {
		return nil, ErrApproval
	}
	h := a.signed()
	var who []string
	for _, g := range a.Signatures {
		if g.Role != "human" || containsStr(who, g.Kid) {
			continue
		}
		k := trusted[g.Kid]
		if k == nil {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(g.Value, "="))
		if err != nil || len(raw) != 64 {
			continue
		}
		if ecdsa.Verify(k, h, new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
			who = append(who, g.Kid)
		}
	}
	if len(who) < min {
		return who, ErrApproval
	}
	return who, nil
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// KeyID é o identificador de uma chave pública: os 16 primeiros dígitos hexadecimais do SHA-256 do SPKI.
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:8]), nil
}

// ParseApprovers lê chaves públicas P-256 em PEM (um bloco PUBLIC KEY por pessoa) e as indexa por KeyID.
func ParseApprovers(text []byte) (map[string]*ecdsa.PublicKey, error) {
	out := map[string]*ecdsa.PublicKey{}
	for {
		var b *pem.Block
		b, text = pem.Decode(text)
		if b == nil {
			break
		}
		if b.Type != "PUBLIC KEY" {
			return nil, ErrApproval
		}
		k, err := x509.ParsePKIXPublicKey(b.Bytes)
		if err != nil {
			return nil, ErrApproval
		}
		ec, ok := k.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, ErrApproval
		}
		id, err := KeyID(ec)
		if err != nil {
			return nil, ErrApproval
		}
		out[id] = ec
	}
	if len(out) == 0 || strings.TrimSpace(string(text)) != "" {
		return nil, ErrApproval
	}
	return out, nil
}
