// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"errors"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Arquivo de confiança pública (BK-CO39): só o que a conferência das assinaturas do bundle precisa e é público, tirado
// do piso do POSSESSIO_SYNC_CONFIG para quem confere sem poder ligar o sync (a console). Nunca URL, certificado, caminho
// de chave nem chave privada.
//
//	{"org":"acme","roots":[jwk],"secondSigners":[jwk],"signatureAlgs":["ES384","ES256"]}

// MaxTrustBytes é o tamanho máximo do arquivo de confiança.
const MaxTrustBytes = 64 << 10

var (
	// ErrTrust recusa um arquivo de confiança fora do formato.
	ErrTrust = errors.New("cpsync: arquivo de confiança inválido")
	// ErrPrivateKey recusa um JWK com membro privado ("d") ou fora da lista pública.
	ErrPrivateKey = errors.New("cpsync: arquivo de confiança com membro de chave fora da lista pública")
)

var (
	trustMembers  = set("org", "roots", "secondSigners", "signatureAlgs")
	publicJWKKeys = set("kty", "crv", "x", "y", "kid", "alg", "pub")
)

// publicKeys copia a lista de JWK conferindo cada membro contra a lista pública: "d" (ou qualquer outro membro) falha
// fechado em vez de ser tirado em silêncio, porque um piso com chave privada é um erro do operador que precisa aparecer.
func publicKeys(v any) ([]any, error) {
	if v == nil {
		return nil, nil
	}
	l, ok := v.([]any)
	if !ok {
		return nil, ErrTrust
	}
	out := make([]any, 0, len(l))
	for _, e := range l {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, ErrTrust
		}
		if extra(m, publicJWKKeys) { // "d" não está na lista
			return nil, ErrPrivateKey
		}
		c := make(map[string]any, len(m))
		for k, x := range m {
			c[k] = x
		}
		out = append(out, c)
	}
	return out, nil
}

// trustFloor separa as listas públicas de m e monta o piso com elas, para conferir que o arquivo é o que o gate usaria.
func trustFloor(m map[string]any, org string) (map[string]any, *Floor, error) {
	pub := map[string]any{}
	for _, k := range []string{"roots", "secondSigners"} {
		l, err := publicKeys(m[k])
		if err != nil {
			return nil, nil, err
		}
		if l != nil {
			pub[k] = l
		}
	}
	if a, has := m["signatureAlgs"]; has {
		pub["signatureAlgs"] = a
	}
	fl, err := FloorFromJSON(pub, org)
	if err != nil {
		return nil, nil, ErrTrust
	}
	return pub, fl, nil
}

// PublicTrust gera o arquivo de confiança a partir da configuração do sync e da org do certificado do gate, em JSON
// canônico (o mesmo piso dá sempre os mesmos bytes). Só copia raízes, segundas partes e algoritmos; um JWK com "d" ou
// membro fora da lista pública recusa tudo.
func PublicTrust(c *Config, org string) (string, error) {
	if c == nil || !c.Enabled || c.Floor == nil {
		return "", ErrTrust
	}
	pub, _, err := trustFloor(c.Floor, org)
	if err != nil {
		return "", err
	}
	pub["org"] = org
	s, err := Canonical(pub)
	if err != nil {
		return "", ErrTrust
	}
	return s + "\n", nil
}

// TrustFromJSON lê o arquivo de confiança: membros estritos, JWK só com membros públicos, e o piso que sai dele tem as
// mesmas regras do gate (FloorFromJSON). A janela e a tolerância de relógio ficam nos padrões: só a conferência das
// assinaturas usa este piso.
func TrustFromJSON(text string) (*Floor, error) {
	if len(text) > MaxTrustBytes {
		return nil, ErrTrust
	}
	m, err := jsonstrict.ParseObject(text)
	if err != nil || extra(m, trustMembers) {
		return nil, ErrTrust
	}
	org, ok := m["org"].(string)
	if !ok {
		return nil, ErrTrust
	}
	_, fl, err := trustFloor(m, org)
	return fl, err
}

// VerifySignatures confere o envelope de raw contra o piso nas etapas 1 a 6 de Verify (envelope, payload canônico,
// assinaturas da raiz ou da delegação e da segunda parte, esquema, organização e tempo), sem estado e sem cortar o
// bundle vencido: diz se o gate aceitaria estas assinaturas, não se aplicaria esta versão. Devolve "" quando confere,
// ou o motivo da recusa (bundle.SIGNATURE, bundle.UNTRUSTED, ...).
func VerifySignatures(raw []byte, fl *Floor, now time.Time) string {
	if fl == nil {
		return "bundle.UNTRUSTED"
	}
	if _, _, refused := envelope(raw, fl, now, options{allowExpired: true}); refused != nil {
		return refused.Reason
	}
	return ""
}
