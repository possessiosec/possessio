// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package botauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Alg é o algoritmo de assinatura aceito. RSA fica de fora nesta versão.
type Alg string

const (
	Ed25519   Alg = "ed25519"
	ECDSAP256 Alg = "ecdsa-p256-sha256"
)

// Limites do arquivo de diretório (um operador o grava; ainda assim é entrada de fora).
const (
	MaxDirectoryBytes = 1 << 20
	MaxAgents         = 1000
	MaxKeysPerAgent   = 16
)

// Key é uma chave pública de um agente, achada pelo par (endereço do dono, impressão da chave).
type Key struct {
	Agent      string // endereço do dono do agente, normalizado
	Thumbprint string // RFC 7638 / RFC 8037 A.3, base64url sem preenchimento
	Alg        Alg
	Pub        crypto.PublicKey
	NotBefore  time.Time // zero: sem limite
	NotAfter   time.Time // zero: sem limite
}

// Directory é o conjunto de chaves conhecidas, imutável depois de montado.
type Directory struct {
	keys map[string]map[string]Key // agente → impressão → chave
}

var errDir = errors.New("botauth: diretório de chaves inválido")

// NormalizeAgent devolve o endereço do dono do agente na forma usada para procurar chaves: https, sem usuário,
// host em minúsculas, sem porta padrão, sem fragmento. Qualquer outra coisa recusa.
func NormalizeAgent(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 512 {
		return "", errDir
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Fragment != "" || u.RawQuery != "" || u.Opaque != "" {
		return "", errDir
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errDir
	}
	if p := u.Port(); p != "" && p != "443" {
		host += ":" + p
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	return "https://" + host + path, nil
}

// ParseDirectory lê o arquivo de diretório:
//
//	{"agents":[{"url":"https://signer.example.com","keys":[{"kty":"OKP","crv":"Ed25519","x":"…"}]}]}
//
// Cada chave é uma JWK Ed25519 (OKP) ou EC P-256. Um "kid" presente precisa ser a impressão da chave; "nbf" e
// "exp" (segundos) limitam a validade. Qualquer erro recusa o arquivo inteiro.
func ParseDirectory(text string) (*Directory, error) {
	if len(text) > MaxDirectoryBytes {
		return nil, errDir
	}
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return nil, errDir
	}
	agents, ok := root["agents"].([]any)
	if !ok || len(agents) > MaxAgents {
		return nil, errDir
	}
	d := &Directory{keys: map[string]map[string]Key{}}
	for _, a := range agents {
		m, ok := a.(map[string]any)
		if !ok {
			return nil, errDir
		}
		raw, _ := m["url"].(string)
		agent, err := NormalizeAgent(raw)
		if err != nil || d.keys[agent] != nil {
			return nil, errDir
		}
		list, ok := m["keys"].([]any)
		if !ok || len(list) == 0 || len(list) > MaxKeysPerAgent {
			return nil, errDir
		}
		d.keys[agent] = map[string]Key{}
		for _, j := range list {
			jm, ok := j.(map[string]any)
			if !ok {
				return nil, errDir
			}
			k, err := parseJWK(jm)
			if err != nil {
				return nil, err
			}
			k.Agent = agent
			if _, dup := d.keys[agent][k.Thumbprint]; dup {
				return nil, errDir
			}
			d.keys[agent][k.Thumbprint] = k
		}
	}
	return d, nil
}

// Lookup acha a chave pelo par (agente, impressão), nunca só pela impressão.
func (d *Directory) Lookup(agent, thumbprint string) (Key, bool) {
	if d == nil {
		return Key{}, false
	}
	k, ok := d.keys[agent][thumbprint]
	return k, ok
}

// Knows diz se o agente está no diretório.
func (d *Directory) Knows(agent string) bool { return d != nil && d.keys[agent] != nil }

func b64(s any) ([]byte, bool) {
	v, ok := s.(string)
	if !ok || v == "" || strings.ContainsAny(v, "=+/") {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	return b, err == nil
}

func parseJWK(m map[string]any) (Key, error) {
	var k Key
	if d, has := m["d"]; has && d != nil { // chave privada no diretório: recusa o arquivo
		return k, errDir
	}
	kty, _ := m["kty"].(string)
	crv, _ := m["crv"].(string)
	switch {
	case kty == "OKP" && crv == "Ed25519":
		x, ok := b64(m["x"])
		if !ok || len(x) != ed25519.PublicKeySize {
			return k, errDir
		}
		k.Alg, k.Pub = Ed25519, ed25519.PublicKey(x)
		k.Thumbprint = thumb(`{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(x) + `"}`)
	case kty == "EC" && crv == "P-256":
		x, okx := b64(m["x"])
		y, oky := b64(m["y"])
		if !okx || !oky || len(x) != 32 || len(y) != 32 {
			return k, errDir
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil { // fora da curva
			return k, errDir
		}
		k.Alg, k.Pub = ECDSAP256, pub
		k.Thumbprint = thumb(`{"crv":"P-256","kty":"EC","x":"` + base64.RawURLEncoding.EncodeToString(x) + `","y":"` +
			base64.RawURLEncoding.EncodeToString(y) + `"}`)
	default:
		return k, errDir
	}
	if kid, has := m["kid"]; has {
		if s, ok := kid.(string); !ok || s != k.Thumbprint {
			return k, errDir
		}
	}
	if a, has := m["alg"]; has {
		s, _ := a.(string)
		if !(k.Alg == Ed25519 && (s == "EdDSA" || s == "Ed25519")) && !(k.Alg == ECDSAP256 && s == "ES256") {
			return k, errDir
		}
	}
	for _, f := range []struct {
		name string
		dst  *time.Time
	}{{"nbf", &k.NotBefore}, {"exp", &k.NotAfter}} {
		if v, has := m[f.name]; has {
			n, ok := v.(int64)
			if !ok || n <= 0 {
				return k, errDir
			}
			*f.dst = time.Unix(n, 0)
		}
	}
	return k, nil
}

func thumb(canonical string) string {
	h := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
