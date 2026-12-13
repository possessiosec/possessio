// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package vpatch verifica o pacote de patch virtual assinado (possessio-vpatch/1): regras Coraza emergenciais que só
// apertam, distribuídas pelo canal assinado do updater enquanto o patch do binário de borda não sai
// (spec/suite/edge-vulnerability-response.md, BK-EX50..EX59). Só biblioteca padrão; entrada não confiável passa
// pelo jsonstrict, nunca por encoding/json (S-0015 §9).
//
// Envelope: {"format":"possessio-vpatch/1","keyId":"...","payload":"<base64url sem padding>","signature":"..."}.
// A assinatura Ed25519 cobre os bytes ASCII de "possessio-vpatch/1." + payload (o texto base64url, como no JWS), então
// não há canonicalização de JSON: o gate e o updater verificam exatamente os mesmos bytes.
package vpatch

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"regexp"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Format é a versão do formato, no envelope e no payload.
const Format = "possessio-vpatch/1"

// Limites do pacote (BK-EX57, BK-EX58).
const (
	MaxPackageBytes      = 256 << 10
	MaxLifetime          = 14 * 24 * time.Hour
	ClockSkew            = 5 * time.Minute
	MinMonitorMinutes    = 30
	MaxMonitorMinutes    = 14 * 24 * 60
	MaxFalsePositiveRate = 0.01
	maxCVEs              = 32
	maxComponents        = 16
)

// Reason é o motivo estável de uma recusa; o mesmo texto sai do updater.
type Reason string

const (
	TooLarge           Reason = "vpatch.TOO_LARGE"
	Malformed          Reason = "vpatch.MALFORMED"
	FormatReason       Reason = "vpatch.FORMAT"
	KeyUnknown         Reason = "vpatch.KEY_UNKNOWN"
	Signature          Reason = "vpatch.SIGNATURE"
	Fields             Reason = "vpatch.FIELDS"
	Lifetime           Reason = "vpatch.LIFETIME"
	NotYetValid        Reason = "vpatch.NOT_YET_VALID"
	Expired            Reason = "vpatch.EXPIRED"
	Rollback           Reason = "vpatch.ROLLBACK"
	SerialConflict     Reason = "vpatch.SERIAL_CONFLICT"
	TooManyRules       Reason = "vpatch.TOO_MANY_RULES"
	RuleTooLarge       Reason = "vpatch.RULE_TOO_LARGE"
	RuleSyntax         Reason = "vpatch.RULE_SYNTAX"
	ForbiddenDirective Reason = "vpatch.FORBIDDEN_DIRECTIVE"
	ForbiddenOperator  Reason = "vpatch.FORBIDDEN_OPERATOR"
	ForbiddenAction    Reason = "vpatch.FORBIDDEN_ACTION"
	IDRange            Reason = "vpatch.ID_RANGE"
	Phase              Reason = "vpatch.PHASE"
	Disruptive         Reason = "vpatch.DISRUPTIVE"
	Status             Reason = "vpatch.STATUS"
	Chain              Reason = "vpatch.CHAIN"
	DuplicateID        Reason = "vpatch.DUPLICATE_ID"
)

// Error é a recusa. Detail nunca traz o texto das regras nem valores do pacote além de nomes curtos.
type Error struct {
	Reason Reason
	Detail string
}

func (e *Error) Error() string { return string(e.Reason) + ": " + e.Detail }

func fail(r Reason, detail string) error { return &Error{Reason: r, Detail: detail} }

// ReasonOf devolve o motivo de uma recusa, ou "" quando err é nil.
func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	if err != nil {
		return Malformed
	}
	return ""
}

// Canary é o canário do patch: monitor por pelo menos MonitorMinutes e falso positivo até MaxFalsePositiveRate.
type Canary struct {
	MonitorMinutes       int
	MaxFalsePositiveRate float64
}

// Package é um pacote verificado.
type Package struct {
	ID         string
	Serial     int64
	KeyID      string
	IssuedAt   time.Time
	ExpiresAt  time.Time
	CVEs       []string
	Components []string
	FixedIn    string // versão da suíte que torna o patch desnecessário; "" quando ausente
	Canary     Canary
	Rules      []string
	RuleIDs    []int    // id de cada regra que inicia uma cadeia, em ordem
	Digest     [32]byte // SHA-256 do payload: o conteúdo assinado, o mesmo em toda releitura do pacote
}

// Last é o último pacote aceito para um id: o serial e o digest do payload. Serial zero é id nunca visto.
type Last struct {
	Serial int64
	Digest [32]byte
}

// Keys são as chaves públicas fixadas na configuração, por keyId; distintas da chave de release (BK-EX54).
type Keys map[string]ed25519.PublicKey

var (
	keyIDForm     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	patchIDForm   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)
	cveForm       = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	componentForm = regexp.MustCompile(`^[a-z0-9][a-z0-9.+_-]{0,63}$`)
	versionForm   = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	instantForm   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// SigningInput são os bytes assinados: "possessio-vpatch/1." seguido do payload em base64url.
func SigningInput(payloadB64 string) []byte { return []byte(Format + "." + payloadB64) }

// Seal monta o envelope assinado. Assinar é offline (ferramenta do mantenedor); aqui serve aos testes e aos vetores.
func Seal(priv ed25519.PrivateKey, keyID string, payload []byte) []byte {
	pl := base64.RawURLEncoding.EncodeToString(payload)
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, SigningInput(pl)))
	return []byte(`{"format":"` + Format + `","keyId":"` + keyID + `","payload":"` + pl + `","signature":"` + sig + `"}`)
}

// b64 decodifica base64url sem padding e só aceita a forma canônica (re-codificar devolve o mesmo texto).
func b64(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// Verify verifica o pacote na ordem da spec (§6): tamanho, envelope, formato, chave, assinatura, payload, campos,
// validade, serial e regras. last devolve o último pacote aceito para o id (serial zero se nunca visto): serial menor é
// rollback; serial igual só passa com o mesmo payload, a releitura do mesmo pacote, e com outro conteúdo é conflito
// (o mesmo serial não pode trocar as regras em vigor sem que ninguém perceba).
func Verify(raw []byte, keys Keys, now time.Time, last func(id string) Last) (*Package, error) {
	if len(raw) > MaxPackageBytes {
		return nil, fail(TooLarge, fmt.Sprintf("%d bytes, máximo %d", len(raw), MaxPackageBytes))
	}
	env, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, fail(Malformed, "envelope não é JSON estrito")
	}
	if !exactKeys(env, []string{"format", "keyId", "payload", "signature"}, nil) {
		return nil, fail(Malformed, "envelope precisa de format, keyId, payload e signature, nada mais")
	}
	format, _ := env["format"].(string)
	keyID, ok1 := env["keyId"].(string)
	plText, ok2 := env["payload"].(string)
	sigText, ok3 := env["signature"].(string)
	if _, ok := env["format"].(string); !ok || !ok1 || !ok2 || !ok3 || !keyIDForm.MatchString(keyID) {
		return nil, fail(Malformed, "campos do envelope")
	}
	if format != Format {
		return nil, fail(FormatReason, "formato não suportado")
	}
	pub, ok := keys[keyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fail(KeyUnknown, "keyId não fixado na configuração")
	}
	pl, ok1 := b64(plText)
	sig, ok2 := b64(sigText)
	if !ok1 || !ok2 {
		return nil, fail(Malformed, "base64url inválido ou não canônico")
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, SigningInput(plText), sig) {
		return nil, fail(Signature, "assinatura Ed25519 inválida")
	}
	// Daqui em diante o conteúdo é autêntico, mas continua sendo verificado: a allowlist limita o que até a chave
	// do patch pode fazer (BK-EX55, BK-EX56).
	m, err := jsonstrict.ParseObject(string(pl))
	if err != nil {
		return nil, fail(Malformed, "payload não é JSON estrito")
	}
	if f, _ := m["format"].(string); f != Format {
		return nil, fail(FormatReason, "formato do payload difere do envelope")
	}
	p, err := fields(m)
	if err != nil {
		return nil, err
	}
	p.KeyID = keyID
	p.Digest = sha256.Sum256(pl)
	life := p.ExpiresAt.Sub(p.IssuedAt)
	if life <= 0 || life > MaxLifetime {
		return nil, fail(Lifetime, "expiresAt precisa ficar em até 14 d depois de issuedAt")
	}
	if p.IssuedAt.After(now.Add(ClockSkew)) {
		return nil, fail(NotYetValid, "issuedAt no futuro")
	}
	if !now.Before(p.ExpiresAt) {
		return nil, fail(Expired, "pacote vencido")
	}
	if last != nil {
		switch l := last(p.ID); {
		case p.Serial < l.Serial:
			return nil, fail(Rollback, "serial abaixo do último aceito")
		case p.Serial == l.Serial && p.Digest != l.Digest:
			return nil, fail(SerialConflict, "mesmo serial do último aceito com outro conteúdo")
		}
	}
	if p.RuleIDs, err = CheckRules(p.Rules); err != nil {
		return nil, err
	}
	return p, nil
}

func exactKeys(m map[string]any, required, optional []string) bool {
	n := 0
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return false
		}
		n++
	}
	for _, k := range optional {
		if _, ok := m[k]; ok {
			n++
		}
	}
	return n == len(m)
}

func fields(m map[string]any) (*Package, error) {
	bad := func(what string) (*Package, error) { return nil, fail(Fields, what) }
	if !exactKeys(m, []string{"format", "id", "serial", "issuedAt", "expiresAt", "cves", "components", "canary", "rules"}, []string{"fixedIn"}) {
		return bad("campos do payload: faltando ou desconhecido")
	}
	p := &Package{}
	var ok bool
	if p.ID, ok = m["id"].(string); !ok || !patchIDForm.MatchString(p.ID) {
		return bad("id")
	}
	if p.Serial, ok = m["serial"].(int64); !ok || p.Serial < 1 || p.Serial > 1<<53-1 {
		return bad("serial")
	}
	var err error
	if p.IssuedAt, err = instant(m["issuedAt"]); err != nil {
		return bad("issuedAt")
	}
	if p.ExpiresAt, err = instant(m["expiresAt"]); err != nil {
		return bad("expiresAt")
	}
	if p.CVEs, ok = stringList(m["cves"], maxCVEs, cveForm); !ok {
		return bad("cves")
	}
	if p.Components, ok = stringList(m["components"], maxComponents, componentForm); !ok {
		return bad("components")
	}
	if v, has := m["fixedIn"]; has {
		if p.FixedIn, ok = v.(string); !ok || !versionForm.MatchString(p.FixedIn) {
			return bad("fixedIn")
		}
	}
	c, ok := m["canary"].(map[string]any)
	if !ok || !exactKeys(c, []string{"monitorMinutes", "maxFalsePositiveRate"}, nil) {
		return bad("canary")
	}
	mm, ok := c["monitorMinutes"].(int64)
	if !ok || mm < MinMonitorMinutes || mm > MaxMonitorMinutes {
		return bad("canary.monitorMinutes")
	}
	var rate float64
	switch r := c["maxFalsePositiveRate"].(type) {
	case int64:
		rate = float64(r)
	case float64:
		rate = r
	default:
		return bad("canary.maxFalsePositiveRate")
	}
	if math.IsNaN(rate) || rate < 0 || rate > MaxFalsePositiveRate {
		return bad("canary.maxFalsePositiveRate")
	}
	p.Canary = Canary{MonitorMinutes: int(mm), MaxFalsePositiveRate: rate}
	list, ok := m["rules"].([]any)
	if !ok {
		return bad("rules")
	}
	for _, r := range list {
		s, ok := r.(string)
		if !ok {
			return bad("rules: só strings")
		}
		p.Rules = append(p.Rules, s)
	}
	return p, nil
}

func instant(v any) (time.Time, error) {
	s, ok := v.(string)
	if !ok || !instantForm.MatchString(s) {
		return time.Time{}, errors.New("instante")
	}
	return time.Parse(time.RFC3339, s)
}

func stringList(v any, max int, form *regexp.Regexp) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) == 0 || len(list) > max {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, ok := x.(string)
		if !ok || !form.MatchString(s) {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// ParseKeys lê o arquivo de chaves fixadas: {"keys":{"<keyId>":"<chave pública Ed25519 em base64url>"}}.
func ParseKeys(raw []byte) (Keys, error) {
	obj, err := jsonstrict.ParseObject(string(raw))
	if err != nil || len(obj) != 1 {
		return nil, errors.New("vpatch: arquivo de chaves precisa ser exatamente {\"keys\":{...}}")
	}
	m, ok := obj["keys"].(map[string]any)
	if !ok || len(m) == 0 {
		return nil, errors.New("vpatch: nenhuma chave fixada")
	}
	keys := Keys{}
	for id, v := range m {
		s, _ := v.(string)
		b, ok := b64(s)
		if !keyIDForm.MatchString(id) || !ok || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("vpatch: chave %q inválida", safeName(id))
		}
		keys[id] = ed25519.PublicKey(b)
	}
	return keys, nil
}
