// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/deceive/schema"
)

// ReservedRanges são as faixas para valores fictícios (BK-V21): domínios reservados pela RFC 2606 e prefixo de
// números de conta que a instituição reserva e nunca emite.
type ReservedRanges struct {
	DigitsPrefix string
	EmailDomains []string
}

var reDigits = regexp.MustCompile(`^[0-9]*$`)

// Validate confere as faixas.
func (r ReservedRanges) Validate() error {
	if !reDigits.MatchString(r.DigitsPrefix) {
		return fmt.Errorf("digitsPrefix must be digits")
	}
	if len(r.EmailDomains) == 0 {
		return fmt.Errorf("emailDomains must not be empty")
	}
	return nil
}

// DefaultReservedRanges — prefixo 999 e os domínios example.
func DefaultReservedRanges() ReservedRanges {
	return ReservedRanges{DigitsPrefix: "999", EmailDomains: []string{"example.com", "example.net", "example.org"}}
}

var (
	syllables = []string{"ba", "ce", "di", "lo", "ma", "ne", "ri", "sa", "to", "vu", "ra", "le", "mi", "no", "pe", "ta"}
	words     = []string{"account", "balance", "branch", "card", "limit", "statement", "transfer", "payment",
		"schedule", "review", "pending", "approved", "monthly", "annual", "service", "contract", "notice", "summary"}
	reIntID   = regexp.MustCompile(`^[0-9]{1,18}$`)
	reOpaque  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	epochDate = time.Date(1950, 1, 1, 0, 0, 0, 0, time.UTC)
	epochTime = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
)

const defaultMax = 24

// SyntheticData gera valores fictícios a partir do esquema (BK-V21, BK-V22, BK-V23). Cada campo sai de uma
// semente derivada da sessão, do endpoint, do objeto e do caminho do campo: a mesma sessão vê o mesmo "cliente"
// de novo, outra sessão vê outro mundo. Nada vem de registro real. A sequência é fixada pelos vetores de referência.
type SyntheticData struct {
	ranges   ReservedRanges
	canaries *CanaryMint
}

// NewSyntheticData usa as faixas e o emissor de canaries.
func NewSyntheticData(r ReservedRanges, c *CanaryMint) *SyntheticData {
	if err := r.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	return &SyntheticData{ranges: r, canaries: c}
}

// Generate gera um valor com a forma s; objectKey é o {id} do caminho ou a posição na página.
func (d *SyntheticData) Generate(s *schema.Shape, session, endpoint, objectKey string) any {
	return d.value(s, session, endpoint, objectKey, "$", "")
}

func (d *SyntheticData) value(s *schema.Shape, session, endpoint, key, path, name string) any {
	r := seeded(session, endpoint, key, path)
	switch s.Type {
	case schema.ObjectType:
		if idShape := s.Property("id"); idShape != nil && strings.Split(endpoint, "\x00")[0] != "entity" {
			// Entidade com id: o resto vem só da sessão, da forma e do id, então o "cliente" visto numa
			// página é o mesmo quando buscado pelo id (BK-V22).
			var id any
			if fitsID(idShape, key) {
				if idShape.Type == schema.Integer {
					n, _ := strconv.ParseInt(key, 10, 64)
					id = n
				} else {
					id = key
				}
			} else {
				id = d.value(idShape, session, endpoint, key, path+".id", "id")
			}
			return d.entity(s, session, fmt.Sprint(id), id)
		}
		o := schema.NewObject()
		for _, n := range s.Names {
			o.Set(n, d.value(s.Props[n], session, endpoint, key, path+"."+n, n))
		}
		return o
	case schema.Array:
		l := []any{}
		n := 0
		if s.Items != nil {
			n = 1 + r.intn(4)
		}
		for i := 0; i < n; i++ {
			l = append(l, d.value(s.Items, session, endpoint, key+"/"+strconv.Itoa(i), path+"[]", name))
		}
		return l
	case schema.Integer:
		lo := 1
		if s.MinLength > 0 {
			lo = s.MinLength
		}
		hi := 5
		if s.MaxLength > 0 {
			hi = min(s.MaxLength, 18)
		}
		digits := min(lo, hi) + r.intn(abs(hi-lo)+1)
		var lower int64
		if digits != 1 {
			lower = pow10(digits - 1)
		}
		upper := pow10(digits) - 1
		return lower + int64(r.float64()*float64(upper-lower))
	case schema.Number:
		return roundHalfUp(r.float64()*1_000_000) / 100.0
	case schema.Boolean:
		return r.bool()
	case schema.Null:
		return nil
	default:
		return d.str(s, r, session, endpoint+"|"+key+"|"+path, name)
	}
}

func (d *SyntheticData) entity(s *schema.Shape, session, id string, idValue any) *schema.Object {
	scope := "entity\x00" + strings.Join(s.Names, ",")
	o := schema.NewObject()
	for _, n := range s.Names {
		if n == "id" {
			o.Set(n, idValue)
		} else {
			o.Set(n, d.value(s.Props[n], session, scope, id, "$."+n, n))
		}
	}
	return o
}

func fitsID(s *schema.Shape, key string) bool {
	switch {
	case key == "":
		return false
	case s.Type == schema.Integer:
		return reIntID.MatchString(key)
	case s.Type != schema.String:
		return false
	case s.Format == schema.None:
		return len(key) <= 64 && reOpaque.MatchString(key)
	default:
		return schema.Valid(s.Format, key)
	}
}

func (d *SyntheticData) str(s *schema.Shape, r *rng, session, context, name string) string {
	if len(s.Enum) > 0 {
		return s.Enum[r.intn(len(s.Enum))]
	}
	switch s.Format {
	case schema.UUID:
		hi := (r.uint64() &^ 0xF000) | 0x4000
		lo := (r.uint64() & 0x3FFFFFFFFFFFFFFF) | 0x8000000000000000
		return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", hi>>32, (hi>>16)&0xFFFF, hi&0xFFFF, lo>>48, lo&0xFFFFFFFFFFFF)
	case schema.Email:
		a, b := word(r), word(r)
		n := 10 + r.intn(90)
		return a + b + strconv.Itoa(n) + "@" + d.ranges.EmailDomains[r.intn(len(d.ranges.EmailDomains))]
	case schema.Date:
		return epochDate.AddDate(0, 0, r.intn(27_000)).Format("2006-01-02")
	case schema.DateTime:
		return javaInstant(epochTime.Add(time.Duration(r.intn(60*60*24*600)) * time.Second))
	case schema.BRCPF:
		n := make([]int, 9)
		for {
			for k := range n {
				n[k] = r.intn(10)
			}
			if !same(n) {
				break
			}
		}
		c1, c2 := schema.CPFCheck(n)
		v := join(n) + strconv.Itoa(c1) + strconv.Itoa(c2)
		if s.MinLength >= 14 {
			return v[:3] + "." + v[3:6] + "." + v[6:9] + "-" + v[9:]
		}
		return v
	case schema.BRCNPJ:
		n := make([]int, 12)
		for k := 0; k < 8; k++ {
			n[k] = r.intn(10)
		}
		n[11] = 1
		c1, c2 := schema.CNPJCheck(n)
		v := join(n) + strconv.Itoa(c1) + strconv.Itoa(c2)
		if s.MinLength >= 18 {
			return v[:2] + "." + v[2:5] + "." + v[5:8] + "/" + v[8:12] + "-" + v[12:]
		}
		return v
	case schema.Digits:
		n := length(s, r, 8)
		var b strings.Builder
		if n >= len(d.ranges.DigitsPrefix)+2 {
			b.WriteString(d.ranges.DigitsPrefix)
		}
		for b.Len() < n {
			b.WriteByte(decimalDigits[r.intn(10)])
		}
		return b.String()
	case schema.Secret:
		var b strings.Builder
		b.WriteString(d.canaries.Mint(session, context))
		n := CanaryLength
		if s.MaxLength > 0 {
			n = max(CanaryLength, min(s.MaxLength, 512))
		}
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		for b.Len() < n {
			b.WriteByte(alphabet[r.intn(len(alphabet))])
		}
		return b.String()
	case schema.URLPath:
		w := word(r)
		return "/" + w + "/" + strconv.FormatUint(r.uint64()&0xFFFFFFFF, 16)
	default:
		return text(s, r, name)
	}
}

func text(s *schema.Shape, r *rng, name string) string {
	n := length(s, r, 12)
	isName := strings.Contains(strings.ToLower(name), "name")
	var b strings.Builder
	for b.Len() < n {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		if isName {
			w := word(r)
			b.WriteString(strings.ToUpper(w[:1]) + w[1:])
		} else {
			b.WriteString(words[r.intn(len(words))])
		}
	}
	out := b.String()
	if s.MaxLength > 0 && len(out) > s.MaxLength {
		out = strings.TrimSpace(out[:s.MaxLength])
	}
	return out
}

func length(s *schema.Shape, r *rng, fallback int) int {
	lo := s.MinLength
	if lo <= 0 {
		lo = fallback
		if s.MaxLength > 0 {
			lo = min(fallback, s.MaxLength)
		}
	}
	hi := s.MaxLength
	if hi <= 0 {
		hi = max(lo, defaultMax)
	}
	if hi < lo {
		hi = lo
	}
	return lo + r.intn(hi-lo+1)
}

func word(r *rng) string {
	n := 2 + r.intn(2)
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(syllables[r.intn(len(syllables))])
	}
	return b.String()
}

func same(n []int) bool {
	for _, v := range n {
		if v != n[0] {
			return false
		}
	}
	return true
}

// decimalDigits[d] é o dígito d em ASCII, sem converter int para byte.
const decimalDigits = "0123456789"

func join(n []int) string {
	var b strings.Builder
	for _, v := range n {
		b.WriteByte(decimalDigits[v]) // v vem de intn(10); fora de [0, 10) o índice derruba em vez de gerar lixo
	}
	return b.String()
}

func pow10(n int) int64 {
	v := int64(1)
	for i := 0; i < n; i++ {
		v *= 10
	}
	return v
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func roundHalfUp(x float64) float64 {
	return float64(int64(x + 0.5))
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// javaInstant formata o instante ISO-8601 em UTC (fração em grupos de três dígitos), para o JSON sair igual
// aos vetores de referência.
func javaInstant(t time.Time) string {
	t = t.UTC()
	ns := t.Nanosecond()
	switch {
	case ns == 0:
		return t.Format("2006-01-02T15:04:05Z")
	case ns%1_000_000 == 0:
		return t.Format("2006-01-02T15:04:05.000Z")
	case ns%1_000 == 0:
		return t.Format("2006-01-02T15:04:05.000000Z")
	default:
		return t.Format("2006-01-02T15:04:05.000000000Z")
	}
}
