// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxSafe é o maior inteiro aceito no JSON (2^53 - 1).
const MaxSafe = 9007199254740991

// Ambiguous é a entrada que dois parsers poderiam ler de jeitos diferentes; recusada, nunca normalizada (BK-G20).
// Path é o ponteiro JSON, query:nome, path ou header:nome; nunca o valor.
type Ambiguous struct{ Type, Path string }

func (a *Ambiguous) Error() string {
	if a.Path == "" {
		return a.Type
	}
	return a.Type + " em " + a.Path
}

// Object é um objeto JSON com a ordem dos membros preservada.
type Object struct {
	Keys []string
	M    map[string]any
}

func newObject() *Object { return &Object{M: map[string]any{}} }

// Get devolve o valor (nil se ausente ou null).
func (o *Object) Get(k string) any { return o.M[k] }

// Has diz se a chave existe, mesmo com null.
func (o *Object) Has(k string) bool { _, ok := o.M[k]; return ok }

// Len é o número de membros.
func (o *Object) Len() int { return len(o.Keys) }

func (o *Object) put(k string, v any) {
	if _, ok := o.M[k]; !ok {
		o.Keys = append(o.Keys, k)
	}
	o.M[k] = v
}

func (o *Object) remove(k string) {
	if _, ok := o.M[k]; !ok {
		return
	}
	delete(o.M, k)
	for i, x := range o.Keys {
		if x == k {
			o.Keys = append(o.Keys[:i:i], o.Keys[i+1:]...)
			return
		}
	}
}

func (o *Object) clone() *Object {
	c := &Object{Keys: append([]string(nil), o.Keys...), M: make(map[string]any, len(o.M))}
	for k, v := range o.M {
		c.M[k] = v
	}
	return c
}

// Decimal é um número com fração ou expoente em decimal exato: valor = Unscaled × 10^-Scale.
type Decimal struct {
	Unscaled *big.Int
	Scale    int
}

func decimalOf(i int64) *Decimal { return &Decimal{big.NewInt(i), 0} }

func (d *Decimal) rat() *big.Rat {
	r := new(big.Rat).SetInt(d.Unscaled)
	if d.Scale == 0 {
		return r
	}
	p := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(abs(d.Scale))), nil)
	if d.Scale > 0 {
		return r.Quo(r, new(big.Rat).SetInt(p))
	}
	return r.Mul(r, new(big.Rat).SetInt(p))
}

// Cmp compara pelo valor (1.0 == 1).
func (d *Decimal) Cmp(o *Decimal) int { return d.rat().Cmp(o.rat()) }

func (d *Decimal) precision() int {
	s := new(big.Int).Abs(d.Unscaled).String()
	return len(s)
}

func (d *Decimal) stripTrailingZeros() *Decimal {
	if d.Unscaled.Sign() == 0 {
		return &Decimal{big.NewInt(0), 0}
	}
	u, sc := new(big.Int).Set(d.Unscaled), d.Scale
	ten, m := big.NewInt(10), new(big.Int)
	for {
		q, r := new(big.Int).QuoRem(u, ten, m)
		if r.Sign() != 0 {
			break
		}
		u, sc = q, sc-1
	}
	return &Decimal{u, sc}
}

// String é a forma textual do decimal (notação científica quando o expoente ajustado é menor que -6 ou a escala é negativa).
func (d *Decimal) String() string {
	coeff := new(big.Int).Abs(d.Unscaled).String()
	neg := d.Unscaled.Sign() < 0
	var out string
	adjusted := -d.Scale + (len(coeff) - 1)
	switch {
	case d.Scale == 0:
		out = coeff
	case d.Scale > 0 && adjusted >= -6:
		out = plain(coeff, d.Scale)
	default:
		out = coeff[:1]
		if len(coeff) > 1 {
			out += "." + coeff[1:]
		}
		out += "E"
		if adjusted >= 0 {
			out += "+"
		}
		out += strconv.Itoa(adjusted)
	}
	if neg {
		return "-" + out
	}
	return out
}

// PlainString é o decimal sem notação científica.
func (d *Decimal) PlainString() string {
	coeff := new(big.Int).Abs(d.Unscaled).String()
	var out string
	switch {
	case d.Scale <= 0 && d.Unscaled.Sign() == 0:
		out = "0"
	case d.Scale <= 0:
		out = coeff + strings.Repeat("0", -d.Scale)
	default:
		out = plain(coeff, d.Scale)
	}
	if d.Unscaled.Sign() < 0 {
		return "-" + out
	}
	return out
}

func plain(coeff string, scale int) string {
	if len(coeff) > scale {
		return coeff[:len(coeff)-scale] + "." + coeff[len(coeff)-scale:]
	}
	return "0." + strings.Repeat("0", scale-len(coeff)) + coeff
}

func abs(i int) int {
	if i < 0 {
		return -i
	}
	return i
}

// toDecimal aceita int64 ou *Decimal.
func toDecimal(v any) *Decimal {
	switch x := v.(type) {
	case int64:
		return decimalOf(x)
	case *Decimal:
		return x
	}
	return nil
}

// ---- parser estrito (StrictJson) ----

type jparser struct {
	b         []byte
	i         int
	maxDepth  int
	refuseNul bool
}

// ParseJSON é o parse de configuração e corpus: aceita \u0000 escapado, profundidade 64.
func ParseJSON(b []byte) (any, error) { return parseJSON(b, 64, false) }

// parseBody é o parse de corpo de requisição: NUL recusado, profundidade da rota.
func parseBody(b []byte, maxDepth int) (any, error) { return parseJSON(b, maxDepth, true) }

func parseJSON(b []byte, maxDepth int, refuseNul bool) (v any, err error) {
	defer func() {
		if r := recover(); r != nil {
			a, ok := r.(*Ambiguous)
			if !ok {
				panic(r)
			}
			v, err = nil, a
		}
	}()
	p := &jparser{b: b, maxDepth: maxDepth, refuseNul: refuseNul}
	if len(b) >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf {
		p.fail("bom")
	}
	p.ws()
	v = p.value(0)
	p.ws()
	if p.i != len(b) {
		p.fail("trailing_data")
	}
	return v, nil
}

func (p *jparser) fail(t string) { panic(&Ambiguous{t, ""}) }

// peek devolve o byte na posição atual; ok é falso no fim da entrada.
func (p *jparser) peek() (c byte, ok bool) {
	if p.i < len(p.b) {
		return p.b[p.i], true
	}
	return 0, false
}

// is diz se o byte atual existe e é c.
func (p *jparser) is(c byte) bool {
	b, ok := p.peek()
	return ok && b == c
}

// digit diz se o byte atual existe e é um dígito decimal.
func (p *jparser) digit() bool {
	b, ok := p.peek()
	return ok && isDigit(b)
}

func (p *jparser) ws() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		case '/':
			p.fail("json_comment")
		default:
			return
		}
	}
}

func (p *jparser) value(depth int) any {
	if depth > p.maxDepth {
		p.fail("depth")
	}
	p.ws()
	c, ok := p.peek()
	if !ok {
		p.fail("invalid_json")
	}
	switch c {
	case '{':
		return p.object(depth)
	case '[':
		return p.array(depth)
	case '"':
		return p.str()
	case 't':
		p.literal("true")
		return true
	case 'f':
		p.literal("false")
		return false
	case 'n':
		p.literal("null")
		return nil
	}
	if c == '-' || (c >= '0' && c <= '9') {
		return p.number()
	}
	p.fail("invalid_json")
	return nil
}

func (p *jparser) object(depth int) *Object {
	p.i++
	m := newObject()
	p.ws()
	if p.is('}') {
		p.i++
		return m
	}
	for {
		p.ws()
		if !p.is('"') {
			p.fail("invalid_json")
		}
		k := p.str()
		if m.Has(k) {
			p.fail("duplicate_key")
		}
		p.ws()
		if !p.is(':') {
			p.fail("invalid_json")
		}
		p.i++
		m.put(k, p.value(depth+1))
		p.ws()
		switch c, _ := p.peek(); c {
		case ',':
			p.i++
			p.ws()
			if p.is('}') {
				p.fail("trailing_comma")
			}
			continue
		case '}':
			p.i++
			return m
		}
		p.fail("invalid_json")
	}
}

func (p *jparser) array(depth int) []any {
	p.i++
	l := []any{}
	p.ws()
	if p.is(']') {
		p.i++
		return l
	}
	for {
		l = append(l, p.value(depth+1))
		p.ws()
		switch c, _ := p.peek(); c {
		case ',':
			p.i++
			p.ws()
			if p.is(']') {
				p.fail("trailing_comma")
			}
			continue
		case ']':
			p.i++
			return l
		}
		p.fail("invalid_json")
	}
}

func (p *jparser) literal(w string) {
	for k := 0; k < len(w); k++ {
		if !p.is(w[k]) {
			p.fail("invalid_json")
		}
		p.i++
	}
}

func (p *jparser) str() string {
	p.i++
	var sb strings.Builder
	run := p.i
	for {
		if p.i >= len(p.b) {
			p.fail("invalid_json")
		}
		c := p.b[p.i]
		switch {
		case c == '"' || c == '\\':
			s, err := decodeUTF8(p.b[run:p.i], "")
			if err != nil {
				panic(err)
			}
			sb.WriteString(s)
			if c == '"' {
				p.i++
				return sb.String()
			}
			p.i++
			e, ok := p.peek()
			if !ok {
				p.fail("invalid_json")
			}
			p.i++
			switch e {
			case '"':
				sb.WriteByte('"')
			case '\\':
				sb.WriteByte('\\')
			case '/':
				sb.WriteByte('/')
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'u':
				u := p.hex4()
				switch {
				case u >= 0xd800 && u <= 0xdbff:
					if !p.is('\\') {
						p.fail("lone_surrogate")
					}
					p.i++
					if !p.is('u') {
						p.fail("lone_surrogate")
					}
					p.i++
					lo := p.hex4()
					if lo < 0xdc00 || lo > 0xdfff {
						p.fail("lone_surrogate")
					}
					sb.WriteRune(utf16.DecodeRune(u, lo))
				case u >= 0xdc00 && u <= 0xdfff:
					p.fail("lone_surrogate")
				default:
					if u == 0 && p.refuseNul {
						p.fail("nul")
					}
					sb.WriteRune(u)
				}
			default:
				p.fail("invalid_json")
			}
			run = p.i
		case c < 0x20:
			p.fail("invalid_json")
		default:
			p.i++
		}
	}
}

// hex4 lê os quatro dígitos hexadecimais de um \uXXXX; o resultado fica em [0, 0xFFFF].
func (p *jparser) hex4() rune {
	if p.i+4 > len(p.b) {
		p.fail("invalid_json")
	}
	var v rune
	for k := 0; k < 4; k++ {
		d, ok := hexDigit(p.b[p.i+k])
		if !ok {
			p.fail("invalid_json")
		}
		v = v<<4 | rune(d)
	}
	p.i += 4
	return v
}

// hexDigit devolve o valor (0..15) de um dígito hexadecimal; ok é falso para qualquer outro byte.
func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *jparser) number() any {
	start := p.i
	if p.is('-') {
		p.i++
	}
	intStart := p.i
	if p.is('0') {
		p.i++
		if p.digit() {
			p.fail("leading_zero")
		}
	} else if p.digit() {
		for p.digit() {
			p.i++
		}
	} else {
		p.fail("invalid_json")
	}
	intPart := string(p.b[intStart:p.i])
	integer := true
	frac := ""
	if p.is('.') {
		integer = false
		p.i++
		fs := p.i
		if !p.digit() {
			p.fail("invalid_json")
		}
		for p.digit() {
			p.i++
		}
		frac = string(p.b[fs:p.i])
	}
	exp := 0
	if p.is('e') || p.is('E') {
		integer = false
		p.i++
		neg := false
		if p.is('+') || p.is('-') {
			neg = p.is('-')
			p.i++
		}
		es := p.i
		if !p.digit() {
			p.fail("invalid_json")
		}
		for p.digit() {
			p.i++
		}
		if p.i-es > 3 {
			p.fail("number_out_of_range")
		}
		exp, _ = strconv.Atoi(string(p.b[es:p.i]))
		if neg {
			exp = -exp
		}
	}
	t := string(p.b[start:p.i])
	if integer {
		if len(t) > 17 {
			p.fail("integer_out_of_range")
		}
		v, err := strconv.ParseInt(t, 10, 64)
		if err != nil || v > MaxSafe || v < -MaxSafe {
			p.fail("integer_out_of_range")
		}
		return v
	}
	u, _ := new(big.Int).SetString(intPart+frac, 10)
	if t[0] == '-' {
		u.Neg(u)
	}
	d := &Decimal{u, len(frac) - exp}
	if d.precision() > 40 {
		p.fail("number_out_of_range")
	}
	return d
}

// decodeUTF8 é o decodificador estrito: recusa forma longa, surrogates codificados, bytes soltos e acima de U+10FFFF.
// utf8.DecodeRune já é estrito nesses quatro pontos e devolve RuneError com tamanho 1 para cada um; U+FFFD escrito de
// verdade vem com tamanho 3 e passa. Como o texto inteiro é UTF-8 válido, a string é os próprios bytes.
func decodeUTF8(b []byte, path string) (string, error) {
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n <= 1 {
			return "", &Ambiguous{"invalid_utf8", path}
		}
		i += n
	}
	return string(b), nil
}

// ---- forma canônica (CanonicalJson) ----

// Canonical serializa com chaves em ordem (por unidades UTF-16), sem espaços, em UTF-8.
func Canonical(v any) []byte {
	var sb strings.Builder
	writeCanon(&sb, v)
	return []byte(sb.String())
}

func writeCanon(sb *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		sb.WriteString("null")
	case *Object:
		keys := append([]string(nil), x.Keys...)
		sortUTF16(keys)
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			canonStr(sb, k)
			sb.WriteByte(':')
			writeCanon(sb, x.M[k])
		}
		sb.WriteByte('}')
	case []any:
		sb.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				sb.WriteByte(',')
			}
			writeCanon(sb, e)
		}
		sb.WriteByte(']')
	case []string:
		l := make([]any, len(x))
		for i, s := range x {
			l[i] = s
		}
		writeCanon(sb, l)
	case string:
		canonStr(sb, x)
	case *Decimal:
		sb.WriteString(x.stripTrailingZeros().String())
	case int64:
		sb.WriteString(strconv.FormatInt(x, 10))
	case int:
		sb.WriteString(strconv.Itoa(x))
	case bool:
		sb.WriteString(strconv.FormatBool(x))
	default:
		panic(fmt.Sprintf("tipo sem forma canônica: %T", v))
	}
}

func canonStr(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		case r < 0x20:
			fmt.Fprintf(sb, "\\u%04x", r)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
}

// lessUTF16 compara por unidades UTF-16.
func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func sortUTF16(s []string) { sort.SliceStable(s, func(i, j int) bool { return lessUTF16(s[i], s[j]) }) }

// javaString é o texto de um valor JSON, usado onde o contrato compara por texto.
func javaString(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	case *Decimal:
		return x.String()
	case *Object:
		var sb strings.Builder
		sb.WriteByte('{')
		for i, k := range x.Keys {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(k + "=" + javaString(x.M[k]))
		}
		sb.WriteByte('}')
		return sb.String()
	case []any:
		var sb strings.Builder
		sb.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(javaString(e))
		}
		sb.WriteByte(']')
		return sb.String()
	}
	return fmt.Sprint(v)
}

// javaTrim tira tudo até U+0020 nas pontas.
func javaTrim(s string) string {
	a, b := 0, len(s)
	for a < b && s[a] <= ' ' {
		a++
	}
	for b > a && s[b-1] <= ' ' {
		b--
	}
	return s[a:b]
}

// lowerASCII baixa só A-Z (os valores comparados são ASCII).
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
