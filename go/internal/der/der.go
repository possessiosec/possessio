// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package der é o codificador e o leitor DER mínimos (X.690) da PKI e da matrícula: CRL, CSR e
// certificados de teste. O leitor é estrito: tag de um byte, comprimento definido e mínimo de até
// 4 bytes, sem sobra: comprimento não mínimo é recusado.
package der

import (
	"errors"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// Tags usadas.
const (
	Boolean         = 0x01
	Integer         = 0x02
	BitString       = 0x03
	OctetString     = 0x04
	Null            = 0x05
	ObjectID        = 0x06
	Enumerated      = 0x0a
	UTF8String      = 0x0c
	PrintableString = 0x13
	IA5String       = 0x16
	UTCTime         = 0x17
	GeneralizedTime = 0x18
	Sequence        = 0x30
	Set             = 0x31
)

// ErrMalformed é qualquer DER recusado pelo leitor.
var ErrMalformed = errors.New("der: DER malformado")

// y2050 é 2050-01-01T00:00:00Z: a partir daqui o RFC 5280 exige GeneralizedTime.
var y2050 = time.Unix(2524608000, 0).UTC()

var longForm = [...]byte{0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88}

// TLV monta tag, comprimento mínimo e conteúdo.
func TLV(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n+6)
	out = append(out, tag)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	default:
		var l []byte
		for v := n; v > 0; v >>= 8 {
			l = append([]byte{byte(v & 0xff)}, l...)
		}
		// forma longa: 0x80 | número de bytes do comprimento (no máximo 8 num int de 64 bits)
		out = append(out, longForm[len(l)])
		out = append(out, l...)
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Seq é uma SEQUENCE com as partes em ordem.
func Seq(parts ...[]byte) []byte { return TLV(Sequence, parts...) }

// SetOf é um SET com as partes em ordem (o chamador garante a ordem DER).
func SetOf(parts ...[]byte) []byte { return TLV(Set, parts...) }

// twos é o complemento de dois mínimo de um valor não negativo (com 0x00 à frente quando o bit alto
// está ligado). A PKI só codifica números não negativos; negativo é erro de programação.
func twos(v *big.Int) []byte {
	if v.Sign() < 0 {
		panic("der: INTEGER negativo")
	}
	b := v.Bytes()
	if len(b) == 0 || b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

// Int é um INTEGER.
func Int(v *big.Int) []byte { return TLV(Integer, twos(v)) }

// IntN é um INTEGER pequeno.
func IntN(v int64) []byte { return Int(big.NewInt(v)) }

// Enum é um ENUMERATED.
func Enum(v int64) []byte { return TLV(Enumerated, twos(big.NewInt(v))) }

// Bool é um BOOLEAN DER (0xff ou 0x00).
func Bool(v bool) []byte {
	if v {
		return []byte{Boolean, 1, 0xff}
	}
	return []byte{Boolean, 1, 0}
}

// Octets é um OCTET STRING.
func Octets(v []byte) []byte { return TLV(OctetString, v) }

// Bits é um BIT STRING alinhado em byte.
func Bits(v []byte) []byte { return TLV(BitString, []byte{0}, v) }

// NullValue é o NULL.
func NullValue() []byte { return []byte{Null, 0} }

// UTF8 é uma UTF8String.
func UTF8(s string) []byte { return TLV(UTF8String, []byte(s)) }

// Context é [n] construído (EXPLICIT) ou primitivo (IMPLICIT).
func Context(n int, constructed bool, content []byte) []byte {
	tag := 0x80 | byte(n&0x1f)
	if constructed {
		tag |= 0x20
	}
	return TLV(tag, content)
}

// OID codifica um OID em notação de pontos. Entrada inválida é erro de programação.
func OID(dotted string) []byte {
	arcs := strings.Split(dotted, ".")
	if len(arcs) < 2 {
		panic("der: OID inválido " + dotted)
	}
	vals := make([]uint64, len(arcs))
	for i, a := range arcs {
		v, err := strconv.ParseUint(a, 10, 63)
		if err != nil {
			panic("der: OID inválido " + dotted)
		}
		vals[i] = v
	}
	out := base128(nil, vals[0]*40+vals[1])
	for _, v := range vals[2:] {
		out = base128(out, v)
	}
	return TLV(ObjectID, out)
}

func base128(out []byte, v uint64) []byte {
	var tmp []byte
	tmp = append(tmp, byte(v&0x7f))
	for v >>= 7; v > 0; v >>= 7 {
		tmp = append(tmp, byte(v&0x7f)|0x80)
	}
	for i := len(tmp) - 1; i >= 0; i-- {
		out = append(out, tmp[i])
	}
	return out
}

// ErrFraction — instante com fração de segundo.
var ErrFraction = errors.New("der: instante com fração de segundo")

// Time é o Time do RFC 5280 §4.1.2.5: UTCTime até 2049, GeneralizedTime depois; sempre em segundos.
func Time(t time.Time) ([]byte, error) {
	t = t.UTC()
	if t.Nanosecond() != 0 {
		return nil, ErrFraction
	}
	if t.Before(y2050) {
		return TLV(UTCTime, []byte(t.Format("060102150405Z"))), nil
	}
	return TLV(GeneralizedTime, []byte(t.Format("20060102150405Z"))), nil
}

// Element é um elemento lido: tag, conteúdo e a codificação completa.
type Element struct {
	Tag     byte
	Content []byte
	Encoded []byte
}

// Read lê exatamente um elemento que ocupa todo b.
func Read(b []byte) (Element, error) {
	all, err := ReadAll(b)
	if err != nil {
		return Element{}, err
	}
	if len(all) != 1 {
		return Element{}, ErrMalformed
	}
	return all[0], nil
}

// ReadAll lê todos os elementos seguidos de b, sem sobra.
func ReadAll(b []byte) ([]Element, error) {
	var out []Element
	pos := 0
	for pos < len(b) {
		start := pos
		tag := b[pos]
		pos++
		if tag&0x1f == 0x1f {
			return nil, ErrMalformed // tag longa
		}
		if pos >= len(b) {
			return nil, ErrMalformed
		}
		first := int(b[pos])
		pos++
		n := first
		if first >= 0x80 {
			k := first & 0x7f
			if k == 0 || k > 4 || pos+k > len(b) || b[pos] == 0 {
				return nil, ErrMalformed // indefinido, grande demais, truncado ou não mínimo
			}
			n = 0
			for i := 0; i < k; i++ {
				n = n<<8 | int(b[pos])
				pos++
			}
			if n < 0x80 {
				return nil, ErrMalformed // não mínimo
			}
		}
		if n > len(b)-pos {
			return nil, ErrMalformed
		}
		out = append(out, Element{Tag: tag, Content: b[pos : pos+n : pos+n], Encoded: b[start : pos+n : pos+n]})
		pos += n
	}
	return out, nil
}

// Children lê o conteúdo como uma sequência de elementos.
func (e Element) Children() ([]Element, error) { return ReadAll(e.Content) }

// OID devolve o OID em notação de pontos.
func (e Element) OID() (string, error) {
	if e.Tag != ObjectID || len(e.Content) == 0 || e.Content[len(e.Content)-1]&0x80 != 0 {
		return "", ErrMalformed
	}
	var sb strings.Builder
	var v uint64
	first := true
	for i, c := range e.Content {
		if v == 0 && c == 0x80 && (i == 0 || e.Content[i-1]&0x80 == 0) {
			return "", ErrMalformed // arco não mínimo
		}
		if v > 1<<56 {
			return "", ErrMalformed
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 != 0 {
			continue
		}
		if first {
			a := min(v/40, 2)
			sb.WriteString(strconv.FormatUint(a, 10))
			sb.WriteByte('.')
			sb.WriteString(strconv.FormatUint(v-a*40, 10))
			first = false
		} else {
			sb.WriteByte('.')
			sb.WriteString(strconv.FormatUint(v, 10))
		}
		v = 0
	}
	return sb.String(), nil
}

// BitStringBytes é o conteúdo de um BIT STRING sem bits não usados.
func (e Element) BitStringBytes() ([]byte, error) {
	if e.Tag != BitString || len(e.Content) == 0 || e.Content[0] != 0 {
		return nil, ErrMalformed
	}
	return e.Content[1:], nil
}
