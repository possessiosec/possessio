// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import "errors"

// Leitor DER mínimo para as extensões de atestação: tamanhos definidos de no máximo 4 bytes, tag de no máximo 4
// bytes de continuação.

const (
	derUniversal = 0
	derContext   = 2
)

var errDER = errors.New("DER fora do perfil")

type derElement struct {
	class       int
	constructed bool
	tag         int
	content     []byte
}

func (e derElement) is(class, tag int) bool { return e.class == class && e.tag == tag }

func (e derElement) children() ([]derElement, error) { return derAll(e.content) }

// integer lê INTEGER/ENUMERATED com sinal, até 8 bytes.
func (e derElement) integer() (int64, error) {
	if len(e.content) == 0 || len(e.content) > 8 {
		return 0, errDER
	}
	v := int64(e.content[0])
	if v >= 0x80 {
		v -= 0x100 // primeiro byte carrega o sinal (complemento de dois)
	}
	for _, b := range e.content[1:] {
		v = v<<8 | int64(b)
	}
	return v, nil
}

type derReader struct {
	b []byte
	i int
}

// derOne lê exatamente um elemento, sem bytes sobrando.
func derOne(data []byte) (derElement, error) {
	d := &derReader{b: data}
	e, err := d.next()
	if err != nil {
		return derElement{}, err
	}
	if d.i != len(data) {
		return derElement{}, errDER
	}
	return e, nil
}

// derAll lê todos os elementos em sequência, sem bytes sobrando.
func derAll(data []byte) ([]derElement, error) {
	d := &derReader{b: data}
	var out []derElement
	for d.i < len(data) {
		e, err := d.next()
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func (d *derReader) u8() (int, error) {
	if d.i >= len(d.b) {
		return 0, errDER
	}
	v := int(d.b[d.i])
	d.i++
	return v, nil
}

func (d *derReader) next() (derElement, error) {
	first, err := d.u8()
	if err != nil {
		return derElement{}, err
	}
	e := derElement{class: first >> 6, constructed: first&0x20 != 0, tag: first & 0x1f}
	if e.tag == 0x1f {
		e.tag = 0
		for n := 1; ; n++ {
			if n > 4 {
				return derElement{}, errDER
			}
			c, err := d.u8()
			if err != nil {
				return derElement{}, err
			}
			e.tag = e.tag<<7 | c&0x7f
			if c&0x80 == 0 {
				break
			}
		}
	}
	l, err := d.u8()
	if err != nil {
		return derElement{}, err
	}
	if l >= 0x80 {
		n := l & 0x7f
		if n == 0 || n > 4 {
			return derElement{}, errDER
		}
		l = 0
		for k := 0; k < n; k++ {
			c, err := d.u8()
			if err != nil {
				return derElement{}, err
			}
			l = l<<8 | c
		}
		if l < 0 || l > 1<<31-1 {
			return derElement{}, errDER
		}
	}
	if l > len(d.b)-d.i {
		return derElement{}, errDER
	}
	e.content = append([]byte(nil), d.b[d.i:d.i+l]...)
	d.i += l
	return e, nil
}
