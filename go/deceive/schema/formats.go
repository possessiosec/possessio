// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package schema

import (
	"regexp"
	"strings"
	"time"
)

// FieldType é o tipo JSON de um campo. A ordem importa: em tipo instável, vale o primeiro.
type FieldType int

const (
	String FieldType = iota
	Integer
	Number
	Boolean
	ObjectType
	Array
	Null
)

var typeNames = [...]string{"STRING", "INTEGER", "NUMBER", "BOOLEAN", "OBJECT", "ARRAY", "NULL"}

func (t FieldType) String() string { return typeNames[t] }

func parseType(s string) (FieldType, bool) {
	for i, n := range typeNames {
		if n == s {
			return FieldType(i), true
		}
	}
	return Null, false
}

// Format é o formato de um campo texto, detectado da forma do valor (o valor não é guardado).
type Format int

const (
	None Format = iota
	UUID
	Email
	Date
	DateTime
	Digits
	BRCPF
	BRCNPJ
	// Secret é credencial ou token de sessão: vira canary na zona (BK-V23).
	Secret
	URLPath
)

var formatNames = [...]string{"NONE", "UUID", "EMAIL", "DATE", "DATE_TIME", "DIGITS", "BR_CPF", "BR_CNPJ", "SECRET", "URL_PATH"}

func (f Format) String() string { return formatNames[f] }

// ParseFormat lê o nome do formato.
func ParseFormat(s string) (Format, bool) {
	for i, n := range formatNames {
		if n == s {
			return Format(i), true
		}
	}
	return None, false
}

var (
	reUUID   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reEmail  = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$`)
	reDate   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	reDigits = regexp.MustCompile(`^[0-9]{1,64}$`)
	reCPF    = regexp.MustCompile(`^([0-9]{11}|[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2})$`)
	reCNPJ   = regexp.MustCompile(`^([0-9]{14}|[0-9]{2}\.[0-9]{3}\.[0-9]{3}/[0-9]{4}-[0-9]{2})$`)
	rePath   = regexp.MustCompile(`^/[A-Za-z0-9._~/{}-]*$`)
	reSecret = regexp.MustCompile(`(?i)(token|secret|password|passwd|apikey|api_key|credential)`)
	reJWT    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$`)
)

// Valid é o validador de formato usado na detecção e no teste convincente (BK-V16 b).
func Valid(f Format, v string) bool {
	switch f {
	case None:
		return true
	case Secret:
		return v != ""
	case UUID:
		return reUUID.MatchString(v)
	case Email:
		return reEmail.MatchString(v)
	case Date:
		if !reDate.MatchString(v) {
			return false
		}
		_, err := time.Parse("2006-01-02", v)
		return err == nil
	case DateTime:
		if len(v) < 20 || v[10] != 'T' {
			return false
		}
		_, err := time.Parse(time.RFC3339Nano, v)
		return err == nil
	case Digits:
		return reDigits.MatchString(v)
	case BRCPF:
		return reCPF.MatchString(v) && cpfOK(onlyDigits(v))
	case BRCNPJ:
		return reCNPJ.MatchString(v) && cnpjOK(onlyDigits(v))
	case URLPath:
		return rePath.MatchString(v)
	}
	return false
}

// Detect detecta o formato de um valor; o valor não sai daqui.
func Detect(field, v string) Format {
	switch {
	case (field != "" && reSecret.MatchString(field)) || reJWT.MatchString(v):
		return Secret
	case Valid(UUID, v):
		return UUID
	case Valid(DateTime, v):
		return DateTime
	case Valid(Date, v):
		return Date
	case Valid(Email, v):
		return Email
	case Valid(BRCPF, v):
		return BRCPF
	case Valid(BRCNPJ, v):
		return BRCNPJ
	case Valid(Digits, v):
		return Digits
	case len(v) > 1 && Valid(URLPath, v):
		return URLPath
	}
	return None
}

// merge é o consenso entre duas detecções: igual fica; CPF, CNPJ e dígitos viram dígitos; o resto, None.
func merge(a *Format, b Format) Format {
	if a == nil || *a == b {
		return b
	}
	isDigits := func(f Format) bool { return f == Digits || f == BRCPF || f == BRCNPJ }
	if isDigits(*a) && isDigits(b) {
		return Digits
	}
	return None
}

func onlyDigits(s string) []int {
	var d []int
	for _, r := range s {
		if r >= '0' && r <= '9' {
			d = append(d, int(r-'0'))
		}
	}
	return d
}

func allSame(d []int) bool {
	for _, v := range d {
		if v != d[0] {
			return false
		}
	}
	return true
}

// CPFCheck calcula os dois dígitos verificadores do CPF.
func CPFCheck(nine []int) (int, int) {
	s := 0
	for k := 0; k < 9; k++ {
		s += nine[k] * (10 - k)
	}
	d1 := (s * 10) % 11 % 10
	s = 0
	for k := 0; k < 9; k++ {
		s += nine[k] * (11 - k)
	}
	s += d1 * 2
	return d1, (s * 10) % 11 % 10
}

// CNPJCheck calcula os dois dígitos verificadores do CNPJ.
func CNPJCheck(twelve []int) (int, int) {
	w1 := []int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	w2 := []int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	s := 0
	for k := 0; k < 12; k++ {
		s += twelve[k] * w1[k]
	}
	d1 := 0
	if s%11 >= 2 {
		d1 = 11 - s%11
	}
	s = 0
	for k := 0; k < 12; k++ {
		s += twelve[k] * w2[k]
	}
	s += d1 * w2[12]
	d2 := 0
	if s%11 >= 2 {
		d2 = 11 - s%11
	}
	return d1, d2
}

func cpfOK(d []int) bool {
	if len(d) != 11 || allSame(d) {
		return false
	}
	a, b := CPFCheck(d)
	return d[9] == a && d[10] == b
}

func cnpjOK(d []int) bool {
	if len(d) != 14 || allSame(d) {
		return false
	}
	a, b := CNPJCheck(d)
	return d[12] == a && d[13] == b
}

var (
	reParam  = regexp.MustCompile(`^\{[^/{}]+\}$`)
	reOpaque = regexp.MustCompile(`^[A-Za-z0-9_-]{16,}$`)
)

// Normalize troca identificadores do caminho por {id} para agrupar respostas do mesmo endpoint.
func Normalize(path string) string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	var b strings.Builder
	for _, seg := range strings.Split(path, "/") {
		if seg == "" {
			continue
		}
		b.WriteByte('/')
		if isID(seg) {
			b.WriteString("{id}")
		} else {
			b.WriteString(seg)
		}
	}
	if b.Len() == 0 {
		return "/"
	}
	return b.String()
}

// Segments devolve os segmentos do caminho, sem a consulta.
func Segments(path string) []string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	var out []string
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	if out == nil {
		out = []string{""}
	}
	return out
}

func isID(seg string) bool {
	allDigits := true
	hasDigit := false
	for _, r := range seg {
		if r < '0' || r > '9' {
			allDigits = false
		} else {
			hasDigit = true
		}
	}
	return allDigits || reUUID.MatchString(seg) || reParam.MatchString(seg) || (reOpaque.MatchString(seg) && hasDigit)
}
