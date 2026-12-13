// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limites da expressão linear (BK-G11).
const (
	MaxRepeat = 1000
	MaxStates = 10000
)

const (
	opChar = iota
	opSplit
	opJmp
	opMatch
)

// LinearRegex é a expressão regular em tempo linear (subconjunto RE2), sempre casando o texto inteiro (BK-G11):
// NFA de Thompson simulado em paralelo (Pike VM), O(texto × estados), sem retrocesso. A contagem de
// estados entra no custo checado pelo compilador e é a mesma das ferramentas de autoria do guard.
type LinearRegex struct {
	op, x, y []int
	sets     []*charSet
	source   string
}

// CompileError é contrato, patch ou expressão recusados pelo compilador (falha fechada).
type CompileError struct{ Msg string }

func (e *CompileError) Error() string { return e.Msg }

func compileErrs(reasons []string) *CompileError { return &CompileError{strings.Join(reasons, "; ")} }

// CompileRegex compila; o erro traz "pattern" na mensagem.
func CompileRegex(pattern string) (r *LinearRegex, err error) {
	defer func() {
		if x := recover(); x != nil {
			ce, ok := x.(*CompileError)
			if !ok {
				panic(x)
			}
			r, err = nil, ce
		}
	}()
	n := (&rparser{s: pattern}).parseAll()
	b := &rbuilder{}
	b.emit(n)
	b.add(opMatch, 0, 0, nil)
	if len(b.prog) > MaxStates {
		return nil, &CompileError{fmt.Sprintf("pattern cost: %d states > %d", len(b.prog), MaxStates)}
	}
	r = &LinearRegex{source: pattern}
	for _, p := range b.prog {
		r.op = append(r.op, p[0])
		r.x = append(r.x, p[1])
		r.y = append(r.y, p[2])
	}
	r.sets = b.sets
	return r, nil
}

func mustRegex(p string) *LinearRegex {
	r, err := CompileRegex(p)
	if err != nil {
		panic(err)
	}
	return r
}

// States é o número de estados do programa.
func (r *LinearRegex) States() int { return len(r.op) }

// Source é a expressão como foi escrita.
func (r *LinearRegex) Source() string { return r.source }

// Matches diz se o texto inteiro casa.
func (r *LinearRegex) Matches(s string) bool {
	n := len(r.op)
	cur, next, mark := make([]int, n), make([]int, n), make([]int, n)
	stack := make([]int, 0, 2*n+2)
	gen := 1
	cc := r.add(cur, 0, 0, mark, gen, &stack)
	for _, cp := range s {
		gen++
		nc := 0
		for k := 0; k < cc; k++ {
			pc := cur[k]
			if r.op[pc] == opChar && r.sets[pc].contains(int(cp)) {
				nc = r.add(next, nc, pc+1, mark, gen, &stack)
			}
		}
		cur, next = next, cur
		cc = nc
		if cc == 0 {
			return false
		}
	}
	for k := 0; k < cc; k++ {
		if r.op[cur[k]] == opMatch {
			return true
		}
	}
	return false
}

func (r *LinearRegex) add(list []int, count, pc int, mark []int, gen int, st *[]int) int {
	stack := (*st)[:0]
	stack = append(stack, pc)
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if mark[p] == gen {
			continue
		}
		mark[p] = gen
		switch r.op[p] {
		case opJmp:
			stack = append(stack, r.x[p])
		case opSplit:
			stack = append(stack, r.y[p], r.x[p])
		default:
			list[count] = p
			count++
		}
	}
	*st = stack
	return count
}

// ---- AST ----

type rnode interface{}
type rlit struct{ set *charSet }
type rcat struct{ items []rnode }
type ralt struct{ items []rnode }
type rrep struct {
	body     rnode
	min, max int
}

type charSet struct {
	ranges  [][2]int
	negated bool
}

func (c *charSet) addRange(lo, hi int) *charSet {
	c.ranges = append(c.ranges, [2]int{lo, hi})
	return c
}

func (c *charSet) contains(cp int) bool {
	in := false
	for _, r := range c.ranges {
		if cp >= r[0] && cp <= r[1] {
			in = true
			break
		}
	}
	return in != c.negated
}

func setOf(c int) *charSet { return (&charSet{}).addRange(c, c) }

func dotSet() *charSet { s := (&charSet{}).addRange('\n', '\n'); s.negated = true; return s }

type rbuilder struct {
	prog [][3]int
	sets []*charSet
}

func (b *rbuilder) add(o, a, c int, s *charSet) int {
	if len(b.prog) > MaxStates {
		panic(&CompileError{fmt.Sprintf("pattern cost: more than %d states", MaxStates)})
	}
	b.prog = append(b.prog, [3]int{o, a, c})
	b.sets = append(b.sets, s)
	return len(b.prog) - 1
}

func (b *rbuilder) emit(n rnode) {
	switch t := n.(type) {
	case rlit:
		b.add(opChar, 0, 0, t.set)
	case rcat:
		for _, m := range t.items {
			b.emit(m)
		}
	case ralt:
		var jumps []int
		for k, it := range t.items {
			if k < len(t.items)-1 {
				split := b.add(opSplit, 0, 0, nil)
				b.prog[split][1] = len(b.prog)
				b.emit(it)
				jumps = append(jumps, b.add(opJmp, 0, 0, nil))
				b.prog[split][2] = len(b.prog)
			} else {
				b.emit(it)
			}
		}
		for _, j := range jumps {
			b.prog[j][1] = len(b.prog)
		}
	case rrep:
		for k := 0; k < t.min; k++ {
			b.emit(t.body)
		}
		if t.max < 0 {
			split := b.add(opSplit, 0, 0, nil)
			b.prog[split][1] = len(b.prog)
			b.emit(t.body)
			b.add(opJmp, split, 0, nil)
			b.prog[split][2] = len(b.prog)
		} else {
			var splits []int
			for k := t.min; k < t.max; k++ {
				split := b.add(opSplit, 0, 0, nil)
				b.prog[split][1] = len(b.prog)
				splits = append(splits, split)
				b.emit(t.body)
			}
			for _, s := range splits {
				b.prog[s][2] = len(b.prog)
			}
		}
	}
}

type rparser struct {
	s string
	i int
}

var repeatBody = regexp.MustCompile(`^[0-9]{1,5}(,[0-9]{0,5})?$`)

func (p *rparser) err(why string) *CompileError {
	return &CompileError{fmt.Sprintf("pattern refused (%s) at %d", why, p.i)}
}

func (p *rparser) parseAll() rnode {
	if strings.HasPrefix(p.s, "^") {
		p.i = 1
	}
	n := p.alt(0)
	if p.i == len(p.s)-1 && p.s[p.i] == '$' {
		p.i++
	}
	if p.i != len(p.s) {
		if p.s[p.i] == ')' {
			panic(p.err("unbalanced )"))
		}
		panic(p.err("anchor or character not supported here"))
	}
	return n
}

func (p *rparser) alt(depth int) rnode {
	if depth > 32 {
		panic(p.err("nesting"))
	}
	items := []rnode{p.cat(depth)}
	for p.i < len(p.s) && p.s[p.i] == '|' {
		p.i++
		items = append(items, p.cat(depth))
	}
	if len(items) == 1 {
		return items[0]
	}
	return ralt{items}
}

func (p *rparser) cat(depth int) rnode {
	var items []rnode
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '|' || c == ')' {
			break
		}
		if c == '$' && p.i == len(p.s)-1 {
			break
		}
		items = append(items, p.quant(p.atom(depth)))
	}
	return rcat{items}
}

func (p *rparser) quant(a rnode) rnode {
	if p.i >= len(p.s) {
		return a
	}
	var min, max int
	switch p.s[p.i] {
	case '*':
		min, max = 0, -1
		p.i++
	case '+':
		min, max = 1, -1
		p.i++
	case '?':
		min, max = 0, 1
		p.i++
	case '{':
		cl := strings.IndexByte(p.s[p.i:], '}')
		if cl < 0 {
			panic(p.err("unescaped {"))
		}
		cl += p.i
		body := p.s[p.i+1 : cl]
		if !repeatBody.MatchString(body) {
			panic(p.err("bad repeat"))
		}
		parts := strings.Split(body, ",")
		min, _ = strconv.Atoi(parts[0])
		switch {
		case len(parts) == 1:
			max = min
		case parts[1] == "":
			max = -1
		default:
			max, _ = strconv.Atoi(parts[1])
		}
		if min > MaxRepeat || max > MaxRepeat {
			panic(p.err(fmt.Sprintf("repeat above %d", MaxRepeat)))
		}
		if max >= 0 && max < min {
			panic(p.err("repeat max < min"))
		}
		p.i = cl + 1
	default:
		return a
	}
	if p.i < len(p.s) && (p.s[p.i] == '?' || p.s[p.i] == '+') {
		panic(p.err("lazy or possessive quantifier"))
	}
	if p.i < len(p.s) && strings.IndexByte("*+?{", p.s[p.i]) >= 0 {
		panic(p.err("stacked quantifier"))
	}
	return rrep{a, min, max}
}

func (p *rparser) atom(depth int) rnode {
	c := p.s[p.i]
	switch c {
	case '(':
		p.i++
		if strings.HasPrefix(p.s[p.i:], "?:") {
			p.i += 2
		} else if p.i < len(p.s) && p.s[p.i] == '?' {
			panic(p.err("lookaround, named group or flags"))
		}
		n := p.alt(depth + 1)
		if p.i >= len(p.s) || p.s[p.i] != ')' {
			panic(p.err("unbalanced ("))
		}
		p.i++
		return n
	case '[':
		return rlit{p.cls()}
	case '.':
		p.i++
		return rlit{dotSet()}
	case '\\':
		return rlit{p.escape()}
	case '^', '$':
		panic(p.err("anchor in the middle"))
	case '*', '+', '?', '{':
		panic(p.err("quantifier without operand"))
	case '}', ']':
		panic(p.err("unescaped " + string(c)))
	}
	r, n := utf8.DecodeRuneInString(p.s[p.i:])
	p.i += n
	return rlit{setOf(int(r))}
}

func (p *rparser) escape() *charSet {
	p.i++
	if p.i >= len(p.s) {
		panic(p.err("trailing backslash"))
	}
	e := p.s[p.i]
	p.i++
	switch e {
	case 'd':
		return (&charSet{}).addRange('0', '9')
	case 'D':
		x := (&charSet{}).addRange('0', '9')
		x.negated = true
		return x
	case 'w':
		return wordSet()
	case 'W':
		x := wordSet()
		x.negated = true
		return x
	case 's':
		return spaceSet()
	case 'S':
		x := spaceSet()
		x.negated = true
		return x
	case 'n':
		return setOf('\n')
	case 't':
		return setOf('\t')
	case 'r':
		return setOf('\r')
	}
	if e >= '0' && e <= '9' {
		panic(p.err("backreference"))
	}
	if strings.IndexByte(`\.-[](){}*+?|^$/`, e) >= 0 {
		return setOf(int(e))
	}
	if e >= 0x80 {
		p.i--
		r, n := utf8.DecodeRuneInString(p.s[p.i:])
		p.i += n
		panic(p.err("unsupported escape \\" + string(r)))
	}
	panic(p.err("unsupported escape \\" + string(e)))
}

func wordSet() *charSet {
	return (&charSet{}).addRange('a', 'z').addRange('A', 'Z').addRange('0', '9').addRange('_', '_')
}

func spaceSet() *charSet { return (&charSet{}).addRange(' ', ' ').addRange('\t', '\r') }

func (p *rparser) cls() *charSet {
	p.i++
	out := &charSet{}
	if p.i < len(p.s) && p.s[p.i] == '^' {
		out.negated = true
		p.i++
	}
	first := true
	for {
		if p.i >= len(p.s) {
			panic(p.err("unterminated class"))
		}
		c := p.s[p.i]
		if c == ']' && !first {
			p.i++
			return out
		}
		if strings.HasPrefix(p.s[p.i:], "[:") {
			panic(p.err("POSIX class"))
		}
		var lo int
		if c == '\\' {
			e := p.escape()
			if e.negated || len(e.ranges) != 1 || e.ranges[0][0] != e.ranges[0][1] {
				if e.negated {
					panic(p.err("negated escape inside class"))
				}
				out.ranges = append(out.ranges, e.ranges...)
				first = false
				continue
			}
			lo = e.ranges[0][0]
		} else {
			r, n := utf8.DecodeRuneInString(p.s[p.i:])
			lo = int(r)
			p.i += n
		}
		hi := lo
		if p.i+1 < len(p.s) && p.s[p.i] == '-' && p.s[p.i+1] != ']' {
			p.i++
			if p.s[p.i] == '\\' {
				e := p.escape()
				if len(e.ranges) != 1 || e.ranges[0][0] != e.ranges[0][1] {
					panic(p.err("bad range"))
				}
				hi = e.ranges[0][0]
			} else {
				r, n := utf8.DecodeRuneInString(p.s[p.i:])
				hi = int(r)
				p.i += n
			}
			if hi < lo {
				panic(p.err("bad range"))
			}
		}
		out.addRange(lo, hi)
		first = false
	}
}
