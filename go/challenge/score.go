// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"errors"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Pontuação de risco no gate (S-0033, BK-RS): sinais que o servidor vê (fingerprint TLS escrito pela borda,
// endereço, ritmo dos pedidos) somam pontos; acima do limiar, em `enforce`, o cliente recebe o desafio mesmo fora
// do ataque e com mais bits. A pontuação nunca recusa um pedido. A nota do navegador só é registrada.

// Signals é o que o gate entrega ao Scorer.
type Signals struct {
	Subject        string
	RemoteIP       string
	UserAgent      string
	TLSFingerprint string // "ja3:<md5>" ou "ja4:<a>_<b>_<c>", só da borda
	Behavior       string // cabeçalho possessio-behavior do SDK web
}

// Risk é o resultado; vai para o desafio e para os metadados do Envoy.
type Risk struct {
	Points    int
	Reasons   []string
	Enforce   bool // limiar atingido em modo enforce: desafio para este cliente
	ExtraBits int
	// ExtraBitsNoRhythm é ExtraBits sem os pontos de ritmo: o passe do cookie (BK-CH51) tolera a rajada de
	// subrecursos da página que acabou de pagar, mas não lista de endereço, impressão TLS nem outro sinal.
	ExtraBitsNoRhythm int
	Behavior          *float64 // nota do navegador (0 robô, 1 humano), só observada
	BehaviorSource    string
}

// AddressList é uma lista de redes com peso (datacenter, saída de Tor, reputação própria).
type AddressList struct {
	Name     string
	Prefixes []netip.Prefix
	Points   int
}

// ScoreConfig é o bloco "challenge.score".
type ScoreConfig struct {
	Mode                   string // monitor (padrão) ou enforce
	Threshold              int
	TLSSuspicious          []string
	TLSPoints, MismatchPts int
	Addresses              []AddressList
	MaxPerSecond           int
	RatePoints, RegularPts int
	MaxSubjects            int
}

var errScore = errors.New("challenge: pontuação inválida")

func lowerName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func ranged(m map[string]any, k string, d, lo, hi int) (int, bool) {
	v, ok := intOf(m, k, d)
	return v, ok && v >= lo && v <= hi
}

// ParseScoreConfig lê o bloco; nil é o padrão (monitor, sem listas, ritmo com teto de 20/s).
func ParseScoreConfig(m map[string]any) (ScoreConfig, error) {
	c := ScoreConfig{}
	if !only(m, "mode", "threshold", "tls", "addresses", "rhythm") {
		return c, errScore
	}
	mode, ok := strOf(m, "mode")
	if !ok || mode != "" && mode != "monitor" && mode != "enforce" {
		return c, errScore
	}
	c.Mode = mode
	if c.Mode == "" {
		c.Mode = "monitor"
	}
	var ok1 bool
	if c.Threshold, ok1 = ranged(m, "threshold", 50, 1, 1000); !ok1 {
		return c, errScore
	}
	tls, _ := m["tls"].(map[string]any)
	if m["tls"] != nil && tls == nil || !only(tls, "suspicious", "points", "mismatchPoints") {
		return c, errScore
	}
	var ok2, ok3 bool
	c.TLSPoints, ok2 = ranged(tls, "points", 40, 0, 100)
	c.MismatchPts, ok3 = ranged(tls, "mismatchPoints", 30, 0, 100)
	if !ok2 || !ok3 {
		return c, errScore
	}
	if v, has := tls["suspicious"]; has {
		l, ok := v.([]any)
		if !ok || len(l) > 10_000 {
			return c, errScore
		}
		for _, x := range l {
			s, ok := x.(string)
			if !ok || len(s) > 128 || !(strings.HasPrefix(s, "ja3:") || strings.HasPrefix(s, "ja4:")) || len(s) < 6 {
				return c, errScore
			}
			c.TLSSuspicious = append(c.TLSSuspicious, s)
		}
	}
	if v, has := m["addresses"]; has {
		l, ok := v.([]any)
		if !ok || len(l) > 64 {
			return c, errScore
		}
		for _, x := range l {
			a, _ := x.(map[string]any)
			if a == nil || !only(a, "name", "cidrs", "points") {
				return c, errScore
			}
			name, _ := a["name"].(string)
			pts, ok := ranged(a, "points", -1, 0, 100)
			cidrs, _ := a["cidrs"].([]any)
			if !lowerName(name) || !ok || len(cidrs) == 0 || len(cidrs) > 100_000 {
				return c, errScore
			}
			al := AddressList{Name: name, Points: pts}
			for _, y := range cidrs {
				s, _ := y.(string)
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return c, errScore
				}
				al.Prefixes = append(al.Prefixes, p.Masked())
			}
			c.Addresses = append(c.Addresses, al)
		}
	}
	r, _ := m["rhythm"].(map[string]any)
	if m["rhythm"] != nil && r == nil || !only(r, "maxPerSecond", "points", "regularPoints", "maxSubjects") {
		return c, errScore
	}
	var a, b, d, e bool
	c.MaxPerSecond, a = ranged(r, "maxPerSecond", 20, 1, 1000)
	c.RatePoints, b = ranged(r, "points", 30, 0, 100)
	c.RegularPts, d = ranged(r, "regularPoints", 20, 0, 100)
	c.MaxSubjects, e = ranged(r, "maxSubjects", 100_000, 100, 1_000_000)
	if !a || !b || !d || !e {
		return c, errScore
	}
	return c, nil
}

const window = 16

type trail struct {
	at []time.Time
}

// Scorer soma os sinais. Seguro para uso concorrente; o ritmo é por instância do gate.
type Scorer struct {
	cfg   ScoreConfig
	clock func() time.Time
	mu    sync.Mutex
	seen  map[string]*trail
}

// NewScorer monta o Scorer.
func NewScorer(c ScoreConfig, clock func() time.Time) *Scorer {
	return &Scorer{cfg: c, clock: clock, seen: map[string]*trail{}}
}

func (s *Scorer) subjects() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}

func browserUA(ua string) bool {
	if !strings.Contains(ua, "Mozilla/5.0") {
		return false
	}
	for _, b := range []string{"Chrome/", "Firefox/", "Safari/", "Edg/"} {
		if strings.Contains(ua, b) {
			return true
		}
	}
	return false
}

// Score avalia um pedido.
func (s *Scorer) Score(sig Signals) Risk {
	var r Risk
	add := func(pts int, reason string) {
		if pts > 0 {
			r.Points += pts
			r.Reasons = append(r.Reasons, reason)
		}
	}
	if fp := sig.TLSFingerprint; fp != "" {
		for _, p := range s.cfg.TLSSuspicious {
			if strings.HasPrefix(fp, p) {
				add(s.cfg.TLSPoints, "tls.LISTED")
				break
			}
		}
		// JA4: a primeira parte termina no ALPN; "00" é sem ALPN, o que nenhum navegador atual faz.
		if a, ok := strings.CutPrefix(fp, "ja4:"); ok {
			first, _, _ := strings.Cut(a, "_")
			if len(first) == 10 && strings.HasSuffix(first, "00") && browserUA(sig.UserAgent) {
				add(s.cfg.MismatchPts, "tls.UA_MISMATCH")
			}
		}
	}
	if ip, err := netip.ParseAddr(sig.RemoteIP); err == nil {
		ip = ip.Unmap()
		for _, l := range s.cfg.Addresses {
			for _, p := range l.Prefixes {
				if p.Contains(ip) {
					add(l.Points, "address."+l.Name)
					break
				}
			}
		}
	}
	rhythmPts := 0
	s.rhythm(sig.Subject, func(pts int, reason string) {
		if pts > 0 {
			rhythmPts += pts
		}
		add(pts, reason)
	})
	if sig.Behavior != "" {
		if v, src, ok := parseBehavior(sig.Behavior); ok {
			r.Behavior, r.BehaviorSource = &v, src
		} else {
			r.Reasons = append(r.Reasons, "behavior.MALFORMED")
		}
	}
	if s.cfg.Mode == "enforce" && r.Points >= s.cfg.Threshold {
		r.Enforce = true
		r.ExtraBits = min(6, 1+(r.Points-s.cfg.Threshold)/25)
		if rest := r.Points - rhythmPts; rest >= s.cfg.Threshold {
			r.ExtraBitsNoRhythm = min(6, 1+(rest-s.cfg.Threshold)/25)
		}
	}
	return r
}

func (s *Scorer) rhythm(subject string, add func(int, string)) {
	if subject == "" {
		return
	}
	now := s.clock()
	s.mu.Lock()
	t := s.seen[subject]
	if t == nil {
		if len(s.seen) >= s.cfg.MaxSubjects {
			for k, v := range s.seen {
				if now.Sub(v.at[len(v.at)-1]) > time.Minute {
					delete(s.seen, k)
				}
			}
			for k := range s.seen {
				if len(s.seen) < s.cfg.MaxSubjects {
					break
				}
				delete(s.seen, k)
			}
		}
		t = &trail{}
		s.seen[subject] = t
	}
	t.at = append(t.at, now)
	if len(t.at) > window {
		t.at = t.at[len(t.at)-window:]
	}
	at := append([]time.Time(nil), t.at...)
	s.mu.Unlock()

	recent := 0
	for _, x := range at {
		if now.Sub(x) < time.Second {
			recent++
		}
	}
	if recent > s.cfg.MaxPerSecond {
		add(s.cfg.RatePoints, "rhythm.RATE")
	}
	if len(at) >= 9 {
		var sum, sq float64
		n := float64(len(at) - 1)
		for i := 1; i < len(at); i++ {
			d := at[i].Sub(at[i-1]).Seconds()
			sum += d
			sq += d * d
		}
		mean := sum / n
		sd := math.Sqrt(math.Max(0, sq/n-mean*mean))
		if mean >= 0.2 && mean <= 30 && sd/mean < 0.05 {
			add(s.cfg.RegularPts, "rhythm.REGULAR")
		}
	}
}

// parseBehavior lê "v=1;score=<0..1>[;source=<nome>]".
func parseBehavior(h string) (float64, string, bool) {
	if len(h) > 256 {
		return 0, "", false
	}
	var v, score, src string
	for _, part := range strings.Split(h, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return 0, "", false
		}
		switch k {
		case "v":
			v = val
		case "score":
			score = val
		case "source":
			src = val
		default:
			return 0, "", false
		}
	}
	f, err := strconv.ParseFloat(score, 64)
	if v != "1" || err != nil || math.IsNaN(f) || f < 0 || f > 1 || src != "" && !lowerName(src) {
		return 0, "", false
	}
	return f, src, true
}
