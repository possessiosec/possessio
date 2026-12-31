// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"fmt"
	"regexp"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	ctypes "github.com/corazawaf/coraza/v3/types"
)

// Logger receives one line per rule match. The line never carries request values (BK-WAF22).
type Logger interface {
	Printf(format string, args ...any)
}

// Request is what Envoy sends over ext_proc: HTTP/2 style headers (:method, :path, :authority) and the buffered body.
type Request struct {
	Headers [][2]string
	Body    []byte
	Source  string // downstream address, without port
	// Platform comes from the ext_proc stream metadata the edge sets per application (BK-WAF47), never from a
	// request header.
	Platform string
	// BodyLimit is the application's body limit from the same stream metadata (bodylimit.MetadataKey, BK-UL05), as
	// the edge wrote it; empty is Config.BodyLimit.
	BodyLimit string
	// Methods are the extra methods the application declared, from the same stream metadata (MethodsMetadataKey,
	// BK-WAF72), as the edge wrote them; empty is the list of the rule set.
	Methods string
	// Provider is the provider in front of the edge, from the same stream metadata (ProviderMetadataKey, BK-PM39).
	Provider string
}

// Verdict is the inspector's answer. In monitor, Block is false and WouldBlock says what enforce would do.
type Verdict struct {
	Block      bool
	WouldBlock bool
	Status     int
	Rule       int // rule that decided, for the local reply header (no values)
}

// RuleBodyLimit is the local rule id logged for a body above Config.BodyLimit: refused in enforce, a would-block in
// monitor (BK-WAF16, BK-WAF30). It is outside the CRS range, so Match.Blocking counts it for readiness.
const RuleBodyLimit = 18003

// Local refusal rules of config.go (BK-WAF40, BK-WAF41): in enforce they deny with 403, in monitor they log a
// would-block. They are outside the CRS range, so Match.Blocking counts them for readiness.
const (
	RuleMultiRange   = 18020 // Range or Request-Range with more than one range
	RuleShortName    = 18021 // 8.3 short name in the path
	RuleRangeHeaders = 18022 // more than one Range header
)

// Inspector runs Coraza with CRS natively (S-0021 variant B). Safe for concurrent use.
type Inspector struct {
	cfg     Config
	waf     coraza.WAF
	log     Logger
	patches []*patchEngine // patch virtual, depois do CRS: enforce primeiro, monitor por último (BK-EX55)
	// platforms are the enforce engines of the platform rules (BK-WAF47), by platform.
	platforms map[string]coraza.WAF
	// positive is the positive model per route (BK-PM7), run after every rule; nil when not configured.
	positive *Positive
	// exact is the CRS engine for the files the positive model knows by their exact path (BK-WAF74): the same rules,
	// except that 933180 does not read the path. nil when there is none.
	exact coraza.WAF
}

var requestID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// NewInspector compiles the rule set once. It refuses an invalid configuration.
func NewInspector(c Config, log Logger) (*Inspector, error) {
	ds, err := c.Directives()
	if err != nil {
		return nil, err
	}
	w, err := newCRSEngine(ds, log)
	if err != nil {
		return nil, err
	}
	platforms, err := newPlatformEngines(c, log)
	if err != nil {
		return nil, err
	}
	return &Inspector{cfg: c, waf: w, log: log, platforms: platforms}, nil
}

func newCRSEngine(directives []string, log Logger) (coraza.WAF, error) {
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(strings.Join(directives, "\n")).
		WithErrorCallback(func(m ctypes.MatchedRule) { log.Printf("%s", redacted(m)) }))
	if err != nil {
		return nil, fmt.Errorf("waf: compile rules: %w", err)
	}
	return w, nil
}

// redacted names the match without values: the matched data and the rule message (which can expand MATCHED_VAR)
// are left out, and the path loses its query (BK-WAF22). The format is the one ParseWAFLine reads.
func redacted(m ctypes.MatchedRule) string {
	return logLine(m.Rule().ID(), m.Rule().Severity().String(), m.Disruptive() || localRefusal(m.Rule().ID()), m.TransactionID(), m.URI())
}

func logLine(rule int, severity string, disruptive bool, txID, uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if len(uri) > 256 {
		uri = uri[:256]
	}
	uri = strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, uri)
	return fmt.Sprintf("possessio-waf rule=%d severity=%s disruptive=%t tx=%q path=%q",
		rule, severity, disruptive, txID, uri)
}

// Inspect evaluates request headers and body. A request the WAF cannot read is refused in every mode (BK-WAF12).
// The positive model, when configured, runs after the rules and only adds refusals (BK-PM7). A control byte is
// refused first, in every mode (BK-WAF67).
func (in *Inspector) Inspect(r Request) Verdict {
	if v, ok := in.controlRefusal(r); ok {
		return v
	}
	var elsewhere bool
	v := in.inspectRules(r, &elsewhere)
	if v.Block || in.positive == nil {
		return v
	}
	if pv, ok := in.judgePositive(r, elsewhere); ok {
		return pv
	}
	return v
}

// inspectRules runs the rules. elsewhere is set when rule 933180 matched anything but the path (BK-PM50).
func (in *Inspector) inspectRules(r Request, elsewhere *bool) Verdict {
	var method, path, authority, rid string
	for _, h := range r.Headers {
		switch strings.ToLower(h[0]) {
		case ":method":
			method = h[1]
		case ":path":
			path = h[1]
		case ":authority":
			authority = h[1]
		case "x-request-id":
			rid = h[1]
		}
	}
	unreadable := Verdict{Block: true, WouldBlock: true, Status: 503}
	if method == "" || path == "" {
		return unreadable
	}
	h := head{method: method, path: path, authority: authority, rid: rid}
	limit := in.cfg.requestLimit(r.BodyLimit)
	// The CRS reads an Engine.IO polling body decoded, as JSON (BK-WAF70); any other request reads as it came.
	view, decoded := engineIOView(r, method, path, limit)
	var crsWould bool
	it, res := runMethods(in.crsEngine(r), view, h, limit, in.cfg.requestMethods(r.Methods), func(tx ctypes.Transaction) {
		crsWould = in.cfg.Mode == ModeMonitor && wouldBlock(tx)
		*elsewhere = callElsewhere(tx)
	})
	if !res.ok {
		return unreadable
	}
	var v Verdict
	switch {
	case res.tooLarge:
		// Checked here, not left to Coraza: DetectionOnly turns SecRequestBodyLimitAction Reject into ProcessPartial,
		// which inspects a prefix and lets the rest through unseen (BK-WAF16). Monitor still never blocks (BK-WAF30);
		// an enforce virtual patch, which reads the body in part, can still refuse below (BK-EX55).
		in.log.Printf("%s", logLine(RuleBodyLimit, "critical", true, res.txID, path))
		if v = in.verdict(413, RuleBodyLimit); v.Block {
			return v
		}
	case it != nil:
		if v = in.verdict(it.Status, it.RuleID); v.Block {
			return v
		}
	case crsWould:
		v = Verdict{WouldBlock: true, Status: 403}
	}
	// O pedido como veio e, se for Engine.IO, também decodificado: regra de plataforma e patch só ganham o que ler.
	reads := []Request{r}
	if decoded {
		reads = append(reads, view)
	}
	// Regras da plataforma marcada pela borda (BK-WAF47): em enforce em qualquer modo do CRS, só acrescentam recusas.
	if p := in.platforms[r.Platform]; p != nil {
		for _, q := range reads {
			it, res := run(p, q, h, 0, nil)
			if !res.ok {
				return unreadable
			}
			if it != nil {
				return Verdict{Block: true, WouldBlock: true, Status: 403, Rule: it.RuleID}
			}
		}
	}
	// Patch virtual depois do CRS, em motores à parte (BK-EX55): só pode acrescentar recusas, nunca tirar uma.
	for _, p := range in.patches {
		for _, q := range reads {
			it, res := run(p.waf, q, h, 0, nil)
			if !res.ok {
				return unreadable
			}
			if it != nil && p.mode == ModeEnforce {
				return Verdict{Block: true, WouldBlock: true, Status: 403, Rule: it.RuleID}
			}
		}
	}
	return v
}

type head struct{ method, path, authority, rid string }

// runResult diz se o motor leu o pedido (ok false é pedido ilegível, BK-WAF12) e se o corpo passou de bodyLimit
// (tooLarge: o corpo não foi entregue ao motor; txID é o da transação, para a linha da regra 18003).
type runResult struct {
	ok       bool
	tooLarge bool
	txID     string
}

// run avalia cabeçalhos e corpo num motor. Com bodyLimit > 0, um corpo acima dele não chega ao motor e volta como
// tooLarge depois dos cabeçalhos (o motor do CRS, BK-WAF16); com 0, o motor lê o corpo conforme a própria
// configuração (os motores de patch leem em parte). after vê a transação antes de fechar.
func run(w coraza.WAF, r Request, h head, bodyLimit int, after func(ctypes.Transaction)) (*ctypes.Interruption, runResult) {
	return runMethods(w, r, h, bodyLimit, "", after)
}

// runMethods é run com a lista de métodos que a regra 911100 lê neste pedido (BK-WAF72); vazia, vale a do conjunto.
func runMethods(w coraza.WAF, r Request, h head, bodyLimit int, methods string, after func(ctypes.Transaction)) (*ctypes.Interruption, runResult) {
	var tx ctypes.Transaction
	if requestID.MatchString(h.rid) {
		tx = w.NewTransactionWithID(h.rid)
	} else {
		tx = w.NewTransaction()
	}
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	if methods != "" && !allowMethods(tx, methods) {
		return nil, runResult{}
	}
	tx.ProcessConnection(r.Source, 0, "", 0)
	tx.ProcessURI(h.path, h.method, "HTTP/2.0")
	if h.authority != "" {
		tx.AddRequestHeader("Host", h.authority)
		tx.SetServerName(strings.Split(h.authority, ":")[0])
	}
	for _, hd := range r.Headers {
		if !strings.HasPrefix(hd[0], ":") {
			tx.AddRequestHeader(hd[0], hd[1])
		}
	}
	it := tx.ProcessRequestHeaders()
	if it == nil && bodyLimit > 0 && len(r.Body) > bodyLimit {
		return nil, runResult{ok: true, tooLarge: true, txID: tx.ID()}
	}
	if it == nil && len(r.Body) > 0 {
		var err error
		if it, _, err = tx.WriteRequestBody(r.Body); err != nil {
			return nil, runResult{}
		}
	}
	if it == nil {
		var err error
		if it, err = tx.ProcessRequestBody(); err != nil {
			return nil, runResult{}
		}
	}
	if after != nil {
		after(tx)
	}
	return it, runResult{ok: true}
}

func (in *Inspector) verdict(status, rule int) Verdict {
	if status == 0 {
		status = 403
	}
	if in.cfg.Mode == ModeMonitor {
		return Verdict{WouldBlock: true, Status: status, Rule: rule}
	}
	return Verdict{Block: true, WouldBlock: true, Status: status, Rule: rule}
}

func wouldBlock(tx ctypes.Transaction) bool {
	for _, m := range tx.MatchedRules() {
		if id := m.Rule().ID(); id == ruleInboundAnomaly || id == ruleInboundAnomalyPhase || localRefusal(id) {
			return true
		}
	}
	return false
}
