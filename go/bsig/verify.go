// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package bsig

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"math/big"
	"net/url"
	"strconv"
	"strings"
)

// Nomes de cabeçalho e valores fixos da assinatura do navegador (S-0046, BK-BS10..BS19).
const (
	HeaderSignature      = "signature"
	HeaderSignatureInput = "signature-input"
	HeaderContentDigest  = "content-digest"
	Label                = "bs"
	Alg                  = "ecdsa-p256-sha256"
	Tag                  = "possessio-bs"
)

// Signed é o pedido como o gate o vê, com o alvo reconstruído da origem configurada da rota.
type Signed struct {
	Method    string
	TargetURI string // origem da rota + caminho cru com a query, exatamente como o navegador mandou
	Headers   map[string][]string
	Body      []byte
	BodySeen  bool
}

// Params são os parâmetros conferidos da assinatura.
type Params struct {
	Components []string
	Created    int64
	Expires    int64 // 0 = sem expires
	Nonce      string
	KeyID      string
	list       innerList
}

// Motivos de recusa da assinatura (sufixo de bsig.<MOTIVO>).
const (
	RMissing    = "MISSING"
	RMalformed  = "MALFORMED"
	RMultiple   = "MULTIPLE"
	RComponents = "COMPONENTS"
	RAlg        = "ALG"
	RStale      = "STALE"
	RNonce      = "NONCE"
	RReplay     = "REPLAY"
	RUnknownKey = "UNKNOWN_KEY"
	ROrigin     = "ORIGIN"
	RSignature  = "SIGNATURE"
	RDigest     = "DIGEST"
	RBodyUnseen = "BODY_UNSEEN"
	RSessionKey = "SESSION_KEY_MISMATCH"
	RUnsigned   = "UNSIGNED_BOUND"
	// RSessionAmbiguous: credencial de sessão repetida ou em excesso (BK-BS38)
	RSessionAmbiguous = "SESSION_AMBIGUOUS"
	RTicket           = "TICKET"
	RUnsupported      = "UNSUPPORTED"
	RRegistration     = "REGISTRATION"
)

// sigError é a recusa tipada.
type sigError struct{ reason string }

func (e *sigError) Error() string { return "assinatura do navegador recusada: " + e.reason }

func refuse(r string) error { return &sigError{r} }

// Reason devolve o motivo de um erro de Parse ou Verify, ou "" se não for deles.
func Reason(err error) string {
	if e, ok := err.(*sigError); ok {
		return e.reason
	}
	return ""
}

func one(h map[string][]string, name string) (string, bool, bool) {
	v := h[name]
	switch len(v) {
	case 0:
		return "", false, false
	case 1:
		return v[0], true, false
	}
	return "", true, true
}

// Present diz se o pedido traz algum dos cabeçalhos de assinatura.
func Present(h map[string][]string) bool {
	return len(h[HeaderSignature]) > 0 || len(h[HeaderSignatureInput]) > 0
}

func validNonce(s string) bool {
	if len(s) < 22 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// HasBody diz se o pedido leva corpo: corpo visto, Content-Length maior que zero ou Transfer-Encoding.
func HasBody(r *Signed) bool {
	if len(r.Body) > 0 || len(r.Headers["transfer-encoding"]) > 0 {
		return true
	}
	for _, v := range r.Headers["content-length"] {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err != nil || n != 0 {
			return true
		}
	}
	return false
}

// Parse lê Signature-Input e Signature e confere a forma (BK-BS11, BK-BS12): rótulo bs, componentes exigidos,
// alg, tag, nonce e keyid. Não toca no relógio nem na chave.
func Parse(r *Signed) (*Params, []byte, error) {
	in, hasIn, multIn := one(r.Headers, HeaderSignatureInput)
	sg, hasSig, multSig := one(r.Headers, HeaderSignature)
	if multIn || multSig {
		return nil, nil, refuse(RMultiple)
	}
	if !hasIn || !hasSig {
		return nil, nil, refuse(RMissing)
	}
	label, list, err := parseSignatureInput(in)
	if err != nil || label != Label {
		return nil, nil, refuse(RMalformed)
	}
	slabel, sig, err := parseByteSeq(sg)
	if err != nil || slabel != Label || len(sig) != 64 {
		return nil, nil, refuse(RMalformed)
	}
	p := &Params{Components: list.items, list: list}
	var alg, tag string
	var hasCreated bool
	for _, x := range list.params {
		switch x.key {
		case "created":
			if !x.isNum {
				return nil, nil, refuse(RMalformed)
			}
			p.Created, hasCreated = x.num, true
		case "expires":
			if !x.isNum {
				return nil, nil, refuse(RMalformed)
			}
			p.Expires = x.num
		case "nonce":
			p.Nonce = x.str
		case "keyid":
			p.KeyID = x.str
		case "alg":
			alg = x.str
		case "tag":
			tag = x.str
		default:
			return nil, nil, refuse(RMalformed)
		}
	}
	if alg != Alg {
		return nil, nil, refuse(RAlg)
	}
	if tag != Tag || !hasCreated || len(p.KeyID) != 43 {
		return nil, nil, refuse(RMalformed)
	}
	if !validNonce(p.Nonce) {
		return nil, nil, refuse(RNonce)
	}
	has := map[string]bool{}
	for _, c := range p.Components {
		has[c] = true
		switch c {
		case "@method", "@target-uri", "@authority", "@path", "@query", HeaderContentDigest, "content-type":
		default:
			return nil, nil, refuse(RComponents)
		}
	}
	if !has["@method"] || !has["@target-uri"] {
		return nil, nil, refuse(RComponents)
	}
	if HasBody(r) && !has[HeaderContentDigest] {
		return nil, nil, refuse(RComponents)
	}
	return p, sig, nil
}

// Base monta a base de assinatura (RFC 9421 §2.5) dos componentes de p sobre o pedido.
func Base(r *Signed, p *Params) (string, error) {
	u, err := url.Parse(r.TargetURI)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", refuse(RMalformed)
	}
	var b strings.Builder
	for _, c := range p.Components {
		var v string
		switch c {
		case "@method":
			v = strings.ToUpper(r.Method)
		case "@target-uri":
			v = r.TargetURI
		case "@authority":
			v = strings.ToLower(u.Host)
		case "@path":
			v = u.EscapedPath()
			if v == "" {
				v = "/"
			}
		case "@query":
			v = "?" + u.RawQuery
		default:
			hv, ok, mult := one(r.Headers, c)
			if !ok || mult {
				return "", refuse(RComponents)
			}
			v = strings.TrimSpace(hv)
		}
		if strings.ContainsAny(v, "\r\n") {
			return "", refuse(RMalformed)
		}
		b.WriteString(`"` + c + `": ` + v + "\n")
	}
	b.WriteString(`"@signature-params": ` + p.list.serialize())
	return b.String(), nil
}

// VerifySignature confere a assinatura ECDSA P-256 (r||s, 64 bytes, IEEE P1363, como o WebCrypto devolve).
func VerifySignature(pub *ecdsa.PublicKey, base string, sig []byte) bool {
	if pub == nil || len(sig) != 64 {
		return false
	}
	h := sha256.Sum256([]byte(base))
	rr := new(big.Int).SetBytes(sig[:32])
	ss := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pub, h[:], rr, ss)
}

// CheckDigest confere Content-Digest (RFC 9530) contra o corpo visto: só sha-256, um membro.
func CheckDigest(r *Signed) error {
	v, ok, mult := one(r.Headers, HeaderContentDigest)
	if !ok || mult {
		return refuse(RDigest)
	}
	label, d, err := parseByteSeq(v)
	if err != nil || label != "sha-256" || len(d) != sha256.Size {
		return refuse(RDigest)
	}
	got := sha256.Sum256(r.Body)
	if subtle.ConstantTimeCompare(got[:], d) != 1 {
		return refuse(RDigest)
	}
	return nil
}
