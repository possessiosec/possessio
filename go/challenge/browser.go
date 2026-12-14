// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"strconv"
	"strings"
	"time"
)

// Desafio para o navegador sem SDK (BK-CH5x, spec/suite/challenge.md §6.1). Uma navegação de topo não envia
// cabeçalhos próprios nem lê a resposta, então o gate responde com uma página HTML que resolve a prova de trabalho no
// próprio navegador, recebe o passe num cookie e recarrega o endereço original. Pedidos de API e XHR continuam
// recebendo o JSON de BK-CH05.

// ChallengeCookie é o cookie que leva o passe na navegação (BK-CH51). O prefixo __Host- obriga Secure, Path=/ e nenhum
// Domain: o passe não vaza para outro subdomínio nem para HTTP claro.
const ChallengeCookie = "__Host-possessio-pass"

// HeaderPassCookie pede o passe também em cookie (BK-CH52); só a página do desafio manda.
const HeaderPassCookie = "possessio-pass-cookie"

// Navigation diz se o pedido é uma navegação de navegador que deve ver a página (BK-CH50): GET ou HEAD e
// sec-fetch-mode navigate; sem os cabeçalhos Fetch Metadata (navegador antigo), Accept com text/html e sem
// X-Requested-With. Qualquer outro pedido recebe o JSON.
func Navigation(method string, h map[string][]string) bool {
	if method != "GET" && method != "HEAD" {
		return false
	}
	one := func(n string) (string, bool) {
		v := h[n]
		if len(v) != 1 {
			return "", len(v) > 1
		}
		return strings.ToLower(strings.TrimSpace(v[0])), false
	}
	if m, multi := one("sec-fetch-mode"); multi {
		return false
	} else if m != "" {
		return m == "navigate"
	}
	if _, has := h["x-requested-with"]; has {
		return false
	}
	a, multi := one("accept")
	return !multi && strings.Contains(a, "text/html")
}

// cookiePass devolve o passe do cookie quando há exatamente um; dois ou mais contam como nenhum.
func cookiePass(h map[string][]string) string {
	found := ""
	n := 0
	for _, line := range h["cookie"] {
		for _, part := range strings.Split(line, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && name == ChallengeCookie {
				found = value
				n++
			}
		}
	}
	if n != 1 {
		return ""
	}
	return found
}

// StripPassCookie tira o cookie do passe das linhas Cookie antes do backend (BK-CH53). Devolve a linha que sobra
// (vazia se nada sobrou) e se havia o cookie.
func StripPassCookie(lines []string) (string, bool) {
	var keep []string
	had := false
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if name, _, _ := strings.Cut(p, "="); name == ChallengeCookie {
				had = true
				continue
			}
			keep = append(keep, p)
		}
	}
	return strings.Join(keep, "; "), had
}

func passCookie(tok string, ttl time.Duration) string {
	return ChallengeCookie + "=" + tok + "; Max-Age=" + strconv.Itoa(int(ttl/time.Second)) + "; Path=/; Secure; HttpOnly; SameSite=Lax"
}

// pageStyle e pageScript ficam fora do HTML para o hash da CSP ser fixo; o desafio vai num meta.
const pageStyle = `body{font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f7f9;color:#1d232b}main{max-width:32rem;padding:2rem;text-align:center}h1{font-size:1.25rem;margin:0 0 .75rem}p{margin:.5rem 0}.bar{height:4px;background:#dfe3e8;border-radius:2px;overflow:hidden;margin:1.25rem 0}.bar i{display:block;height:100%;width:30%;background:#2f6fde;animation:m 1.2s ease-in-out infinite}@keyframes m{0%{margin-left:-30%}100%{margin-left:100%}}@media (prefers-reduced-motion:reduce){.bar i{animation:none;width:100%}}@media (prefers-color-scheme:dark){body{background:#14181d;color:#e6e9ee}.bar{background:#2a3038}}`

// pageScript resolve BK-CH12 com SHA-256 em JavaScript puro (o crypto.subtle é assíncrono e lento para centenas de
// milhares de tentativas), em fatias para não travar a página, e manda a solução ao mesmo endereço.
const pageScript = `(function(){"use strict";
var m=document.querySelector('meta[name="possessio-challenge"]'),st=document.getElementById("s");
if(!m){return}var tok=m.getAttribute("content"),bits=parseInt(m.getAttribute("data-bits"),10);
var K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];
var W=new Int32Array(64);
function sha(s){var l=s.length,nb=((l+8)>>6)+1,X=new Int32Array(nb*16),i,j;
for(i=0;i<l;i++){X[i>>2]|=(s.charCodeAt(i)&255)<<(24-(i&3)*8)}X[l>>2]|=128<<(24-(l&3)*8);X[nb*16-1]=l*8;
var h0=1779033703,h1=-1150833019,h2=1013904242,h3=-1521486534,h4=1359893119,h5=-1694144372,h6=528734635,h7=1541459225;
for(j=0;j<nb*16;j+=16){var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7,t1,t2,x,y;
for(i=0;i<64;i++){if(i<16){W[i]=X[j+i]}else{x=W[i-15];y=W[i-2];W[i]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+W[i-7]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+W[i-16])|0}
t1=(h+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+((e&f)^(~e&g))+K[i]+W[i])|0;
t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&b)^(a&c)^(b&c)))|0;
h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0}
h0=(h0+a)|0;h1=(h1+b)|0;h2=(h2+c)|0;h3=(h3+d)|0;h4=(h4+e)|0;h5=(h5+f)|0;h6=(h6+g)|0;h7=(h7+h)|0}
return[h0,h1,h2,h3,h4,h5,h6,h7]}
function lz(d){var n=0,i,w;for(i=0;i<8;i++){w=d[i]>>>0;if(w===0){n+=32;continue}return n+Math.clz32(w)}return n}
function say(t){if(st){st.textContent=t}}
var key="possessio-challenge-tries",tries=0;try{tries=parseInt(sessionStorage.getItem(key)||"0",10)}catch(e){}
if(tries>=3){try{sessionStorage.removeItem(key)}catch(e){}say("The check could not be completed. Make sure cookies are enabled for this site and reload the page.");return}
var p=tok+"~",n=0;
function done(nonce){try{sessionStorage.setItem(key,String(tries+1))}catch(e){}
var hd={};hd["possessio-pow"]=p+nonce;hd["possessio-pass-cookie"]="1";
fetch(location.href,{method:"GET",headers:hd,credentials:"same-origin",cache:"no-store",redirect:"manual"}).then(go,go)}
function go(){location.replace(location.href)}
function step(){var end=n+25000;for(;n<end;n++){var x=n.toString(36);if(lz(sha(p+x))>=bits){done(x);return}}setTimeout(step,0)}
if(isNaN(bits)||bits<1||bits>32){return}setTimeout(step,0)})();`

var (
	pageCSP = "default-src 'none'; script-src '" + cspHash(pageScript) + "'; style-src '" + cspHash(pageStyle) +
		"'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

func cspHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256-" + base64.StdEncoding.EncodeToString(h[:])
}

// browserPage é a página do desafio (BK-CH54): CSP própria só com os hashes do estilo e do script, sem recurso
// externo, sem cache, sem moldura.
func browserPage(tok string, bits int) (string, map[string]string) {
	body := `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<meta name="robots" content="noindex,nofollow"><meta name="possessio-challenge" content="` + html.EscapeString(tok) +
		`" data-bits="` + strconv.Itoa(bits) + `"><title>Checking your browser</title><style>` + pageStyle + `</style></head>` +
		`<body><main><h1>Checking your browser</h1><p>This site is receiving unusual traffic. Your browser is completing a short automatic check, and the page will continue on its own in a few seconds.</p>` +
		`<div class="bar" aria-hidden="true"><i></i></div><p id="s" role="status" aria-live="polite">Working…</p>` +
		`<noscript><p>JavaScript is needed to complete this check. Turn it on for this site, or try again in a few minutes.</p></noscript>` +
		`</main><script>` + pageScript + `</script></body></html>`
	return body, map[string]string{
		"content-type":            "text/html; charset=utf-8",
		"content-security-policy": pageCSP,
		"cache-control":           "no-store",
		"x-content-type-options":  "nosniff",
		"x-frame-options":         "DENY",
		"referrer-policy":         "no-referrer",
	}
}
