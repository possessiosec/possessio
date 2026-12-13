// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// legacy é a aplicação legada do laboratório: não sabe nada do Possessio.
func legacy(args []string) {
	fs := flag.NewFlagSet("legacy", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:18091", "endereço")
	_ = fs.Parse(args)
	var mu sync.Mutex
	sessions := map[string]string{}
	user := func(r *http.Request) string {
		c, err := r.Cookie("PHPSESSID")
		if err != nil {
			return ""
		}
		mu.Lock()
		defer mu.Unlock()
		return sessions[c.Value]
	}
	csp := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; connect-src 'self' ws://"+r.Host+"; img-src 'self'")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		csp(w, r)
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			b := make([]byte, 16)
			_, _ = rand.Read(b)
			id := fmt.Sprintf("%x", b)
			mu.Lock()
			sessions[id] = r.PostForm.Get("user")
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, `<!doctype html><title>Login</title><form method="post" action="/login">`+
			`<input name="user" id="user" value="ana"><input name="pass" type="password" id="pass" value="x">`+
			`<button id="go">Entrar</button></form>`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		u := user(r)
		if u == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		csp(w, r)
		_, _ = io.WriteString(w, `<!doctype html><title>Legado</title><h1 id="who">`+html.EscapeString(u)+`</h1>`+
			`<form id="t" method="post" action="/transfer"><input name="amount" value="10"><button id="send">Enviar</button></form>`+
			`<img id="px" src="/pixel.gif"><pre id="out"></pre><script src="/app.js"></script>`)
	})
	// /autologin: entra sozinho (para o Safari do simulador, sem toque na tela)
	mux.HandleFunc("/autologin", func(w http.ResponseWriter, r *http.Request) {
		csp(w, r)
		_, _ = io.WriteString(w, `<!doctype html><title>Login</title><form id="f" method="post" action="/login">`+
			`<input name="user" value="ana"><input name="pass" type="password" value="x"></form><script src="/autologin.js"></script>`)
	})
	mux.HandleFunc("/autologin.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/javascript")
		_, _ = io.WriteString(w, `document.getElementById("f").submit();`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/javascript")
		_, _ = io.WriteString(w, appJS)
	})
	mux.HandleFunc("/app-sw.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/javascript")
		_, _ = io.WriteString(w, appSWJS)
	})
	mux.HandleFunc("/pixel.gif", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "image/gif")
		gif, _ := base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
		_, _ = w.Write(gif)
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = fmt.Fprintf(w, `{"user":%q}`, user(r))
	})
	mux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		w.Header().Set("content-type", "application/json")
		_, _ = fmt.Fprintf(w, `{"user":%q,"len":%d,"body":%q}`, user(r), len(b), string(b))
	})
	mux.HandleFunc("/transfer", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || user(r) == "" {
			http.Error(w, "proibido", http.StatusForbidden)
			return
		}
		_ = r.ParseForm()
		csp(w, r)
		_, _ = fmt.Fprintf(w, `<!doctype html><title>ok</title><p id="done">transferido %s por %s</p>`,
			html.EscapeString(r.PostForm.Get("amount")), html.EscapeString(user(r)))
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		w.Header().Set("Clear-Site-Data", `"storage"`)
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	mux.Handle("/ws", wsEcho)
	log.Printf("possessio-bslab legacy em %s", *listen)
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// wsEcho responde "pong:<mensagem>" a uma mensagem de texto e fecha. O handshake (RFC 6455) fica com
// golang.org/x/net/websocket; o Origin é conferido pelo websocket.Handler.
var wsEcho = websocket.Handler(func(c *websocket.Conn) {
	defer func() { _ = c.Close() }()
	c.MaxPayloadBytes = 100
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var msg string
	if err := websocket.Message.Receive(c, &msg); err != nil {
		return
	}
	_ = websocket.Message.Send(c, "pong:"+msg)
})

const appJS = `(async () => {
  const out = {};
  const t0 = performance.now();
  try {
    const r = await fetch("/api/echo", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ valor: 42 }) });
    out.fetchPost = r.status === 200 ? (await r.json()).body : "status " + r.status;
  } catch (e) { out.fetchPost = "erro " + e; }
  out.xhr = await new Promise((res) => {
    const x = new XMLHttpRequest();
    x.open("GET", "/api/me");
    x.onload = () => res(x.status === 200 ? JSON.parse(x.responseText).user : "status " + x.status);
    x.onerror = () => res("erro");
    x.send();
  });
  out.img = await new Promise((res) => {
    const i = document.getElementById("px");
    if (i.complete && i.naturalWidth) return res("ok");
    i.onload = () => res("ok");
    i.onerror = () => res("erro");
  });
  out.ws = await new Promise((res) => {
    try {
      const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
      const t = setTimeout(() => res("timeout"), 5000);
      ws.onopen = () => ws.send("ping");
      ws.onmessage = (e) => { clearTimeout(t); res(e.data); };
      ws.onerror = () => { clearTimeout(t); res("erro"); };
    } catch (e) { res("erro " + e); }
  });
  if (navigator.serviceWorker && location.search.includes("appsw")) {
    try {
      await navigator.serviceWorker.register("/app-sw.js", { scope: "/" });
      // espera o SW da aplicação (com o invólucro do Possessio) assumir a página
      for (let i = 0; i < 100 && !(navigator.serviceWorker.controller && navigator.serviceWorker.controller.scriptURL.endsWith("/app-sw.js")); i++) {
        await new Promise((r) => setTimeout(r, 100));
      }
      const r = await fetch("/api/from-app-sw");
      out.appSW = await r.text();
      const r2 = await fetch("/api/echo", { method: "POST", body: "via-app-sw" });
      out.appSWPassThrough = r2.status === 200 ? (await r2.json()).body : "status " + r2.status;
    } catch (e) { out.appSW = "erro " + e; }
  }
  out.controlled = !!(navigator.serviceWorker && navigator.serviceWorker.controller);
  out.ms = Math.round(performance.now() - t0);
  document.getElementById("out").textContent = JSON.stringify(out);
  window.__results = out;
})();
`

const appSWJS = `self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (u.pathname === "/api/from-app-sw") { e.respondWith(new Response("from-app-sw")); return; }
  if (u.pathname === "/api/echo") { e.respondWith(fetch(e.request)); return; }
});
`
