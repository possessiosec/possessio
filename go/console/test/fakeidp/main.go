// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command fakeidp is a test-only OpenID provider for local-e2e.sh: it signs
// everyone in as one fixed subject, on loopback, with no password. Never run it
// anywhere else.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"
)

var b64 = base64.RawURLEncoding

type grant struct{ nonce, challenge, redirect string }

func main() {
	listen := flag.String("listen", "127.0.0.1:19442", "loopback address")
	client := flag.String("client", "possessio-console", "client id")
	secret := flag.String("secret", "", "client secret")
	redirect := flag.String("redirect", "http://localhost:19440/oidc/callback", "the only redirect_uri it sends browsers back to")
	sub := flag.String("sub", "operator@corp.test", "subject every sign-in gets")
	flag.Parse()
	iss := "http://" + *listen
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	codes := map[string]grant{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub, _ := k.PublicKey.Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "e2e", "use": "sig", "x": b64.EncodeToString(pub[1:33]), "y": b64.EncodeToString(pub[33:])}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != *client || q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != *redirect {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		c := make([]byte, 16)
		_, _ = rand.Read(c)
		code := b64.EncodeToString(c)
		mu.Lock()
		codes[code] = grant{q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri")}
		mu.Unlock()
		back, err := url.Parse(*redirect) // registered redirect only, never the request's
		if err != nil {
			http.Error(w, "redirect_uri", http.StatusBadRequest)
			return
		}
		back.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		id, sec, _ := r.BasicAuth()
		if id != url.QueryEscape(*client) || sec != url.QueryEscape(*secret) || r.ParseForm() != nil {
			http.Error(w, "client", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		g, ok := codes[r.PostForm.Get("code")]
		delete(codes, r.PostForm.Get("code"))
		mu.Unlock()
		h := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || b64.EncodeToString(h[:]) != g.challenge || r.PostForm.Get("redirect_uri") != g.redirect {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		now := time.Now().Unix()
		hb, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "e2e", "typ": "JWT"})
		cb, _ := json.Marshal(map[string]any{"iss": iss, "sub": *sub, "aud": *client, "nonce": g.nonce, "iat": now, "exp": now + 300})
		in := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		rr, ss, err := ecdsa.Sign(rand.Reader, k, d[:])
		if err != nil {
			http.Error(w, "sign", http.StatusInternalServerError)
			return
		}
		sig := make([]byte, 64)
		rr.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		_ = json.NewEncoder(w).Encode(map[string]string{"token_type": "Bearer", "access_token": "e2e", "id_token": in + "." + b64.EncodeToString(sig)})
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
