// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-microbench mede só o trabalho de CPU de uma decisão permitida, sem rede: proof DPoP (com ath),
// access token ES256, vínculo do token e assinatura do Possessio-Context. Lê o fixture.json de possessio-bench
// fixture.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "uso: possessio-microbench fixture.json")
		os.Exit(2)
	}
	raw, err := readFixture(os.Args[1])
	if err != nil {
		panic(err)
	}
	f, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		panic(err)
	}
	now := time.Unix(f["now"].(int64), 0)
	clock := func() time.Time { return now }
	v := server.NewValidator(server.ValidatorConfig{Clock: clock})
	jwks := f["jwks"].(string)
	tv := &server.TokenVerifier{Keys: server.NewJwksResolver(func() (string, error) { return jwks, nil }, 30*time.Second, clock),
		Issuer: f["issuer"].(string), Audience: f["audience"].(string), Clock: clock, Skew: 60 * time.Second}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer := &server.ContextSigner{Key: server.AssertionKey{Kid: "bench", Priv: priv}, Issuer: "https://gate.lab.example.com", Lifetime: 30 * time.Second, Clock: clock}
	tok := f["accessToken"].(string)
	req := server.DPoPRequest{DPoP: []string{f["proof"].(string)}, Method: "GET", HTU: f["htu"].(string), AccessToken: &tok}
	scheme := "DPoP"
	sub := "lab-user-1"
	dev := &server.DeviceRecord{DeviceID: "lab-device-1", Subject: sub, RegisteredJKTs: []string{f["jkt"].(string)}, Active: true}

	ops := map[string]func(){
		"proof": func() {
			if _, err := v.Check(req); err != nil {
				panic(err)
			}
		},
		"token": func() {
			if _, err := tv.Verify(tok); err != nil {
				panic(err)
			}
		},
		"sign": func() {
			if _, err := signer.Sign(server.ContextClaims{Aud: "accounts-api", Sub: &sub, Mode: "enforce", HTM: "GET", HTU: req.HTU, RID: "r"}); err != nil {
				panic(err)
			}
		},
		"refuse": func() { _, _ = v.Check(server.DPoPRequest{Method: "GET", HTU: req.HTU}) },
	}
	ops["decision"] = func() {
		p, err := v.Check(req)
		if err != nil {
			panic(err)
		}
		claims, err := tv.Verify(tok)
		if err != nil {
			panic(err)
		}
		cnf, _ := claims["cnf"].(map[string]any)
		if _, err := server.CheckTokenBinding(cnf, &scheme, &p.JKT, nil); err != nil {
			panic(err)
		}
		if _, err := server.CheckDevice(dev, &sub, &p.JKT, nil); err != nil {
			panic(err)
		}
		if _, err := signer.Sign(server.ContextClaims{Aud: "accounts-api", Sub: &sub, DeviceID: &dev.DeviceID, JKT: &p.JKT, Mode: "enforce", HTM: "GET", HTU: req.HTU, RID: "r"}); err != nil {
			panic(err)
		}
	}
	for _, name := range []string{"refuse", "proof", "token", "sign", "decision"} {
		op := ops[name]
		deadline := time.Now().Add(3 * time.Second) // aquecimento
		for time.Now().Before(deadline) {
			op()
		}
		var lat []time.Duration
		start := time.Now()
		for time.Since(start) < 5*time.Second {
			t0 := time.Now()
			op()
			lat = append(lat, time.Since(t0))
		}
		total := time.Since(start)
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		p := func(q float64) float64 { return float64(lat[int(float64(len(lat)-1)*q)].Nanoseconds()) / 1000 }
		fmt.Printf("go\t%s\tmean_us=%.1f\tp50_us=%.1f\tp99_us=%.1f\tp99.9_us=%.1f\tn=%d\n", name,
			float64(total.Nanoseconds())/float64(len(lat))/1000, p(.5), p(.99), p(.999), len(lat))
	}
}

// readFixture lê o fixture.json que o operador gerou com possessio-bench fixture. O argumento nomeia um arquivo: a
// leitura passa pela raiz do diretório dele (os.Root), então o nome lido é só o último componente e um link
// simbólico nesse nome não leva a leitura para fora do diretório.
func readFixture(arg string) ([]byte, error) {
	p := filepath.Clean(arg)
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // só leitura; nada a perder no fechamento
	return r.ReadFile(filepath.Base(p))
}
