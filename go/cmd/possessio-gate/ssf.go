// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/keys"
	"possessiosec.com/possessio/go/server"
	"possessiosec.com/possessio/go/ssfrecv"
)

// ssfSetup monta o receptor de sinais (S-0063) a partir de POSSESSIO_SSF_CONFIG. Sem a variável, nada. Com o cache de
// jti no Redis, as marcas vão para o mesmo Redis (BK-RV12); em memória, só valem nesta instância.
// Devolve o receptor (conferência do gate), o handler do push (nil no poll), o laço do poll (nil no push) e o laço do
// monitor do stream (nil sem silenceAlarmSeconds nem verification); os alarmes vão para events (BK-RV13, BK-RV14).
func ssfSetup(lookup func(string) (string, bool), clock server.Clock, replay server.ReplayCache, tokenIssuer string, events eventLog) (*ssfrecv.Receiver, http.Handler, func(context.Context), func(context.Context), error) {
	path, ok := lookup("POSSESSIO_SSF_CONFIG")
	if !ok || path == "" {
		return nil, nil, nil, nil, nil
	}
	// POSSESSIO_SSF_CONFIG, do operador: lido pela raiz do diretório, sem seguir caminho para fora dele
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	raw, err := root.ReadFile(filepath.Base(path))
	if cerr := root.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, nil, nil, nil, err
	}
	f, err := ssfrecv.ParseConfig(string(raw))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var fetch func() (string, error)
	if f.JwksInline != nil {
		text := gate.EncodeJWKS(f.JwksInline)
		fetch = func() (string, error) { return text, nil }
	} else {
		fetch = httpsGet(f.JwksURI)
	}
	algs := map[string]bool{}
	for _, a := range f.Algs {
		algs[a] = true
	}
	var store ssfrecv.Store = ssfrecv.NewMemoryStore(clock)
	if r, ok := replay.(*gate.RedisReplayCache); ok {
		store = &gate.RedisRevocationStore{R: r}
	} else {
		log.Printf("aviso: ssf com cache de jti em memória: o sinal só vale nesta instância do gate (ST-892)")
	}
	subjIss := f.SubjectIssuer
	if subjIss == "" {
		subjIss = tokenIssuer
	}
	recv := ssfrecv.NewReceiver(ssfrecv.Config{Issuer: f.Issuer, Audience: f.Audience, Keys: server.NewJwksResolver(fetch, time.Minute, clock),
		Algs: algs, SubjectIssuer: subjIss, Retain: time.Duration(f.RetainSeconds) * time.Second,
		MaxAge: time.Duration(f.MaxAgeSeconds) * time.Second, Skew: time.Minute, Clock: clock}, store)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var mon *ssfrecv.Monitor
	var monRun func(context.Context)
	if f.SilenceAlarmSeconds > 0 || f.Verification != nil {
		mon = &ssfrecv.Monitor{Clock: clock, Silence: time.Duration(f.SilenceAlarmSeconds) * time.Second,
			Alarm: func(kind string, on bool, detail string) {
				state := "open"
				if !on {
					state = "closed"
				}
				log.Printf("possessio-gate: alarme ssf %s %s: %s", kind, state, detail)
				if events != nil {
					events.Event(gate.Event{At: clock(), Kind: "ssf-alarm", Fields: map[string]string{"alarm": kind, "state": state}})
				}
			}}
		if v := f.Verification; v != nil {
			mon.Interval = time.Duration(v.IntervalSeconds) * time.Second
			mon.Request = ssfrecv.VerificationRequester(v.Endpoint, v.StreamID, func() (string, error) { return keys.ReadSecret(v.TokenFile) }, client)
		}
		monRun = func(ctx context.Context) { mon.Run(ctx, time.Minute) }
	}
	logf := func(o ssfrecv.Outcome, err error) {
		if err == nil && mon != nil {
			mon.Seen(o)
		}
		subj := o.Subject
		if len(subj) > 12 {
			subj = subj[:12]
		}
		log.Printf("possessio-gate: ssf jti=%q eventos=%v ações=%v sujeito=%s repetido=%v nota=%q erro=%v", o.JTI, o.Events, o.Actions, subj, o.Duplicate, o.Note, err)
	}
	if f.Delivery == ssfrecv.DeliveryPush {
		return recv, &ssfrecv.Push{R: recv, Log: logf}, nil, monRun, nil
	}
	p := &ssfrecv.Poll{R: recv, Endpoint: f.PollEndpoint, Token: func() (string, error) { return keys.ReadSecret(f.PollTokenFile) },
		Client:   client,
		Interval: time.Duration(f.PollIntervalSeconds) * time.Second, Log: logf}
	return recv, nil, p.Run, monRun, nil
}

func httpsGet(uri string) func() (string, error) {
	c := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func() (string, error) {
		resp, err := c.Get(uri)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
		if resp.StatusCode != 200 {
			return "", errors.New("JWKS do transmissor: " + resp.Status)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return string(b), err
	}
}
