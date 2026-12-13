// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-attestlab é o lado do servidor do laboratório de atestação (deploy/lab/attest): emite o desafio e
// confere, com o verificador de produção (go/attest) e a raiz fixada da Apple, a atestação que um iPhone físico
// devolveu.
//
//	possessio-attestlab challenge
//	possessio-attestlab verify -team TEAMID -bundle dev.exemplo.app -in attest.json [-allow-development]
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"possessiosec.com/possessio/go/attest"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "uso: possessio-attestlab challenge | verify ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "challenge":
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			fatal(err)
		}
		fmt.Println(base64.RawURLEncoding.EncodeToString(b))
	case "verify":
		verify(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "subcomando desconhecido")
		os.Exit(2)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "erro:", err)
	os.Exit(1)
}

type evidence struct {
	BundleID  string `json:"bundleId"`
	Challenge string `json:"challenge"`
	JKT       string `json:"jkt"`
	Format    string `json:"format"`
	KeyID     string `json:"keyId"`
	Object    string `json:"object"`
	System    string `json:"system"`
	Model     string `json:"model"`
	Error     string `json:"error"`
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	team := fs.String("team", "", "Team ID da Apple")
	bundle := fs.String("bundle", "", "bundle id do app")
	in := fs.String("in", "", "arquivo attest.json copiado do aparelho")
	want := fs.String("challenge", "", "desafio emitido; tem de ser o do arquivo")
	at := fs.String("at", "", "instante da verificação (RFC 3339); vazio é agora")
	dev := fs.Bool("allow-development", false, "aceita o ambiente de desenvolvimento do App Attest")
	_ = fs.Parse(args)
	raw, err := os.ReadFile(*in)
	if err != nil {
		fatal(err)
	}
	var e evidence
	if err := json.Unmarshal(raw, &e); err != nil {
		fatal(err)
	}
	if e.Error != "" {
		fatal(fmt.Errorf("o aparelho não atestou: %s", e.Error))
	}
	if *want != "" && e.Challenge != *want {
		fatal(fmt.Errorf("o desafio do arquivo não é o emitido"))
	}
	root, err := attest.AppleAppAttestationRoot()
	if err != nil {
		fatal(err)
	}
	v, err := attest.NewAppAttestVerifier(attest.AppAttestConfig{TeamID: *team, BundleID: *bundle,
		Roots: []*x509.Certificate{root}, AllowDevelopment: *dev})
	if err != nil {
		fatal(err)
	}
	hash, err := attest.ClientDataHash(e.Challenge, e.JKT, "")
	if err != nil {
		fatal(err)
	}
	object, err := base64.StdEncoding.DecodeString(e.Object)
	if err != nil {
		fatal(err)
	}
	now := time.Now().UTC()
	if *at != "" {
		if now, err = time.Parse(time.RFC3339, *at); err != nil {
			fatal(err)
		}
	}
	res, err := v.Verify(object, e.KeyID, hash, now)
	rootSum := sha256.Sum256(root.Raw)
	out := map[string]any{
		"verifiedAt": now.Format(time.RFC3339), "format": e.Format, "system": e.System, "model": e.Model,
		"objectBytes": len(object), "objectSha256": hex.EncodeToString(sum(object)),
		"rootSha256": hex.EncodeToString(rootSum[:]), "rootSubject": root.Subject.String(),
		"allowDevelopment": *dev,
	}
	if err != nil {
		out["accepted"] = false
		out["reason"] = string(attest.ReasonOf(err))
		out["error"] = err.Error()
	} else {
		out["accepted"] = true
		out["environment"] = string(res.Environment)
		out["receiptBytes"] = len(res.Receipt)
		out["keyIdSha256"] = hex.EncodeToString(sum([]byte(res.KeyID)))
	}
	// Contraprovas: o mesmo objeto com outro desafio, e com outro app, tem de ser recusado.
	other, _ := attest.ClientDataHash(base64.RawURLEncoding.EncodeToString(make([]byte, 32)), e.JKT, "")
	_, errC := v.Verify(object, e.KeyID, other, now)
	out["otherChallenge"] = refusal(errC)
	if v2, err2 := attest.NewAppAttestVerifier(attest.AppAttestConfig{TeamID: *team, BundleID: *bundle + ".outro",
		Roots: []*x509.Certificate{root}, AllowDevelopment: *dev}); err2 == nil {
		_, errB := v2.Verify(object, e.KeyID, hash, now)
		out["otherBundle"] = refusal(errB)
	}
	b, _ := json.MarshalIndent(out, "", " ")
	fmt.Println(string(b))
	if err != nil {
		os.Exit(1)
	}
}

func sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func refusal(err error) string {
	if err == nil {
		return "ACEITO (não deveria)"
	}
	return "recusado: " + string(attest.ReasonOf(err))
}
