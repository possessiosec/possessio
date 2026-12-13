// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/enroll"
)

// serverHandler is every route of the collector behind one deny-by-default
// check: a request without a verified client certificate is refused on any
// path, existing or not, except /v1/enroll when enrollment is on (S-0042,
// BK-AE07). The TLS layer also requires the certificate when enrollment is off.
func serverHandler(v *collector.Verifier, sink collector.Sink, fenceDir, healDir string, enrollH, renewH http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/v1/envelopes", collector.Handler(v, sink))
	if fenceDir != "" {
		mux.Handle("/v1/fence/commands", fenceQueue(fenceDir))
	}
	if healDir != "" { // possessio-heal: its own command queue and the good lists by hash (host-containment.md)
		mux.Handle("/v1/heal/commands", fenceQueue(healDir))
		mux.Handle("/v1/heal/lists/", healLists(filepath.Join(healDir, "lists")))
	}
	exempt := ""
	if enrollH != nil {
		mux.Handle(enrollPath, enrollH)
		exempt = enrollPath
	}
	if renewH != nil { // renewal needs the certificate it renews: it stays behind the check (BK-AE09)
		mux.Handle(enroll.RenewPath, renewH)
	}
	return requireClientCertExcept(exempt, mux)
}

const enrollPath = "/v1/enroll"

// requireClientCertExcept refuses every request without a verified client
// certificate, except the exact path exempt ("" exempts nothing).
func requireClientCertExcept(exempt string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (exempt == "" || r.URL.RawPath != "" || r.URL.Path != exempt) && (r.TLS == nil || len(r.TLS.VerifiedChains) == 0) { // só a forma crua exata; /v1%2Fenroll não vale
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// keyStore registers an approved key in the verifier and in the -keys file.
type keyStore struct {
	mu   sync.Mutex
	path string
	v    *collector.Verifier
}

func (k *keyStore) register(id string, pub ed25519.PublicKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	m := map[string]string{}
	if f, err := os.Open(filepath.Clean(k.path)); err == nil {
		ks, lerr := loadKeys(f)
		_ = f.Close() // só leitura
		if lerr != nil {
			return lerr
		}
		for kid, kp := range ks {
			m[kid] = base64.StdEncoding.EncodeToString(kp)
		}
	}
	m[id] = base64.StdEncoding.EncodeToString(pub)
	if err := saveKeys(k.path, m); err != nil {
		return err
	}
	k.v.Register(id, pub)
	return nil
}

// loadCA reads the minimal CA (certificate and PKCS#8 key, PEM). Its key must
// stay off the directory shared with the console.
func loadCA(certPath, keyPath string) (*enroll.CA, error) {
	if st, err := os.Stat(filepath.Clean(keyPath)); err != nil {
		return nil, err
	} else if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("enroll CA: key file must not be readable by group or others (0600)")
	}
	cb, err := readCapped(certPath, 64<<10)
	if err != nil {
		return nil, err
	}
	kb, err := readCapped(keyPath, 64<<10)
	if err != nil {
		return nil, err
	}
	cblk, _ := pem.Decode(cb)
	kblk, _ := pem.Decode(kb)
	if cblk == nil || kblk == nil {
		return nil, errors.New("enroll CA: not PEM")
	}
	c, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil || !c.IsCA {
		return nil, errors.New("enroll CA: not a CA certificate")
	}
	key, err := x509.ParsePKCS8PrivateKey(kblk.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("enroll CA: key cannot sign")
	}
	return &enroll.CA{Cert: c, Key: signer}, nil
}
