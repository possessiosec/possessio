// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessio/sensor/internal/strictjson"
	"possessio/sensor/internal/transport"
)

// PinnedClient talks to the collector identified by the SHA-256 of its public
// key (BK-N62), with the sensor's own pinned transport and no client
// certificate yet: only /v1/enroll accepts that.
func PinnedClient(pin []byte) *http.Client {
	return transport.New("https://collector.invalid", tls.Certificate{}, pin).HTTP()
}

// AgentOptions is what `possessio-sensor enroll` needs.
type AgentOptions struct {
	Collector  string // https://host:port
	Code, ID   string
	Pub        ed25519.PublicKey
	ClientKey  string // PEM file, created 0600 if missing
	ClientCert string // written when the collector issues one
	OS, Arch   string
	Version    string
	Wait       time.Duration
	Every      time.Duration
	HTTP       *http.Client
	Out        io.Writer
	Sleep      func(time.Duration)
}

// clientKey loads or creates the ECDSA P-256 key of the mTLS client certificate.
func clientKey(path string) (*ecdsa.PrivateKey, error) {
	p := filepath.Clean(path)
	if b, err := os.ReadFile(p); err == nil { // chave do próprio sensor, no caminho do operador
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("client key: not PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("client key: not ECDSA")
		}
		return ek, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		_ = f.Close() // a falha da escrita é a que importa
		return nil, err
	}
	return k, f.Close()
}

// Enroll sends the request and waits for the console's decision. It returns
// nil once approved; the certificate is written when the collector issued one.
func Enroll(o AgentOptions) error {
	base, err := url.Parse(strings.TrimRight(o.Collector, "/"))
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return errors.New("enroll: --collector must be https://host:port")
	}
	k, err := clientKey(o.ClientKey)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: o.ID}}, k)
	if err != nil {
		return err
	}
	body, _ := strictjson.Marshal(map[string]string{"code": o.Code, "id": o.ID, "pub": base64.StdEncoding.EncodeToString(o.Pub),
		"csr": base64.StdEncoding.EncodeToString(csr), "os": o.OS, "arch": o.Arch, "version": o.Version})
	res, err := o.HTTP.Post(base.String()+"/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	ans, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	_ = res.Body.Close() // resposta já lida
	if res.StatusCode != http.StatusAccepted {
		return fmt.Errorf("enroll: collector refused (%d): %s", res.StatusCode, strings.TrimSpace(string(ans)))
	}
	var acc struct {
		Status      string `json:"status"`
		Fingerprint string `json:"fingerprint"`
	}
	_ = strictjson.Decode(ans, &acc) // só para mostrar ao operador
	_, _ = fmt.Fprintf(o.Out, "request sent; key fingerprint %s. Approve it in the console (check the fingerprint matches).\n", acc.Fingerprint)
	q := url.Values{"id": {o.ID}, "code": {o.Code}}
	deadline := time.Now().Add(o.Wait)
	for {
		res, err := o.HTTP.Get(base.String() + "/v1/enroll?" + q.Encode())
		if err == nil {
			var st struct {
				Status string `json:"status"`
				Cert   string `json:"cert"`
			}
			b, _ := io.ReadAll(io.LimitReader(res.Body, 16<<10))
			_ = res.Body.Close() // resposta já lida
			if res.StatusCode == http.StatusNotFound {
				return errors.New("enroll: the request is gone (refused in the console?)")
			}
			if strictjson.Decode(b, &st) == nil && st.Status == "approved" {
				if st.Cert == "" {
					_, _ = fmt.Fprintln(o.Out, "approved; the collector issues no certificate: install the client certificate from your infrastructure CA.")
					return nil
				}
				blk, _ := pem.Decode([]byte(st.Cert))
				if blk == nil {
					return errors.New("enroll: certificate unreadable")
				}
				c, err := x509.ParseCertificate(blk.Bytes)
				if err != nil {
					return err
				}
				if pk, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || !pk.Equal(&k.PublicKey) {
					return errors.New("enroll: certificate is not for this key")
				}
				if err := os.WriteFile(filepath.Clean(o.ClientCert), []byte(st.Cert), 0o600); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(o.Out, "approved; client certificate written to %s (valid until %s).\n", o.ClientCert, c.NotAfter.UTC().Format(time.RFC3339))
				return nil
			}
		}
		if time.Now().After(deadline) {
			return errors.New("enroll: no decision in time; run the command again with the same code to keep waiting")
		}
		o.Sleep(o.Every)
	}
}
