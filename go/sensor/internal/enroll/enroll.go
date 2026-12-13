// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package enroll is the agent enrollment of S-0042 on the collector side: a
// single-use code created in the console, a request from the sensor that
// generated its own key on the server, the console's approval and, when a
// minimal CA is configured, the sensor's mTLS client certificate.
//
// The console and the collector share one directory:
//
//	codes/<sha256(code)>.json   written by the console; deleted when used
//	pending/<id>.json           written by the collector on a valid request
//	approved/<id>.json          written by the console when an admin approves
//	refused/<id>.json           written by the console when an admin refuses
//	enrolled/<id>.json          written by the collector after registering the key
//
// The code alone grants nothing: it expires, works once and the request
// still needs an approval. Everything a sensor sends is untrusted (BK-N82).
package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"possessio/sensor/internal/strictjson"
)

// Limits.
const (
	MaxCodeTTL  = 60 * time.Minute
	CertTTL     = 30 * 24 * time.Hour // the minimal CA issues short-lived certificates
	maxRecord   = 16 << 10
	maxRequest  = 16 << 10
	maxPending  = 1000
	sanitizeMax = 128
)

// IDRe is the sensor id rule (the same as the collector's keys file).
var IDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Code is a single-use code record written by the console.
type Code struct {
	Expires int64  `json:"expires"`
	Fence   bool   `json:"fence"`
	By      string `json:"by"`
}

// Request is a pending enrollment.
type Request struct {
	ID       string `json:"id"`
	CodeHash string `json:"code_hash"`
	Pub      string `json:"pub"`         // base64 raw Ed25519
	Finger   string `json:"fingerprint"` // hex SHA-256 of the public key, first 16 bytes
	CSR      string `json:"csr,omitempty"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Version  string `json:"version"`
	Fence    bool   `json:"fence"`
	At       int64  `json:"at"`
	Status   string `json:"status"` // pending, approved, refused
	Cert     string `json:"cert,omitempty"`
	By       string `json:"by,omitempty"`
}

// HashCode is the hex SHA-256 of a code.
func HashCode(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

// NewCode returns a random code (base32-like, easy to type) and its record.
func NewCode() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := strings.ToUpper(strings.TrimRight(base32Std(b), "="))
	return s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:], nil
}

func base32Std(b []byte) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var out []byte
	var acc, bits uint
	for _, c := range b {
		acc = acc<<8 | uint(c)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, alpha[(acc>>bits)&31])
		}
	}
	if bits > 0 {
		out = append(out, alpha[(acc<<(5-bits))&31])
	}
	return string(out)
}

var codeRe = regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){4}-[A-Z2-7]{2,8}$`)

// Dir is the shared directory.
type Dir struct{ Root string }

func (d Dir) path(parts ...string) string {
	for i := range parts {
		parts[i] = filepath.Base(parts[i]) // each part is one name, never a path (ids are also checked by IDRe)
	}
	return filepath.Join(append([]string{filepath.Clean(d.Root)}, parts...)...)
}

// Init creates the subdirectories (0700).
func (d Dir) Init() error {
	for _, s := range []string{"codes", "pending", "approved", "refused", "enrolled"} {
		if err := os.MkdirAll(d.path(s), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// readRecord reads sub/name: the file is looked up in the directory listing,
// so a name that came from a request never becomes a path on its own.
func (d Dir) readRecord(sub, name string, v interface{}) error {
	ents, err := os.ReadDir(d.path(sub))
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Name() == name && e.Type().IsRegular() {
			return readJSON(filepath.Join(d.path(sub), e.Name()), v)
		}
	}
	return os.ErrNotExist
}

func readJSON(p string, v interface{}) error {
	f, err := os.Open(filepath.Clean(p))
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if len(b) > maxRecord {
		return errors.New("enroll: record too large")
	}
	return strictjson.Decode(b, v)
}

// writeJSON writes atomically, 0600.
func writeJSON(p string, v interface{}) error {
	b, err := strictjson.Marshal(v)
	if err != nil {
		return err
	}
	tmp := filepath.Clean(p + ".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp) // o anterior continua valendo
		return err
	}
	return os.Rename(tmp, filepath.Clean(p))
}

// WriteCode stores a code record (the console side).
func (d Dir) WriteCode(code string, c Code) error {
	return writeJSON(d.path("codes", HashCode(code)+".json"), c)
}

// Pending lists the requests waiting for a decision, oldest first.
func (d Dir) Pending() ([]Request, error) { return d.list("pending") }

// Enrolled lists the enrolled sensors.
func (d Dir) Enrolled() ([]Request, error) { return d.list("enrolled") }

func (d Dir) list(sub string) ([]Request, error) {
	names, err := filepath.Glob(d.path(sub, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []Request
	for i, n := range names {
		if i >= maxPending {
			break
		}
		var r Request
		if readJSON(n, &r) == nil && IDRe.MatchString(r.ID) && filepath.Base(n) == r.ID+".json" {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At < out[j].At })
	return out, nil
}

// Decide records an admin's approval or refusal (the console side).
func (d Dir) Decide(id, by string, approve bool) error {
	if !IDRe.MatchString(id) {
		return errors.New("enroll: bad id")
	}
	var r Request
	if err := d.readRecord("pending", id+".json", &r); err != nil {
		return err
	}
	sub := "refused"
	if approve {
		sub = "approved"
	}
	return writeJSON(d.path(sub, id+".json"), map[string]interface{}{"by": by, "at": time.Now().Unix(), "fingerprint": r.Finger})
}

func clip(s string) string {
	if len(s) > sanitizeMax {
		return s[:sanitizeMax]
	}
	return s
}

// Registrar is what the collector does on approval: register the key.
type Registrar func(id string, pub ed25519.PublicKey) error

// CA is the optional minimal CA of the collector.
type CA struct {
	Cert *x509.Certificate
	Key  interface{} // crypto.Signer
}

// Collector serves /v1/enroll and applies the console's decisions.
type Collector struct {
	Dir      Dir
	Register Registrar
	CA       *CA
	Now      func() time.Time
	Log      func(map[string]interface{})
	mu       sync.Mutex
}

// Handler is POST /v1/enroll (a request) and GET /v1/enroll?id=&code= (its status).
func (c *Collector) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			c.request(w, r)
		case http.MethodGet:
			c.status(w, r)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

func answer(w http.ResponseWriter, code int, v interface{}) {
	w.WriteHeader(code)
	_ = strictjson.Encode(w, v) // o sensor pergunta de novo se não ler
}

func (c *Collector) request(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code    string `json:"code"`
		ID      string `json:"id"`
		Pub     string `json:"pub"`
		CSR     string `json:"csr"`
		OS      string `json:"os"`
		Arch    string `json:"arch"`
		Version string `json:"version"`
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
	if err != nil || len(b) > maxRequest || strictjson.Decode(b, &in) != nil {
		answer(w, http.StatusBadRequest, map[string]string{"error": "malformed"})
		return
	}
	pub, perr := base64.StdEncoding.DecodeString(in.Pub)
	if !IDRe.MatchString(in.ID) || perr != nil || len(pub) != ed25519.PublicKeySize || !codeRe.MatchString(in.Code) {
		answer(w, http.StatusBadRequest, map[string]string{"error": "malformed"})
		return
	}
	if in.CSR != "" {
		if _, err := parseCSR(in.CSR); err != nil {
			answer(w, http.StatusBadRequest, map[string]string{"error": "csr"})
			return
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	h := HashCode(in.Code)
	var prev Request
	if c.Dir.readRecord("pending", in.ID+".json", &prev) == nil && subtle.ConstantTimeCompare([]byte(prev.CodeHash), []byte(h)) == 1 &&
		prev.Pub == in.Pub {
		answer(w, http.StatusAccepted, map[string]string{"status": "pending", "fingerprint": prev.Finger}) // o mesmo pedido de novo
		return
	}
	var code Code
	codePath := c.Dir.path("codes", h+".json")
	now := c.Now()
	if err := c.Dir.readRecord("codes", h+".json", &code); err != nil || now.Unix() > code.Expires {
		c.log(map[string]interface{}{"result": "refused", "reason": "enroll: code", "claimed_sensor": clip(in.ID)})
		answer(w, http.StatusForbidden, map[string]string{"error": "code"})
		return
	}
	if _, err := os.Stat(c.Dir.path("enrolled", in.ID+".json")); err == nil {
		answer(w, http.StatusConflict, map[string]string{"error": "id_taken"})
		return
	}
	if _, err := os.Stat(c.Dir.path("pending", in.ID+".json")); err == nil {
		answer(w, http.StatusConflict, map[string]string{"error": "id_pending"})
		return
	}
	fp := sha256.Sum256(pub)
	req := Request{ID: in.ID, CodeHash: h, Pub: in.Pub, Finger: hex.EncodeToString(fp[:16]), CSR: in.CSR, OS: clip(in.OS), Arch: clip(in.Arch),
		Version: clip(in.Version), Fence: code.Fence, At: now.Unix(), Status: "pending"}
	if err := writeJSON(c.Dir.path("pending", in.ID+".json"), req); err != nil {
		answer(w, http.StatusInternalServerError, map[string]string{"error": "store"})
		return
	}
	if err := os.Remove(codePath); err != nil { // uso único: sem apagar o código, o pedido não vale
		_ = os.Remove(c.Dir.path("pending", in.ID+".json")) // desfaz o pedido; o erro original é o que conta
		answer(w, http.StatusInternalServerError, map[string]string{"error": "store"})
		return
	}
	c.log(map[string]interface{}{"result": "enroll", "event": "enroll_request", "claimed_sensor": in.ID, "fingerprint": req.Finger})
	answer(w, http.StatusAccepted, map[string]string{"status": "pending", "fingerprint": req.Finger})
}

func (c *Collector) status(w http.ResponseWriter, r *http.Request) {
	id, code := r.URL.Query().Get("id"), r.URL.Query().Get("code")
	if !IDRe.MatchString(id) || !codeRe.MatchString(code) {
		answer(w, http.StatusBadRequest, map[string]string{"error": "malformed"})
		return
	}
	h := HashCode(code)
	for _, sub := range []string{"enrolled", "pending"} {
		var req Request
		if c.Dir.readRecord(sub, id+".json", &req) != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(req.CodeHash), []byte(h)) != 1 {
			break
		}
		out := map[string]string{"status": req.Status}
		if req.Cert != "" {
			out["cert"] = req.Cert
		}
		answer(w, http.StatusOK, out)
		return
	}
	answer(w, http.StatusNotFound, map[string]string{"error": "unknown"})
}

func (c *Collector) log(v map[string]interface{}) {
	if c.Log != nil {
		c.Log(v)
	}
}

// Apply reads the console's decisions: an approval registers the key, issues
// the certificate when a CA is configured and moves the request to enrolled.
func (c *Collector) Apply() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, sub := range []string{"approved", "refused"} {
		names, _ := filepath.Glob(c.Dir.path(sub, "*.json"))
		for _, n := range names {
			id := strings.TrimSuffix(filepath.Base(n), ".json")
			var dec struct {
				By     string `json:"by"`
				At     int64  `json:"at"`
				Finger string `json:"fingerprint"`
			}
			var req Request
			pend := c.Dir.path("pending", id+".json")
			if !IDRe.MatchString(id) || readJSON(n, &dec) != nil || c.Dir.readRecord("pending", id+".json", &req) != nil || dec.Finger != req.Finger {
				_ = os.Remove(n) // decisão sem pedido correspondente não vale
				continue
			}
			if sub == "refused" {
				_ = os.Remove(pend)
				_ = os.Remove(n)
				c.log(map[string]interface{}{"result": "enroll", "event": "enroll_refused", "claimed_sensor": id, "by": clip(dec.By)})
				continue
			}
			pub, _ := base64.StdEncoding.DecodeString(req.Pub)
			if err := c.Register(id, pub); err != nil {
				c.log(map[string]interface{}{"result": "alarm", "alarm": "enroll_failed", "sensor": id})
				continue
			}
			req.Status, req.By = "approved", clip(dec.By)
			if req.CSR != "" && c.CA != nil {
				if cert, err := c.issue(id, req.CSR); err == nil {
					req.Cert = cert
				}
			}
			if writeJSON(c.Dir.path("enrolled", id+".json"), req) == nil {
				_ = os.Remove(pend)
				_ = os.Remove(n)
			}
			c.log(map[string]interface{}{"result": "enroll", "event": "enroll_approved", "sensor": id, "by": req.By, "fingerprint": req.Finger, "certificate": req.Cert != ""})
		}
	}
}

func parseCSR(b64 string) (*x509.CertificateRequest, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(der) > 4096 {
		return nil, errors.New("enroll: csr")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	return csr, nil
}

// issue signs a client certificate for id: CN=id, client auth only, short-lived.
func (c *Collector) issue(id, csrB64 string) (string, error) {
	csr, err := parseCSR(csrB64)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return "", err
	}
	now := c.Now()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(CertTTL),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.CA.Cert, csr.PublicKey, c.CA.Key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}
