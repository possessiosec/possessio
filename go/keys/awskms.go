// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Credentials AWS de vida curta.
type Credentials struct {
	AccessKeyID     string    `json:"AccessKeyId"`
	SecretAccessKey string    `json:"SecretAccessKey"`
	SessionToken    string    `json:"Token"`
	Expiration      time.Time `json:"Expiration"`
}

// credSource lê credenciais de arquivo (escrito pelo Vault Agent ou pelo External Secrets) ou do endpoint de
// credenciais do contêiner (EKS Pod Identity, ECS), com o token de autorização em arquivo. Variáveis
// AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY nunca são lidas (BK-H41).
type credSource struct {
	file, uri, tokenFile string
	now                  func() time.Time
	mu                   sync.Mutex
	cached               Credentials
}

func (c *credSource) get(ctx context.Context) (Credentials, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached.AccessKeyID != "" && (c.cached.Expiration.IsZero() || c.now().Add(5*time.Minute).Before(c.cached.Expiration)) && c.file == "" {
		return c.cached, nil
	}
	var raw []byte
	var err error
	if c.file != "" {
		var s string
		s, err = ReadSecret(c.file)
		raw = []byte(s)
	} else {
		raw, err = c.fetch(ctx)
	}
	if err != nil {
		return Credentials{}, fmt.Errorf("%w: credencial AWS: %v", ErrRemote, err)
	}
	var cr Credentials
	if err := json.Unmarshal(raw, &cr); err != nil || cr.AccessKeyID == "" || cr.SecretAccessKey == "" {
		return Credentials{}, fmt.Errorf("%w: credencial AWS malformada", ErrRemote)
	}
	if !cr.Expiration.IsZero() && !c.now().Before(cr.Expiration) {
		return Credentials{}, fmt.Errorf("%w: credencial AWS vencida", ErrRemote)
	}
	c.cached = cr
	return cr, nil
}

func (c *credSource) fetch(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.uri, nil)
	if err != nil {
		return nil, err
	}
	if c.tokenFile != "" {
		tok, err := ReadSecret(c.tokenFile)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", tok)
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("endpoint de credenciais %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}

type kmsSigner struct {
	keyID, region, endpoint string
	creds                   *credSource
	client                  *http.Client
	now                     func() time.Time
	pub                     *ecdsa.PublicKey
}

func openAWSKMS(kv map[string]string, o Options) (Signer, error) {
	k := &kmsSigner{keyID: kv["key-id"], region: kv["region"], endpoint: kv["endpoint"], client: o.HTTPClient, now: o.Now}
	if k.keyID == "" || k.region == "" {
		return nil, fmt.Errorf("%w: awskms exige key-id e region", ErrSpec)
	}
	if k.endpoint == "" {
		k.endpoint = "https://kms." + k.region + ".amazonaws.com"
	}
	if u, err := url.Parse(k.endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("%w: endpoint do KMS só por https", ErrSpec)
	}
	cs := &credSource{file: kv["credentials-file"], uri: kv["credentials-uri"], tokenFile: kv["credentials-token-file"], now: o.Now}
	if cs.file == "" && cs.uri == "" {
		// Endpoint de credenciais padrão do contêiner (não é segredo: o token fica em arquivo).
		cs.uri = os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")
		cs.tokenFile = os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
	}
	if cs.file == "" && cs.uri == "" {
		return nil, fmt.Errorf("%w: awskms sem credentials-file nem endpoint de credenciais do contêiner", ErrSpec)
	}
	if cs.uri != "" && !credentialsURIOK(cs.uri) {
		return nil, fmt.Errorf("%w: endpoint de credenciais só por https, ou http no loopback ou no endereço do ECS/EKS", ErrSpec)
	}
	k.creds = cs
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var r struct {
		KeySpec   string `json:"KeySpec"`
		KeyUsage  string `json:"KeyUsage"`
		PublicKey string `json:"PublicKey"`
	}
	if err := k.call(ctx, "GetPublicKey", map[string]any{"KeyId": k.keyID}, &r); err != nil {
		return nil, err
	}
	if r.KeySpec != "ECC_NIST_P256" || r.KeyUsage != "SIGN_VERIFY" {
		return nil, fmt.Errorf("%w: chave do KMS %s/%s, esperado ECC_NIST_P256/SIGN_VERIFY", ErrKey, r.KeySpec, r.KeyUsage)
	}
	der, err := base64.StdEncoding.DecodeString(r.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: chave pública do KMS", ErrKey)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	if k.pub, err = p256(pub); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *kmsSigner) KeyID() string            { return Thumbprint(k.pub) }
func (k *kmsSigner) Public() *ecdsa.PublicKey { return k.pub }

func (k *kmsSigner) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	if err := checkDigest(d); err != nil {
		return nil, err
	}
	var r struct {
		Signature string `json:"Signature"`
	}
	body := map[string]any{"KeyId": k.keyID, "Message": base64.StdEncoding.EncodeToString(d), "MessageType": "DIGEST",
		"SigningAlgorithm": "ECDSA_SHA_256"}
	if err := k.call(ctx, "Sign", body, &r); err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return nil, fmt.Errorf("%w: assinatura do KMS", ErrRemote)
	}
	raw, err := rawFromDER(der)
	if err != nil {
		return nil, err
	}
	return verified(k.pub, d, raw)
}

func (k *kmsSigner) call(ctx context.Context, op string, body, out any) error {
	cr, err := k.creds.get(ctx)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(k.endpoint, "/")+"/", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService."+op)
	signV4(req, payload, cr, k.region, "kms", k.now().UTC())
	resp, err := k.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRemote, err)
	}
	defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: leitura da resposta: %v", ErrRemote, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: KMS %s %d", ErrRemote, op, resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: resposta do KMS: %v", ErrRemote, err)
	}
	return nil
}

// ---------------------------------------------------------------- SigV4

func hmacSHA256(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// signV4 assina a requisição com AWS Signature Version 4 (cabeçalhos assinados: os presentes, mais host e
// x-amz-date; x-amz-security-token quando houver sessão).
func signV4(req *http.Request, payload []byte, cr Credentials, region, service string, at time.Time) {
	amzDate := at.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	if cr.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", cr.SessionToken)
	}
	headers := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		headers[strings.ToLower(k)] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, n := range names {
		canonHeaders.WriteString(n + ":" + headers[n] + "\n")
	}
	signed := strings.Join(names, ";")

	q := req.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qs []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			qs = append(qs, uriEncode(k)+"="+uriEncode(v))
		}
	}
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canonical := strings.Join([]string{req.Method, path, strings.Join(qs, "&"), canonHeaders.String(), signed, sha256Hex(payload)}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	key := hmacSHA256([]byte("AWS4"+cr.SecretAccessKey), day)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, service)
	key = hmacSHA256(key, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+cr.AccessKeyID+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

// credentialsURIOK aplica a regra dos SDKs da AWS para AWS_CONTAINER_CREDENTIALS_FULL_URI: https com host, ou
// http só no loopback ou nos endereços de credenciais do ECS (169.254.170.2) e do EKS (169.254.170.23,
// fd00:ec2::23). Qualquer outro destino levaria o token de autorização para fora do host.
func credentialsURIOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	switch ip.String() {
	case "169.254.170.2", "169.254.170.23", "fd00:ec2::23":
		return true
	}
	return ip.IsLoopback()
}
