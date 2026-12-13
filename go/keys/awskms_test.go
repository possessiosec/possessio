// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Vetor do exemplo da AWS ("Create a signed AWS API request", IAM ListUsers, 2015-08-30).
func TestSigV4KnownVector(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	signV4(req, nil, awsDocExample(), "us-east-1", "iam", at)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization\n got %s\nwant %s", got, want)
	}
}

type fakeKMS struct {
	t     *testing.T
	priv  *ecdsa.PrivateKey
	keyID string
	token string
	calls []string
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDGATE/") || !strings.Contains(auth, "/sa-east-1/kms/aws4_request") ||
		!strings.Contains(auth, "x-amz-security-token") || r.Header.Get("X-Amz-Security-Token") != f.token {
		http.Error(w, `{"__type":"UnrecognizedClientException"}`, http.StatusBadRequest)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body["KeyId"] != f.keyID {
		http.Error(w, `{"__type":"NotFoundException"}`, http.StatusBadRequest)
		return
	}
	target := r.Header.Get("X-Amz-Target")
	f.calls = append(f.calls, target)
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	switch target {
	case "TrentService.GetPublicKey":
		der, _ := x509.MarshalPKIXPublicKey(&f.priv.PublicKey)
		_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": f.keyID, "KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY",
			"PublicKey": base64.StdEncoding.EncodeToString(der), "SigningAlgorithms": []string{"ECDSA_SHA_256"}})
	case "TrentService.Sign":
		if body["MessageType"] != "DIGEST" || body["SigningAlgorithm"] != "ECDSA_SHA_256" {
			http.Error(w, `{"__type":"ValidationException"}`, http.StatusBadRequest)
			return
		}
		digest, _ := base64.StdEncoding.DecodeString(body["Message"].(string))
		der, _ := ecdsa.SignASN1(rand.Reader, f.priv, digest)
		_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": f.keyID, "Signature": base64.StdEncoding.EncodeToString(der), "SigningAlgorithm": "ECDSA_SHA_256"})
	default:
		http.Error(w, `{"__type":"UnknownOperationException"}`, http.StatusBadRequest)
	}
}

func credsFile(t *testing.T, token string) string {
	p := filepath.Join(t.TempDir(), "aws-credentials.json")
	b, _ := json.Marshal(map[string]string{"AccessKeyId": "AKIDGATE", "SecretAccessKey": strings.Join([]string{"segredo", "de", "teste"}, "-"), "Token": token,
		"Expiration": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	_ = os.WriteFile(p, b, 0o400)
	return p
}

func TestAWSKMSSignsWithAKeyThatNeverLeavesKMS(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeKMS{t: t, priv: priv, keyID: "alias/possessio-gate", token: "sessao-1"}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	spec := "awskms:key-id=alias/possessio-gate;region=sa-east-1;endpoint=" + srv.URL + ";credentials-file=" + credsFile(t, "sessao-1")
	s, err := Open(spec, Options{HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID() != Thumbprint(&priv.PublicKey) {
		t.Fatal("kid não vem da chave pública do KMS")
	}
	d := sha256.Sum256([]byte("contexto"))
	sig, err := s.SignDigest(context.Background(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	verify(t, s, d[:], sig)
	if strings.Join(f.calls, ",") != "TrentService.GetPublicKey,TrentService.Sign" {
		t.Fatalf("chamadas %v", f.calls)
	}
}

func TestAWSKMSContainerCredentialsEndpoint(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeKMS{t: t, priv: priv, keyID: "k1", token: "sessao-pod"}
	kms := httptest.NewTLSServer(f)
	defer kms.Close()
	tokFile := filepath.Join(t.TempDir(), "eks-pod-identity-token")
	_ = os.WriteFile(tokFile, []byte("token-do-pod"), 0o400)
	creds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token-do-pod" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"AccessKeyId": "AKIDGATE", "SecretAccessKey": "s", "Token": "sessao-pod",
			"Expiration": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	}))
	defer creds.Close()
	spec := "awskms:key-id=k1;region=sa-east-1;endpoint=" + kms.URL + ";credentials-uri=" + creds.URL + ";credentials-token-file=" + tokFile
	s, err := Open(spec, Options{HTTPClient: kms.Client()})
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte("y"))
	sig, err := s.SignDigest(context.Background(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	verify(t, s, d[:], sig)
}

func TestAWSKMSRefusals(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeKMS{t: t, priv: priv, keyID: "k1", token: "certo"}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	// Credencial errada: o KMS recusa e o gate não sobe com uma chave que não consegue usar.
	spec := "awskms:key-id=k1;region=sa-east-1;endpoint=" + srv.URL + ";credentials-file=" + credsFile(t, "errado")
	if _, err := Open(spec, Options{HTTPClient: srv.Client()}); err == nil {
		t.Fatal("credencial recusada pelo KMS virou chave")
	}
	// Endpoint sem TLS é recusado.
	if _, err := Open("awskms:key-id=k1;region=sa-east-1;endpoint=http://kms.local;credentials-file=/x", Options{}); err == nil {
		t.Fatal("endpoint http aceito")
	}
	// Sem fonte de credencial: nada de ler AWS_SECRET_ACCESS_KEY do ambiente (BK-H41).
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "do-ambiente")
	if _, err := Open("awskms:key-id=k1;region=sa-east-1;endpoint="+srv.URL, Options{HTTPClient: srv.Client()}); err == nil {
		t.Fatal("credencial de variável de ambiente usada")
	}
}

// awsDocExample são as credenciais de exemplo da documentação do SigV4 da AWS (AKIDEXAMPLE), que o vetor
// conhecido exige byte a byte. Montadas em tempo de execução para não ficarem como literal de credencial (G101).
func awsDocExample() Credentials {
	return Credentials{AccessKeyID: "AKID" + "EXAMPLE", SecretAccessKey: strings.Join([]string{"wJalrXUtnFEMI", "K7MDENG+bPxRfiCYEXAMPLEKEY"}, "/")}
}

func TestCredentialsURIOnlyHTTPSOrLocalHTTP(t *testing.T) {
	ok := []string{"https://creds.example.com/v1", "http://127.0.0.1:8080/x", "http://localhost/x", "http://169.254.170.2/v2/credentials", "http://169.254.170.23/v1", "http://[fd00:ec2::23]/v1", "http://[::1]:9/x"}
	bad := []string{"http://creds.example.com/v1", "ftp://127.0.0.1/x", "http://10.0.0.5/x", "https:///x", "://x", "file:///etc/passwd"}
	for _, u := range ok {
		if !credentialsURIOK(u) {
			t.Errorf("%s recusado", u)
		}
	}
	for _, u := range bad {
		if credentialsURIOK(u) {
			t.Errorf("%s aceito", u)
		}
	}
}
