// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tokenFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(p, []byte("tok-123\n"), 0o400)
	return p
}

func pubPEM(k *ecdsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func derSig(t *testing.T, k *ecdsa.PrivateKey, digest []byte) []byte {
	t.Helper()
	s, err := ecdsa.SignASN1(rand.Reader, k, digest)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readJSON(r *http.Request) map[string]any {
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

const gcpName = "projects/possessio-lab/locations/southamerica-east1/keyRings/pk/cryptoKeys/possessio-sync/cryptoKeyVersions/1"

func fakeGCP(t *testing.T, priv *ecdsa.PrivateKey, level, importJob string) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/"+gcpName:
			_ = json.NewEncoder(w).Encode(map[string]string{"state": "ENABLED", "algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": level, "importJob": importJob})
		case r.Method == "GET" && r.URL.Path == "/v1/"+gcpName+"/publicKey":
			_ = json.NewEncoder(w).Encode(map[string]string{"pem": pubPEM(&priv.PublicKey), "algorithm": "EC_SIGN_P256_SHA256"})
		case r.Method == "POST" && r.URL.Path == "/v1/"+gcpName+":asymmetricSign":
			d, _ := base64.StdEncoding.DecodeString(readJSON(r)["digest"].(map[string]any)["sha256"].(string))
			_ = json.NewEncoder(w).Encode(map[string]string{"name": gcpName, "signature": base64.StdEncoding.EncodeToString(derSig(t, priv, d))})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	old := gcpEndpoint
	gcpEndpoint = srv.URL + "/v1/"
	t.Cleanup(func() { gcpEndpoint = old })
	return srv
}

func signAndVerify(t *testing.T, s Signer) {
	t.Helper()
	d := sha256.Sum256([]byte("possessio"))
	sig, err := s.SignDigest(context.Background(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	verify(t, s, d[:], sig)
}

// BK-KM10, BK-KM11 (ST-476, ST-481).
func TestGCPKMSSignsAndReportsHSM(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := fakeGCP(t, priv, "HSM", "")
	s, err := Open("gcpkms:name="+gcpName+";token-file="+tokenFile(t)+";require-hsm=1", Options{HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	signAndVerify(t, s)
	if ProtectionOf(s) != ProtectionHSM || s.KeyID() != Thumbprint(&priv.PublicKey) {
		t.Fatalf("proteção %s", ProtectionOf(s))
	}
}

func TestGCPKMSRefusesImportedSoftwareWhenHSMRequiredAndBadNames(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := fakeGCP(t, priv, "HSM", "projects/x/locations/y/importJobs/z")
	if _, err := Open("gcpkms:name="+gcpName+";token-file="+tokenFile(t), Options{HTTPClient: srv.Client()}); !errors.Is(err, ErrKey) {
		t.Fatalf("importada: %v", err)
	}
	srv2 := fakeGCP(t, priv, "SOFTWARE", "")
	if _, err := Open("gcpkms:name="+gcpName+";token-file="+tokenFile(t)+";require-hsm=1", Options{HTTPClient: srv2.Client()}); !errors.Is(err, ErrKey) {
		t.Fatalf("software com require-hsm: %v", err)
	}
	if _, err := Open("gcpkms:name=projects/x/../../etc", Options{}); !errors.Is(err, ErrSpec) {
		t.Fatalf("nome inválido: %v", err)
	}
}

func TestAzureKeyVaultSignsWithRawSignatureAndRefusesExportable(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	exportable := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-123" || r.URL.Query().Get("api-version") != "7.4" {
			w.WriteHeader(401)
			return
		}
		base := "/keys/possessio-gate-assertion/0123456789abcdef0123456789abcdef"
		switch {
		case r.Method == "GET" && r.URL.Path == base:
			raw, _ := priv.PublicKey.Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key":        map[string]any{"kty": "EC-HSM", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(raw[1:33]), "y": base64.RawURLEncoding.EncodeToString(raw[33:])},
				"attributes": map[string]any{"enabled": true, "exportable": exportable}})
		case r.Method == "POST" && r.URL.Path == base+"/sign":
			m := readJSON(r)
			d, _ := base64.RawURLEncoding.DecodeString(m["value"].(string))
			rr, ss, _ := ecdsa.Sign(rand.Reader, priv, d)
			out := make([]byte, 64)
			rr.FillBytes(out[:32])
			ss.FillBytes(out[32:])
			_ = json.NewEncoder(w).Encode(map[string]string{"value": base64.RawURLEncoding.EncodeToString(out)})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	spec := "azurekv:vault=" + srv.URL + ";key=possessio-gate-assertion;version=0123456789abcdef0123456789abcdef;resource=https://vault.azure.net;token-file=" + tokenFile(t)
	s, err := Open(spec+";require-hsm=1", Options{HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	signAndVerify(t, s)
	exportable = true
	if _, err := Open(spec, Options{HTTPClient: srv.Client()}); !errors.Is(err, ErrKey) {
		t.Fatalf("exportável: %v", err)
	}
	if _, err := Open("azurekv:vault=https://x.example.com;key=k;version=0123456789abcdef0123456789abcdef", Options{}); !errors.Is(err, ErrSpec) {
		t.Fatalf("host fora do Azure sem resource: %v", err)
	}
}

const (
	ociKey  = "ocid1.key.oc1.sa-saopaulo-1.aaaaaaaaaaaaaaaaaaaaaaaa"
	ociVer  = "ocid1.keyversion.oc1.sa-saopaulo-1.bbbbbbbbbbbbbbbbbbbbbbbb"
	ociTen  = "ocid1.tenancy.oc1..cccccccccccccccccccccccc"
	ociUser = "ocid1.user.oc1..dddddddddddddddddddddddd"
	ociFP   = "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"
)

// BK-KM10, BK-KM11 (ST-475).
func TestOCIVaultSignsWithRequestSignatureAndRefusesExternalOrigin(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	api, _ := rsa.GenerateKey(rand.Reader, 2048)
	kp := filepath.Join(t.TempDir(), "api.pem")
	_ = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(api)}), 0o600)
	origin := "INTERNAL"
	checkSig := func(r *http.Request) bool {
		a := r.Header.Get("Authorization")
		if !strings.Contains(a, `keyId="`+ociTen+"/"+ociUser+"/"+ociFP+`"`) {
			return false
		}
		hs := strings.Split(between(a, `headers="`, `"`), " ")
		var lines []string
		for _, h := range hs {
			switch h {
			case "(request-target)":
				lines = append(lines, h+": "+strings.ToLower(r.Method)+" "+r.URL.RequestURI())
			case "host":
				lines = append(lines, "host: "+r.Host)
			default:
				lines = append(lines, h+": "+r.Header.Get(h))
			}
		}
		sig, _ := base64.StdEncoding.DecodeString(between(a, `signature="`, `"`))
		h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
		return rsa.VerifyPKCS1v15(&api.PublicKey, crypto.SHA256, h[:], sig) == nil
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !checkSig(r) {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/20180608/keys/"+ociKey:
			_ = json.NewEncoder(w).Encode(map[string]any{"protectionMode": "HSM", "lifecycleState": "ENABLED",
				"keyShape": map[string]any{"algorithm": "ECDSA", "length": 32, "curveId": "NIST_P256"}})
		case r.Method == "GET" && r.URL.Path == "/20180608/keys/"+ociKey+"/keyVersions/"+ociVer:
			_ = json.NewEncoder(w).Encode(map[string]string{"publicKey": pubPEM(&priv.PublicKey), "origin": origin, "lifecycleState": "ENABLED"})
		case r.Method == "POST" && r.URL.Path == "/20180608/sign":
			body, _ := io.ReadAll(r.Body)
			h := sha256.Sum256(body)
			if r.Header.Get("X-Content-Sha256") != base64.StdEncoding.EncodeToString(h[:]) {
				w.WriteHeader(400)
				return
			}
			var m map[string]string
			_ = json.Unmarshal(body, &m)
			d, _ := base64.StdEncoding.DecodeString(m["message"])
			_ = json.NewEncoder(w).Encode(map[string]string{"keyVersionId": ociVer, "signature": base64.StdEncoding.EncodeToString(derSig(t, priv, d))})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	spec := "ocikms:crypto-endpoint=" + srv.URL + ";management-endpoint=" + srv.URL + ";key-id=" + ociKey + ";key-version-id=" + ociVer +
		";tenancy=" + ociTen + ";user=" + ociUser + ";fingerprint=" + ociFP + ";api-key-file=" + kp + ";require-hsm=1"
	s, err := Open(spec, Options{HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	signAndVerify(t, s)
	origin = "EXTERNAL"
	if _, err := Open(spec, Options{HTTPClient: srv.Client()}); !errors.Is(err, ErrKey) {
		t.Fatalf("origem externa: %v", err)
	}
}

func between(s, a, b string) string {
	_, rest, _ := strings.Cut(s, a)
	v, _, _ := strings.Cut(rest, b)
	return v
}

// BK-KM12 (ST-477).
func TestMetadataTokenIsCachedAndOnlyFromTheFixedAddress(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"m-1","expires_in":3599}`))
	}))
	defer srv.Close()
	b := &bearer{meta: srv.URL, headers: map[string]string{"Metadata-Flavor": "Google"}, client: srv.Client(), now: func() time.Time { return t0 }}
	for i := 0; i < 3; i++ {
		if tok, err := b.get(context.Background()); err != nil || tok != "m-1" {
			t.Fatalf("%q %v", tok, err)
		}
	}
	if calls != 1 {
		t.Fatalf("%d chamadas ao serviço de metadados, esperado 1", calls)
	}
}
