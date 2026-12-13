// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func passFile(t *testing.T, pass string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(p, []byte(pass+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	return p
}

func acceptance(t *testing.T, purposes ...string) string {
	t.Helper()
	a, err := NewAcceptance("operador", "installer", "softkms", purposes, "", t0)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "risk.json")
	if err := WriteAcceptance(p, a); err != nil {
		t.Fatal(err)
	}
	return p
}

func softKeyFile(t *testing.T, purpose string) (string, string) {
	t.Helper()
	pf := passFile(t, "uma senha longa o bastante para o teste")
	kf := filepath.Join(keyDir(t), purpose+".softkms")
	if _, err := GenerateSoftKey(kf, pf, purpose, t0); err != nil {
		t.Fatal(err)
	}
	return kf, pf
}

// BK-KM01, BK-KM02 (ST-472, ST-473).
func TestSoftKMSSignsInTheLabWithoutAcceptance(t *testing.T) {
	kf, pf := softKeyFile(t, PurposeGateAssertion)
	s, err := Open("softkms:file="+kf+";passphrase-file="+pf, Options{Lab: true})
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte("x"))
	sig, err := s.SignDigest(context.Background(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	verify(t, s, d[:], sig)
	if !IsSoftware(s) || ProtectionOf(s) != ProtectionSoftware {
		t.Fatal("KMS virtual precisa se declarar software")
	}
	info, err := InspectSoftKey(kf)
	if err != nil || info.Kid != s.KeyID() || info.Purpose != PurposeGateAssertion {
		t.Fatalf("cabeçalho %+v %v", info, err)
	}
	if _, ok := s.(interface{ Private() any }); ok {
		t.Fatal("o Signer do KMS virtual não pode expor a privada")
	}
}

// BK-KM04 (ST-474, ST-470).
func TestSoftKMSOutsideTheLabNeedsAcceptanceForThatPurpose(t *testing.T) {
	kf, pf := softKeyFile(t, PurposePKICA)
	base := "softkms:file=" + kf + ";passphrase-file=" + pf
	if _, err := Open(base, Options{}); !errors.Is(err, ErrRiskNotAccepted) {
		t.Fatalf("sem aceite: %v", err)
	}
	if _, err := Open(base+";risk="+acceptance(t, PurposeGateAssertion), Options{}); !errors.Is(err, ErrRiskNotAccepted) {
		t.Fatalf("aceite de outro uso: %v", err)
	}
	if _, err := Open(base+";risk="+acceptance(t, PurposePKICA, PurposeSync), Options{}); err != nil {
		t.Fatalf("aceite certo: %v", err)
	}
	if _, err := Open(base+";risk="+acceptance(t, PurposePKICA)+";purpose=sync", Options{}); !errors.Is(err, ErrKey) {
		t.Fatalf("uso pedido diferente do arquivo: %v", err)
	}
}

// BK-KM03 (ST-474).
func TestAcceptanceOfAnOlderRiskTextNoLongerCounts(t *testing.T) {
	p := acceptance(t, PurposeSync)
	raw := readIn(t, p)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["risk_sha256"] = strings.Repeat("0", 64)
	raw, _ = json.Marshal(m)
	writeIn(t, p, raw)
	a, err := ReadAcceptance(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Covers(PurposeSync); !errors.Is(err, ErrRiskNotAccepted) || !strings.Contains(err.Error(), "mudou") {
		t.Fatalf("texto antigo: %v", err)
	}
}

func TestAcceptanceRefusesUnknownFieldsAuthorsAndWritableFiles(t *testing.T) {
	if _, err := NewAcceptance("a b", "installer", "softkms", []string{PurposeSync}, "", t0); err == nil {
		t.Fatal("autor com espaço")
	}
	if _, err := NewAcceptance("x", "email", "softkms", []string{PurposeSync}, "", t0); err == nil {
		t.Fatal("via desconhecida")
	}
	if _, err := NewAcceptance("x", "cli", "softkms", nil, "", t0); err == nil {
		t.Fatal("sem uso")
	}
	p := acceptance(t, PurposeSync)
	writeIn(t, p, []byte(strings.Replace(string(readIn(t, p)), "{", `{"extra":1,`, 1)))
	if _, err := ReadAcceptance(p); err == nil {
		t.Fatal("campo desconhecido aceito")
	}
	p = acceptance(t, PurposeSync)
	chmodIn(t, p, "666") // gravável por outros: o modo inseguro que o teste põe de propósito
	if _, err := ReadAcceptance(p); err == nil {
		t.Fatal("aceite gravável por outros")
	}
}

func TestSoftKMSRefusesWrongPassphraseTamperingAndLoosePermissions(t *testing.T) {
	kf, _ := softKeyFile(t, PurposeSync)
	wrong := passFile(t, "outra senha longa o bastante aqui")
	if _, err := Open("softkms:file="+kf+";passphrase-file="+wrong, Options{Lab: true}); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("senha errada: %v", err)
	}
	// Trocar o uso no cabeçalho muda a AAD: a chave do sync não vira chave da asserção.
	kf2, pf2 := softKeyFile(t, PurposeSync)
	writeIn(t, kf2, []byte(strings.Replace(string(readIn(t, kf2)), `"sync"`, `"gate-assertion"`, 1)))
	if _, err := Open("softkms:file="+kf2+";passphrase-file="+pf2, Options{Lab: true}); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("uso trocado: %v", err)
	}
	kf3, pf3 := softKeyFile(t, PurposeSync)
	chmodIn(t, kf3, "644") // legível por outros, de propósito
	if _, err := Open("softkms:file="+kf3+";passphrase-file="+pf3, Options{Lab: true}); !errors.Is(err, ErrKey) {
		t.Fatalf("arquivo legível por outros: %v", err)
	}
	if _, err := Open("softkms:file="+kf3+";passphrase-file="+pf3+";x=1", Options{Lab: true}); !errors.Is(err, ErrSpec) {
		t.Fatalf("parâmetro desconhecido: %v", err)
	}
}

func TestGenerateSoftKeyNeverOverwritesAndNeedsALongPassphrase(t *testing.T) {
	kf, pf := softKeyFile(t, PurposeSync)
	if _, err := GenerateSoftKey(kf, pf, PurposeSync, t0); err == nil {
		t.Fatal("sobrescreveu a chave")
	}
	if _, err := GenerateSoftKey(filepath.Join(keyDir(t), "k"), passFile(t, "curta"), PurposeSync, t0); err == nil {
		t.Fatal("senha curta aceita")
	}
	if _, err := GenerateSoftKey(filepath.Join(keyDir(t), "k"), pf, "outro", t0); err == nil {
		t.Fatal("uso desconhecido")
	}
	st, _ := os.Stat(kf)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("modo %v", st.Mode().Perm())
	}
}

// O texto que o instalador mostra (arquivo, porque o shell não roda Go) é o mesmo da biblioteca, byte a byte:
// o hash do aceite gravado pelo instalador precisa bater com RiskTextSHA256.
func TestInstallerRiskFileMatchesTheLibraryText(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/container/software-kms-risk.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != RiskTitle+"\n\n"+RiskText {
		t.Fatal("deploy/container/software-kms-risk.txt diverge de keys.RiskTitle/RiskText; rode: go run ./cmd/possessio-keys risk --raw > ../deploy/container/software-kms-risk.txt")
	}
}

// O aceite gravado pelo instalador (shell) é lido e vale em go/keys: mesmo formato, mesmo hash do texto.
func TestInstallerAcceptanceOpensInGo(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sem sh")
	}
	out := filepath.Join(t.TempDir(), "risk", "software-risk.json")
	const script = `. lib/ui.sh; UI_LOG=/dev/null; ui_init; RISK_TEXT_FILE=software-kms-risk.txt; . lib/software-risk.sh
risk_write "$OUT" ana vault-local gate-assertion,sync`
	cmd := exec.Command("sh", "-c", script)
	cmd.Dir = "../../deploy/container"
	cmd.Env = append(os.Environ(), "OUT="+out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	a, err := ReadAcceptance(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Covers(PurposeSync); err != nil || a.AcceptedBy != "ana" || a.Via != "installer" {
		t.Fatalf("%+v %v", a, err)
	}
}

// Leitura, escrita e modo de arquivos do próprio teste por os.Root (sem caminho solto).
func inRoot(t *testing.T, path string) (*os.Root, string) {
	t.Helper()
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, filepath.Base(path)
}

func readIn(t *testing.T, path string) []byte {
	t.Helper()
	r, n := inRoot(t, path)
	b, err := r.ReadFile(n)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeIn(t *testing.T, path string, b []byte) {
	t.Helper()
	r, n := inRoot(t, path)
	if err := r.WriteFile(n, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func chmodIn(t *testing.T, path, octal string) {
	t.Helper()
	r, n := inRoot(t, path)
	mode, _ := strconv.ParseUint(octal, 8, 32)
	if err := r.Chmod(n, os.FileMode(mode)); err != nil {
		t.Fatal(err)
	}
}

// keyDir é um diretório de chaves com o modo exigido (0700).
func keyDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// BK-KM01 (ST-472): diretório das chaves só com 0700, para gerar e para abrir.
func TestKeyDirectoryMustBe0700(t *testing.T) {
	kf, pf := softKeyFile(t, PurposeSync)
	chmodIn(t, filepath.Dir(kf), "755")
	if _, err := Open("softkms:file="+kf+";passphrase-file="+pf, Options{Lab: true}); !errors.Is(err, ErrKey) || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("abrir em diretório 0755: %v", err)
	}
	if _, err := GenerateSoftKey(filepath.Join(filepath.Dir(kf), "outra.softkms"), pf, PurposeSync, t0); !errors.Is(err, ErrKey) {
		t.Fatalf("gerar em diretório 0755: %v", err)
	}
}

// BK-KM01: gravação atômica, sem sobrescrever e sem deixar temporário no diretório.
func TestGenerateIsAtomicAndLeavesNoTemporary(t *testing.T) {
	kf, pf := softKeyFile(t, PurposeSync)
	before := readIn(t, kf)
	if _, err := GenerateSoftKey(kf, pf, PurposeSync, t0); err == nil {
		t.Fatal("sobrescreveu")
	}
	if string(readIn(t, kf)) != string(before) {
		t.Fatal("o arquivo existente mudou")
	}
	ents, _ := os.ReadDir(filepath.Dir(kf))
	if len(ents) != 1 {
		t.Fatalf("diretório com %d entradas, esperado só a chave", len(ents))
	}
}

// BK-KM04 (ST-474): membro duplicado é recusado no aceite e no envelope (o último valor não vence em silêncio).
func TestDuplicateMembersAreRefused(t *testing.T) {
	p := acceptance(t, PurposeGateAssertion)
	raw := string(readIn(t, p))
	writeIn(t, p, []byte(strings.Replace(raw, `"accepted_by": "operador"`, `"accepted_by": "operador", "accepted_by": "outra"`, 1)))
	if _, err := ReadAcceptance(p); !errors.Is(err, ErrRiskNotAccepted) {
		t.Fatalf("aceite com membro duplicado: %v", err)
	}
	kf, pf := softKeyFile(t, PurposeSync)
	env := string(readIn(t, kf))
	writeIn(t, kf, []byte(strings.Replace(env, `"purpose": "sync"`, `"purpose": "sync", "purpose": "gate-assertion"`, 1)))
	if _, err := Open("softkms:file="+kf+";passphrase-file="+pf, Options{Lab: true}); !errors.Is(err, ErrKey) {
		t.Fatalf("envelope com membro duplicado: %v", err)
	}
}

// Valor-limite das iterações do arquivo (CodeQL go/incorrect-integer-conversion): 2^31-1 passa, 2^31 recusa.
func TestSoftFileIterationsBoundary(t *testing.T) {
	raw := func(it string) string {
		return `{"format":"f","purpose":"p","kid":"k","created":"c","kdf":"d","iterations":` + it +
			`,"salt":"s","nonce":"n","ciphertext":"x"}`
	}
	f, err := parseSoftFile(raw("2147483647"))
	if err != nil || f.Iterations != 2147483647 {
		t.Fatalf("2^31-1: %v %+v", err, f)
	}
	for _, bad := range []string{"2147483648", "0", "-1"} {
		if _, err := parseSoftFile(raw(bad)); err == nil {
			t.Fatalf("iterations=%s aceito", bad)
		}
	}
}
