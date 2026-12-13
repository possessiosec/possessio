// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// KMS virtual (S-0045, BK-KM01..KM09): a chave privada vive em software, num arquivo cifrado com AES-256-GCM sob
// uma chave derivada por PBKDF2-SHA-256 de uma senha em arquivo montado. Serve para ambiente pequeno, teste e
// homologação. Não é HSM: quem lê a memória do processo, ou o arquivo e a senha juntos, copia a chave sem deixar
// rastro. Fora do laboratório só abre com o aceite de risco registrado (risk.go) cobrindo o uso da chave.
//
//	softkms:file=/etc/possessio/keys/gate-assertion.softkms;passphrase-file=/run/secrets/softkms-pass
//	        ;risk=/etc/possessio/risk/software-risk.json

// Usos de chave que o KMS virtual atende; o uso fica no arquivo e na AAD, então trocar o arquivo de lugar não
// faz a chave do sync assinar asserção.
const (
	PurposeGateAssertion = "gate-assertion"
	PurposePKICA         = "pki-ca"
	PurposeSync          = "sync"
)

// Purposes são os usos válidos, na ordem em que aparecem na console e no instalador.
var Purposes = []string{PurposeGateAssertion, PurposePKICA, PurposeSync}

const (
	softFormat     = "possessio-softkms/1"
	softIterations = 600_000 // PBKDF2-SHA-256, recomendação OWASP 2023
	minPassphrase  = 20
	maxKeyFile     = 16 << 10
)

var (
	// ErrRiskNotAccepted: KMS virtual fora do laboratório sem aceite de risco válido para o uso da chave.
	ErrRiskNotAccepted = errors.New("keys: KMS virtual (chave em software) sem aceite de risco registrado para este uso; não recomendado em produção")
	// ErrPassphrase: senha errada, arquivo trocado ou adulterado (a AEAD não distingue).
	ErrPassphrase = errors.New("keys: arquivo do KMS virtual não abre com esta senha (senha errada ou arquivo adulterado)")
)

// SoftwareBacked é implementado pelos Signers cuja chave privada está na memória deste processo. O gate e a
// console usam para avisar e auditar (BK-KM05).
type SoftwareBacked interface{ SoftwareBacked() bool }

// IsSoftware diz se a chave do Signer vive em software neste processo (arquivo do laboratório ou KMS virtual).
func IsSoftware(s Signer) bool {
	sb, ok := s.(SoftwareBacked)
	return ok && sb.SoftwareBacked()
}

func (l *localSigner) SoftwareBacked() bool { return true }

type softFile struct {
	Format     string `json:"format"`
	Purpose    string `json:"purpose"`
	Kid        string `json:"kid"`
	Created    string `json:"created"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func (f *softFile) aad() []byte {
	return []byte(f.Format + "\x00" + f.Purpose + "\x00" + f.Kid + "\x00" + f.Created)
}

func validPurpose(p string) bool {
	for _, x := range Purposes {
		if p == x {
			return true
		}
	}
	return false
}

func softKey(pass string, salt []byte, iter int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, pass, salt, iter, 32)
}

// GenerateSoftKey cria uma chave P-256 nova e grava o arquivo cifrado em path (0600, nunca sobrescreve, de forma
// atômica: writeNew). O diretório precisa ter modo 0700.
// Devolve o kid (JWK Thumbprint). A senha vem de arquivo montado e precisa de pelo menos 20 caracteres.
func GenerateSoftKey(path, passphraseFile, purpose string, now time.Time) (string, error) {
	if !validPurpose(purpose) {
		return "", fmt.Errorf("%w: uso %q (válidos: %s)", ErrSpec, purpose, strings.Join(Purposes, ", "))
	}
	if err := checkKeyDir(path); err != nil {
		return "", fmt.Errorf("%w: %v", ErrKey, err)
	}
	pass, err := ReadSecret(passphraseFile)
	if err != nil {
		return "", err
	}
	if len(pass) < minPassphrase {
		return "", fmt.Errorf("%w: senha do KMS virtual com menos de %d caracteres", ErrKey, minPassphrase)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	defer clear(der)
	f := softFile{Format: softFormat, Purpose: purpose, Kid: Thumbprint(&priv.PublicKey), Created: now.UTC().Format(time.RFC3339),
		KDF: "pbkdf2-sha256", Iterations: softIterations}
	salt, nonce := make([]byte, 16), make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	k, err := softKey(pass, salt, f.Iterations)
	if err != nil {
		return "", err
	}
	defer clear(k)
	block, _ := aes.NewCipher(k)
	gcm, _ := cipher.NewGCM(block)
	f.Salt = base64.StdEncoding.EncodeToString(salt)
	f.Nonce = base64.StdEncoding.EncodeToString(nonce)
	f.Ciphertext = base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, der, f.aad()))
	out, _ := json.MarshalIndent(f, "", "  ")
	if err := writeNew(path, append(out, '\n')); err != nil {
		return "", err
	}
	return f.Kid, nil
}

// readSoftFile lê e confere o envelope (sem decifrar). Recusa arquivo legível por grupo ou outros.
func readSoftFile(path string) (*softFile, error) {
	if err := checkKeyDir(path); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	fh, err := os.Open(filepath.Clean(path)) // arquivo da especificação do operador
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	defer func() { _ = fh.Close() }()
	st, err := fh.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s legível por grupo ou outros (%v); use 0600 ou 0400", ErrKey, path, st.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(fh, maxKeyFile+1))
	if err != nil || len(raw) > maxKeyFile {
		return nil, fmt.Errorf("%w: arquivo do KMS virtual ilegível ou grande demais", ErrKey)
	}
	f, err := parseSoftFile(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: arquivo do KMS virtual malformado", ErrKey)
	}
	if f.Format != softFormat || f.KDF != "pbkdf2-sha256" || f.Iterations < softIterations || !validPurpose(f.Purpose) {
		return nil, fmt.Errorf("%w: arquivo do KMS virtual com formato, KDF, iterações ou uso fora do esperado", ErrKey)
	}
	return f, nil
}

func parseSoftFile(raw string) (*softFile, error) {
	m, err := strictObject(raw, []string{"format", "purpose", "kid", "created", "kdf", "iterations", "salt", "nonce", "ciphertext"}, nil)
	if err != nil {
		return nil, err
	}
	f := &softFile{}
	for k, dst := range map[string]*string{"format": &f.Format, "purpose": &f.Purpose, "kid": &f.Kid, "created": &f.Created, "kdf": &f.KDF,
		"salt": &f.Salt, "nonce": &f.Nonce, "ciphertext": &f.Ciphertext} {
		if *dst, err = strField(m, k); err != nil {
			return nil, err
		}
	}
	it, ok := m["iterations"].(int64)
	if !ok || it < 1 || it > math.MaxInt32 { // cabe em int de 32 bits: a conversão abaixo nunca trunca
		return nil, errShape
	}
	f.Iterations = int(it)
	return f, nil
}

// writeNew grava data em path sem nunca sobrescrever e sem deixar arquivo pela metade: temporário no mesmo
// diretório (0600), fsync, link para o nome final (falha se ele já existe), remove o temporário, fsync do
// diretório.
func writeNew(path string, data []byte) error {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".softkms-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(name, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// SoftKeyInfo é o que se pode dizer de um arquivo do KMS virtual sem a senha (para status e console).
type SoftKeyInfo struct {
	Purpose string `json:"purpose"`
	Kid     string `json:"kid"`
	Created string `json:"created"`
}

// InspectSoftKey lê o cabeçalho do arquivo, sem decifrar.
func InspectSoftKey(path string) (SoftKeyInfo, error) {
	f, err := readSoftFile(path)
	if err != nil {
		return SoftKeyInfo{}, err
	}
	return SoftKeyInfo{Purpose: f.Purpose, Kid: f.Kid, Created: f.Created}, nil
}

// softSigner guarda a privada num campo não exportado e não promove Private(): quem recebe o Signer só assina.
type softSigner struct {
	l       localSigner
	purpose string
}

func (s *softSigner) Purpose() string          { return s.purpose }
func (s *softSigner) KeyID() string            { return s.l.KeyID() }
func (s *softSigner) Public() *ecdsa.PublicKey { return s.l.Public() }
func (s *softSigner) SoftwareBacked() bool     { return true }

func openSoft(kv map[string]string, o Options) (Signer, error) {
	path, passFile := kv["file"], kv["passphrase-file"]
	if path == "" || passFile == "" {
		return nil, fmt.Errorf("%w: softkms exige file e passphrase-file", ErrSpec)
	}
	for k := range kv {
		switch k {
		case "file", "passphrase-file", "risk", "purpose":
		default:
			return nil, fmt.Errorf("%w: softkms não conhece %q", ErrSpec, k)
		}
	}
	f, err := readSoftFile(path)
	if err != nil {
		return nil, err
	}
	if want := kv["purpose"]; want != "" && want != f.Purpose {
		return nil, fmt.Errorf("%w: arquivo é da chave de %s, pedido %s", ErrKey, f.Purpose, want)
	}
	if !o.Lab {
		if kv["risk"] == "" {
			return nil, ErrRiskNotAccepted
		}
		a, err := ReadAcceptance(kv["risk"])
		if err != nil {
			return nil, err
		}
		if err := a.Covers(f.Purpose); err != nil {
			return nil, err
		}
	}
	pass, err := ReadSecret(passFile)
	if err != nil {
		return nil, err
	}
	salt, err1 := base64.StdEncoding.DecodeString(f.Salt)
	nonce, err2 := base64.StdEncoding.DecodeString(f.Nonce)
	ct, err3 := base64.StdEncoding.DecodeString(f.Ciphertext)
	if err1 != nil || err2 != nil || err3 != nil || len(salt) < 16 || len(nonce) != 12 {
		return nil, fmt.Errorf("%w: arquivo do KMS virtual malformado", ErrKey)
	}
	k, err := softKey(pass, salt, f.Iterations)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	block, _ := aes.NewCipher(k)
	gcm, _ := cipher.NewGCM(block)
	der, err := gcm.Open(nil, nonce, ct, f.aad())
	if err != nil {
		return nil, ErrPassphrase
	}
	defer clear(der)
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	priv, ok := key.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: só ECDSA P-256 (ES256)", ErrKey)
	}
	if Thumbprint(&priv.PublicKey) != f.Kid {
		return nil, fmt.Errorf("%w: kid do arquivo não confere com a chave", ErrKey)
	}
	return &softSigner{l: localSigner{priv: priv}, purpose: f.Purpose}, nil
}

var _ SoftwareBacked = (*softSigner)(nil)

// SignDigest assina no próprio processo: é exatamente o risco que o aceite descreve.
func (s *softSigner) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	return s.l.SignDigest(ctx, d)
}
