// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package vault é o cofre de evidências do engano (spec/suite/device-history.md §7, BK-EV01..EV08): a sessão
// inteira do atacante dentro da zona de engano, corpo incluído (é tráfego do atacante contra dados falsos),
// cifrada por sessão sob a chave do cliente, encadeada por hash, com tetos, retenção e leitura só com concessão.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/audit"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/history/norm"
	"possessiosec.com/possessio/go/jsonstrict"
)

// Format é o formato do arquivo de sessão.
const Format = "possessio-vault/1"

// Tetos padrão (§7).
const (
	DefaultMaxBody           = 64 << 10
	DefaultMaxSessionBytes   = 4 << 20
	DefaultMaxSessionRecords = 2000
	DefaultMaxBytes          = 2 << 30
	DefaultRetentionDays     = 90
	MaxRetentionDays         = 365
	maxLine                  = 1 << 20
	sessionFileSuffix        = ".vault"
	recordAADPrefix          = "possessio-vault-record/1\x00"
	wrapAADPrefix            = "possessio-vault/1\x00"
	genesisPrefix            = "possessio-vault/1:"
	nonceSize                = 12
	keySize                  = 32
)

var sessionRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// ValidSession diz se o id da sessão serve de nome de arquivo (o id opaco que o gate dá à zona).
func ValidSession(s string) bool { return sessionRe.MatchString(s) }

// Record é um pedido e a resposta da zona.
type Record struct {
	At            time.Time   `json:"at"`
	Method        string      `json:"method"`
	Target        string      `json:"target"`
	ReqHeaders    [][2]string `json:"req_headers"`
	ReqBody       []byte      `json:"req_body"`
	ReqTruncated  bool        `json:"req_truncated"`
	Status        int         `json:"status"`
	RespHeaders   [][2]string `json:"resp_headers"`
	RespBody      []byte      `json:"resp_body"`
	RespTruncated bool        `json:"resp_truncated"`
}

func wrapAAD(kid, session string) []byte { return []byte(wrapAADPrefix + kid + "\x00" + session) }

func recordAAD(session string, seq int, prev string) []byte {
	return []byte(recordAADPrefix + session + "\x00" + strconv.Itoa(seq) + "\x00" + prev)
}

func seal(key, pt, aad []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(g.Seal(nonce, nonce, pt, aad)), nil
}

func unseal(key []byte, enc string, aad []byte) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(raw) < nonceSize+16 {
		return nil, errors.New("vault: bad ciphertext")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, raw[:nonceSize], raw[nonceSize:], aad)
}

// Genesis é o prev do primeiro registro de uma sessão.
func Genesis(session string) string { return genesisPrefix + session }

// Header é a primeira linha do arquivo de sessão.
type Header struct {
	Session, Kid, Wrapped string
}

// Line escreve a linha de cabeçalho na ordem do formato.
func (h Header) Line() string {
	return `{"format":"` + Format + `","session":` + norm.Quote(h.Session) + `,"kid":` + norm.Quote(h.Kid) + `,"wrapped":` +
		norm.Quote(h.Wrapped) + `}`
}

// ParseHeader lê a linha de cabeçalho.
func ParseHeader(line string) (Header, error) {
	if len(line) > maxLine {
		return Header{}, errors.New("vault: header too large")
	}
	m, err := jsonstrict.ParseObject(line)
	if err != nil || m["format"] != Format || len(m) != 4 {
		return Header{}, errors.New("vault: bad header")
	}
	h := Header{}
	h.Session, _ = m["session"].(string)
	h.Kid, _ = m["kid"].(string)
	h.Wrapped, _ = m["wrapped"].(string)
	if !ValidSession(h.Session) || h.Kid == "" || h.Wrapped == "" {
		return Header{}, errors.New("vault: bad header")
	}
	return h, nil
}

// VerifyChain confere a cadeia dos registros de uma sessão sem a chave (BK-EV03): "ok" ou "chain".
func VerifyChain(h Header, records []string) string {
	prev := Genesis(h.Session)
	for i, r := range records {
		body, p, hash, ok := history.SplitLine(r)
		if !ok || p != prev || audit.Hash(prev, body) != hash {
			return "chain"
		}
		m, err := jsonstrict.ParseObject(r)
		if err != nil {
			return "chain"
		}
		if seq, ok := m["seq"].(int64); !ok || seq != int64(i+1) {
			return "chain"
		}
		prev = hash
	}
	return "ok"
}

// Open confere e decifra uma sessão (BK-EV02, BK-EV03). Devolve os textos claros e "ok", ou o primeiro motivo:
// header, unknown_key, unwrap, chain, open.
func Open(header string, records []string, ring *history.Keyring) ([][]byte, string) {
	h, err := ParseHeader(header)
	if err != nil {
		return nil, "header"
	}
	kek, ok := ring.Key(h.Kid)
	if !ok {
		return nil, "unknown_key"
	}
	dek, err := unseal(kek, h.Wrapped, wrapAAD(h.Kid, h.Session))
	if err != nil || len(dek) != keySize {
		return nil, "unwrap"
	}
	if r := VerifyChain(h, records); r != "ok" {
		return nil, r
	}
	out := make([][]byte, 0, len(records))
	prev := Genesis(h.Session)
	for i, r := range records {
		m, _ := jsonstrict.ParseObject(r)
		ct, _ := m["ct"].(string)
		pt, err := unseal(dek, ct, recordAAD(h.Session, i+1, prev))
		if err != nil {
			return nil, "open"
		}
		out = append(out, pt)
		_, _, prev, _ = history.SplitLine(r)
	}
	return out, "ok"
}

// ReadSession lê o arquivo de uma sessão: cabeçalho e registros.
func ReadSession(path string) (string, []string, error) {
	b, err := os.ReadFile(filepath.Clean(path)) // arquivo de sessão achado na listagem do cofre
	if err != nil {
		return "", nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return "", nil, errors.New("vault: empty session")
	}
	return lines[0], lines[1:], nil
}

// ---------------------------------------------------------------- escrita (BK-EV01)

// Config do cofre. Zeros viram os padrões.
type Config struct {
	Dir               string
	Keyring           *history.Keyring
	MaxBody           int
	MaxSessionBytes   int64
	MaxSessionRecords int
	MaxBytes          int64
	Clock             func() time.Time
}

// Vault grava as sessões desviadas.
type Vault struct {
	mu       sync.Mutex
	cfg      Config
	sessions map[string]*session
	total    int64
	Capacity int // registros recusados por teto
}

type session struct {
	dek   []byte
	seq   int
	prev  string
	bytes int64
	full  bool
}

// New abre o cofre (diretório 0700).
func New(cfg Config) (*Vault, error) {
	if cfg.Keyring == nil || cfg.Dir == "" {
		return nil, errors.New("vault: dir and keyring are required")
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = DefaultMaxBody
	}
	if cfg.MaxSessionBytes <= 0 {
		cfg.MaxSessionBytes = DefaultMaxSessionBytes
	}
	if cfg.MaxSessionRecords <= 0 {
		cfg.MaxSessionRecords = DefaultMaxSessionRecords
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultMaxBytes
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	v := &Vault{cfg: cfg, sessions: map[string]*session{}}
	ents, err := os.ReadDir(cfg.Dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if fi, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), sessionFileSuffix) {
			v.total += fi.Size()
		}
	}
	return v, nil
}

// SessionPath é o arquivo de uma sessão.
func SessionPath(dir, session string) string { return filepath.Join(dir, session+sessionFileSuffix) }

// Record grava um pedido e a resposta. Antes de cifrar, o pedido passa por Redact (BK-EV09): valor de credencial
// nunca chega ao disco. Corpos acima do teto são cortados e marcados. Passado o teto da sessão ou do cofre, a sessão
// deixa de ser gravada e o registro é contado em Capacity.
func (v *Vault) Record(sessionID string, r Record) error {
	if !ValidSession(sessionID) {
		return errors.New("vault: bad session id")
	}
	r = Redact(r)
	if len(r.ReqBody) > v.cfg.MaxBody {
		r.ReqBody, r.ReqTruncated = r.ReqBody[:v.cfg.MaxBody], true
	}
	if len(r.RespBody) > v.cfg.MaxBody {
		r.RespBody, r.RespTruncated = r.RespBody[:v.cfg.MaxBody], true
	}
	pt, err := json.Marshal(r)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	s := v.sessions[sessionID]
	path := SessionPath(v.cfg.Dir, sessionID)
	var header string
	if s == nil {
		if _, err := os.Stat(path); err == nil {
			return errors.New("vault: session already recorded by another process")
		}
		dek := make([]byte, keySize)
		if _, err := rand.Read(dek); err != nil {
			return err
		}
		kid := v.cfg.Keyring.Active()
		kek, _ := v.cfg.Keyring.Key(kid)
		wrapped, err := seal(kek, dek, wrapAAD(kid, sessionID))
		if err != nil {
			return err
		}
		s = &session{dek: dek, prev: Genesis(sessionID)}
		header = Header{Session: sessionID, Kid: kid, Wrapped: wrapped}.Line() + "\n"
		v.sessions[sessionID] = s
	}
	if s.full {
		v.Capacity++
		return errors.New("vault: session ceiling reached")
	}
	ct, err := seal(s.dek, pt, recordAAD(sessionID, s.seq+1, s.prev))
	if err != nil {
		return err
	}
	body := `{"seq":` + strconv.Itoa(s.seq+1) + `,"ts":` + norm.Quote(v.cfg.Clock().UTC().Format(history.TimeLayout)) + `,"ct":` +
		norm.Quote(ct) + `,"prev":` + norm.Quote(s.prev)
	h := audit.Hash(s.prev, body)
	line := header + body + `,"hash":` + norm.Quote(h) + "}\n"
	n := int64(len(line))
	if s.seq+1 > v.cfg.MaxSessionRecords || s.bytes+n > v.cfg.MaxSessionBytes || v.total+n > v.cfg.MaxBytes {
		s.full = true
		v.Capacity++
		if header != "" {
			delete(v.sessions, sessionID) // nem o cabeçalho foi gravado
		}
		return errors.New("vault: ceiling reached")
	}
	f, err := history.AppendAt(path, 0o600) // arquivo da sessão, nome conferido acima
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close() // o erro que importa é o da escrita
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	s.seq++
	s.prev = h
	s.bytes += n
	v.total += n
	return nil
}

// Sessions lista as sessões do cofre.
func Sessions(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), sessionFileSuffix)
		if ok && e.Type().IsRegular() && ValidSession(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Purge remove as sessões cujo último registro é mais velho que retention (pela hora de modificação do arquivo,
// que muda a cada registro) (BK-EV06).
func Purge(dir string, now time.Time, retention time.Duration) ([]string, error) {
	ids, err := Sessions(dir)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, id := range ids {
		p := SessionPath(dir, id)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if now.Sub(st.ModTime()) >= retention {
			if err := os.Remove(p); err != nil {
				return removed, err
			}
			removed = append(removed, id)
		}
	}
	return removed, nil
}
