// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// MaxChallengeTTL é a validade máxima de um desafio permitida pela spec.
const MaxChallengeTTL = 5 * time.Minute

// Challenges guarda desafios de atestação de 32 bytes, de uso único, por sessão (jkt) e com validade curta
// (BK-B14). Em memória, para um processo; em cluster, use um armazenamento compartilhado com remoção atômica.
type Challenges struct {
	mu          sync.Mutex
	outstanding map[string]challengeEntry
	clock       func() time.Time
	ttl         time.Duration
	max         int
	generate    func() (string, error)
}

type challengeEntry struct {
	jkt     string
	expires time.Time
}

// NewChallenges cria o armazenamento; ttl entre 0 (exclusivo) e 5 minutos; maxOutstanding ≥ 1 (padrão 100000).
func NewChallenges(clock func() time.Time, ttl time.Duration, maxOutstanding int) (*Challenges, error) {
	if ttl <= 0 || ttl > MaxChallengeTTL {
		return nil, errors.New("validade entre 0 e 5 minutos")
	}
	if maxOutstanding == 0 {
		maxOutstanding = 100_000
	}
	if maxOutstanding < 1 {
		return nil, errors.New("maxOutstanding >= 1")
	}
	return &Challenges{outstanding: map[string]challengeEntry{}, clock: clock, ttl: ttl, max: maxOutstanding, generate: randomChallenge}, nil
}

func randomChallenge() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Issue emite um desafio para a sessão jkt.
func (c *Challenges) Issue(jkt string) (string, error) {
	if !isB64u(jkt) {
		return "", errors.New("jkt deve ser base64url")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	if len(c.outstanding) >= c.max {
		for k, e := range c.outstanding {
			if !now.Before(e.expires) {
				delete(c.outstanding, k)
			}
		}
	}
	if len(c.outstanding) >= c.max {
		return "", errors.New("desafios pendentes demais")
	}
	v, err := c.generate()
	if err != nil {
		return "", err
	}
	c.outstanding[v] = challengeEntry{jkt: jkt, expires: now.Add(c.ttl)}
	return v, nil
}

// Consume gasta o desafio: some na primeira tentativa, válida ou não.
func (c *Challenges) Consume(challenge, jkt string) error {
	c.mu.Lock()
	e, ok := c.outstanding[challenge]
	delete(c.outstanding, challenge)
	c.mu.Unlock()
	if !ok || !c.clock().Before(e.expires) || jkt == "" || subtle.ConstantTimeCompare([]byte(e.jkt), []byte(jkt)) != 1 {
		return refuse(Challenge)
	}
	return nil
}

// Evidence é a evidência como a ponte do SDK entrega: formato, bytes (objeto App Attest, ou cadeia com a folha
// primeiro) e o keyId do App Attest.
type Evidence struct {
	Format   string
	Evidence [][]byte
	KeyID    string
}

// Verified é o resultado aceito; só o campo do formato vem preenchido.
type Verified struct {
	Format     string
	AppAttest  *AppAttestResult
	AndroidKey *AndroidKeyResult
}

// Verifier é a fachada do servidor: consome o desafio (BK-B14) antes de ler a evidência, recalcula o
// clientDataHash (BK-B15) e chama o verificador do formato. Um formato sem verificador configurado é recusado com
// format; nunca vira aceite sem atestação (BK-B19).
type Verifier struct {
	Challenges *Challenges
	AppAttest  *AppAttestVerifier  // nil recusa apple-appattest
	AndroidKey *AndroidKeyVerifier // nil recusa android-key
}

// Verify confere a evidência. jkt é o thumbprint da chave DPoP da sessão; spkiS256 é o base64url(SHA-256(SPKI)) da
// chave mTLS da sessão, ou "" / "-" sem mTLS.
func (v *Verifier) Verify(e Evidence, challenge, jkt, spkiS256 string, now time.Time) (*Verified, error) {
	if v.Challenges == nil {
		return nil, errors.New("sem armazenamento de desafios")
	}
	if err := v.Challenges.Consume(challenge, jkt); err != nil {
		return nil, err
	}
	hash, err := ClientDataHash(challenge, jkt, spkiS256)
	if err != nil {
		return nil, refuse(Malformed)
	}
	return VerifyHash(v.AppAttest, v.AndroidKey, e, hash, now)
}

// VerifyHash confere a evidência contra um clientDataHash já recalculado pelo servidor, sem tocar em desafio (a
// matrícula consome o seu). Os verificadores nil recusam o formato correspondente.
func VerifyHash(app *AppAttestVerifier, android *AndroidKeyVerifier, e Evidence, hash []byte, now time.Time) (*Verified, error) {
	switch {
	case e.Format == "apple-appattest" && app != nil:
		if len(e.Evidence) != 1 {
			return nil, refuse(Malformed)
		}
		r, err := app.Verify(e.Evidence[0], e.KeyID, hash, now)
		if err != nil {
			return nil, err
		}
		return &Verified{Format: e.Format, AppAttest: r}, nil
	case e.Format == "android-key" && android != nil:
		r, err := android.Verify(e.Evidence, hash, now)
		if err != nil {
			return nil, err
		}
		return &Verified{Format: e.Format, AndroidKey: r}, nil
	}
	return nil, refuse(Format)
}
