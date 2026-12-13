// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"errors"
	"regexp"
	"slices"
	"time"
)

var urnPrefix = regexp.MustCompile(`^urn:[a-z0-9][a-z0-9-]{0,31}(:[A-Za-z0-9._-]+)*:$`)

const (
	maxChallengeTTL       = 5 * time.Minute
	maxAttestationWindow  = 10 * time.Minute
	defaultAttestWindow   = 5 * time.Minute
	defaultDeferredFormat = "apple-appattest"
)

// EnrollmentConfig é a configuração da matrícula. Use DefaultEnrollmentConfig e os With*; cada um valida.
type EnrollmentConfig struct {
	deviceURIPrefix   string
	validity          time.Duration
	jitter            float64
	minimumValidity   time.Duration
	renewalGrace      time.Duration
	challengeTTL      time.Duration
	allowUnattested   bool
	attestationWindow time.Duration
	deferredFormats   []string
	firstDeviceStepUp bool
}

// DefaultEnrollmentConfig — urn:possessio:device:, 30 dias ± 10 %, validade mínima de 1 dia (BK-A35), carência
// de 10 min (BK-A14), desafio de 5 min (BK-A11), atestação obrigatória (BK-A10), atestação depois da matrícula
// só para apple-appattest e em até 5 min.
func DefaultEnrollmentConfig() EnrollmentConfig {
	return EnrollmentConfig{"urn:possessio:device:", 30 * 24 * time.Hour, 0.10, 24 * time.Hour, 10 * time.Minute, 5 * time.Minute,
		false, defaultAttestWindow, []string{defaultDeferredFormat}, false}
}

func (c EnrollmentConfig) validate() (EnrollmentConfig, error) {
	switch {
	case !urnPrefix.MatchString(c.deviceURIPrefix):
		return c, errors.New("enroll: prefixo precisa ser uma URN terminada em ':'")
	case c.validity <= 0:
		return c, errors.New("enroll: validade precisa ser positiva")
	case !(c.jitter >= 0 && c.jitter <= 0.5):
		return c, errors.New("enroll: variação entre 0 e 0,5")
	case c.minimumValidity < 0 || c.minimumValidity > c.validity:
		return c, errors.New("enroll: validade mínima entre 0 e a validade")
	case c.renewalGrace < 0:
		return c, errors.New("enroll: carência não pode ser negativa")
	case c.challengeTTL <= 0 || c.challengeTTL > maxChallengeTTL:
		return c, errors.New("enroll: desafio vale no máximo 5 min (BK-A11)")
	case c.attestationWindow <= 0 || c.attestationWindow > maxAttestationWindow:
		return c, errors.New("enroll: prazo da atestação entre 0 e 10 min")
	}
	c.deferredFormats = slices.Clone(c.deferredFormats)
	return c, nil
}

func (c EnrollmentConfig) DeviceURIPrefix() string          { return c.deviceURIPrefix }
func (c EnrollmentConfig) Validity() time.Duration          { return c.validity }
func (c EnrollmentConfig) Jitter() float64                  { return c.jitter }
func (c EnrollmentConfig) MinimumValidity() time.Duration   { return c.minimumValidity }
func (c EnrollmentConfig) RenewalGrace() time.Duration      { return c.renewalGrace }
func (c EnrollmentConfig) ChallengeTTL() time.Duration      { return c.challengeTTL }
func (c EnrollmentConfig) AllowUnattested() bool            { return c.allowUnattested }
func (c EnrollmentConfig) AttestationWindow() time.Duration { return c.attestationWindow }
func (c EnrollmentConfig) DeferredFormats() []string        { return slices.Clone(c.deferredFormats) }

func (c EnrollmentConfig) WithDeviceURIPrefix(p string) (EnrollmentConfig, error) {
	c.deviceURIPrefix = p
	return c.validate()
}

// WithValidity troca a validade; a mínima desce junto se ficar acima dela.
func (c EnrollmentConfig) WithValidity(v time.Duration) (EnrollmentConfig, error) {
	c.validity = v
	if c.minimumValidity > v {
		c.minimumValidity = v
	}
	return c.validate()
}

func (c EnrollmentConfig) WithJitter(j float64) (EnrollmentConfig, error) {
	c.jitter = j
	return c.validate()
}

func (c EnrollmentConfig) WithMinimumValidity(m time.Duration) (EnrollmentConfig, error) {
	c.minimumValidity = m
	return c.validate()
}

func (c EnrollmentConfig) WithRenewalGrace(g time.Duration) (EnrollmentConfig, error) {
	c.renewalGrace = g
	return c.validate()
}

func (c EnrollmentConfig) WithChallengeTTL(t time.Duration) (EnrollmentConfig, error) {
	c.challengeTTL = t
	return c.validate()
}

// WithAllowUnattested liga o nível reduzido sem atestação (BK-A10). Não muda a validade da configuração.
func (c EnrollmentConfig) WithAllowUnattested(a bool) EnrollmentConfig {
	c.allowUnattested = a
	return c
}

// FirstDeviceStepUp diz se a primeira matrícula de um usuário também exige o passo a mais.
func (c EnrollmentConfig) FirstDeviceStepUp() bool { return c.firstDeviceStepUp }

// WithFirstDeviceStepUp exige o passo a mais também na primeira matrícula do usuário. Sem isso a primeira
// matrícula confia no access token e na prova DPoP de quem chama: quem tem um token ao portador roubado de um
// usuário sem aparelho consegue cadastrar o próprio. Quem já teve aparelho, revogado ou não, sempre precisa do
// passo a mais (BK-A15).
func (c EnrollmentConfig) WithFirstDeviceStepUp(r bool) EnrollmentConfig {
	c.firstDeviceStepUp = r
	return c
}

// WithAttestationWindow é o prazo para a atestação depois da matrícula, até 10 min.
func (c EnrollmentConfig) WithAttestationWindow(w time.Duration) (EnrollmentConfig, error) {
	c.attestationWindow = w
	return c.validate()
}

// WithDeferredFormats são os formatos que podem atestar depois da matrícula. Vazio desliga.
func (c EnrollmentConfig) WithDeferredFormats(formats ...string) EnrollmentConfig {
	c.deferredFormats = slices.Clone(formats)
	return c
}
