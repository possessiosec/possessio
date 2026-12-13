// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"slices"
	"strings"
	"time"
)

// ---- OverlapCheck (BK-A21, BK-A29) ----

// TrustedIntermediate é uma intermediária de aparelho nos trust stores dos edges.
type TrustedIntermediate struct {
	Certificate *x509.Certificate
	// TrustedSince é quando entrou no último trust store.
	TrustedSince time.Time
}

// CheckOverlap confere a sobreposição das duas intermediárias e os passos da rotação: publicar a nova em
// todos os trust stores, esperar uma vida de certificado, trocar a emissão, e só tirar a antiga quando
// vencer o último certificado que ela emitiu. certLifetime é DeviceProfile.MaxLifetime.
func CheckOverlap(trusted []TrustedIntermediate, issuing *x509.Certificate, certLifetime time.Duration, now time.Time) []Finding {
	out := []Finding{}
	var live []int // índices de trusted: a identidade do ponteiro conta
	for i, t := range trusted {
		c := t.Certificate
		if !c.BasicConstraintsValid || !c.IsCA || c.KeyUsage&x509.KeyUsageCertSign == 0 {
			out = append(out, errorf("NOT_A_CA", c.Subject.String()+" não é certificado de CA com keyCertSign"))
			continue
		}
		if !c.NotAfter.After(now) {
			out = append(out, warnf("EXPIRED_TRUSTED", c.Subject.String()+" venceu; tire-a dos trust stores"))
			continue
		}
		live = append(live, i)
	}
	var keys [][]byte
	for _, i := range live {
		k := trusted[i].Certificate.RawSubjectPublicKeyInfo
		if !slices.ContainsFunc(keys, func(o []byte) bool { return bytes.Equal(o, k) }) {
			keys = append(keys, k)
		}
	}
	if len(keys) < 2 {
		out = append(out, errorf("FEWER_THAN_TWO", "menos de duas intermediárias de aparelho confiadas (BK-A21)"))
	}
	current := -1
	for _, i := range live {
		if issuing != nil && bytes.Equal(trusted[i].Certificate.Raw, issuing.Raw) {
			current = i
			break
		}
	}
	if current < 0 {
		out = append(out, errorf("ISSUING_NOT_TRUSTED", "a intermediária emissora não está nos trust stores"))
	} else {
		cur := trusted[current]
		if cur.Certificate.NotAfter.Before(now.Add(certLifetime)) {
			out = append(out, errorf("ISSUING_EXPIRES_SOON",
				"a emissora vence antes de uma vida inteira de certificado; os certificados saem encurtados"))
		}
		older := false
		for _, i := range live {
			older = older || (i != current && trusted[i].TrustedSince.Before(cur.TrustedSince))
		}
		if older && cur.TrustedSince.Add(certLifetime).After(now) {
			out = append(out, errorf("SWITCHED_EARLY",
				"a emissão passou para uma intermediária confiada há menos de uma vida de certificado (BK-A21)"))
		}
	}
	for _, i := range live {
		if i != current && trusted[i].TrustedSince.Add(certLifetime).After(now) {
			out = append(out, warnf("NEXT_TOO_NEW", trusted[i].Certificate.Subject.String()+
				" confiada há menos de uma vida de certificado; não troque a emissão ainda"))
		}
	}
	if len(live) > 0 {
		oldest := live[0]
		for _, i := range live[1:] {
			if trusted[i].Certificate.NotAfter.Before(trusted[oldest].Certificate.NotAfter) {
				oldest = i
			}
		}
		if trusted[oldest].Certificate.NotAfter.Before(now.Add(2 * certLifetime)) {
			out = append(out, warnf("PREPARE_NEXT", trusted[oldest].Certificate.Subject.String()+
				" vence em menos de duas vidas de certificado; publique uma nova intermediária"))
		}
	}
	return out
}

// SwitchNotBefore é o primeiro instante em que a emissão pode passar para next (BK-A21).
func SwitchNotBefore(next TrustedIntermediate, certLifetime time.Duration) time.Time {
	return next.TrustedSince.Add(certLifetime)
}

// CanRetire diz se a intermediária antiga pode sair dos trust stores: o último certificado dela venceu.
func CanRetire(lastIssuedNotAfter, now time.Time) bool { return !now.Before(lastIssuedNotAfter) }

// ---- Inventory (BK-A41..A43) ----

// Level é o nível de um alarme, do mais brando ao mais grave.
type Level string

const (
	Notice       Level = "NOTICE"
	WarningLevel Level = "WARNING"
	Critical     Level = "CRITICAL"
)

func (l Level) rank() int {
	switch l {
	case Critical:
		return 2
	case WarningLevel:
		return 1
	}
	return 0
}

// Item é algo que vence: raiz, intermediária, certificado de borda e pins, hop, chave de assertion,
// chave HMAC de nonce, JWKS, credencial da matrícula. Owner em branco gera alarme próprio.
type Item struct {
	ID, Kind, Owner string
	NotAfter        time.Time
}

// ItemOf é o item de um certificado, vencendo no notAfter dele.
func ItemOf(id, kind, owner string, c *x509.Certificate) Item {
	return Item{ID: id, Kind: kind, Owner: owner, NotAfter: c.NotAfter}
}

// Alarm é um alarme: EXPIRED, EXPIRES_IN_7, EXPIRES_IN_30, EXPIRES_IN_60 ou NO_OWNER. DaysLeft são dias
// inteiros até vencer, arredondados para baixo (negativo depois de vencido).
type Alarm struct {
	ItemID   string
	Level    Level
	Code     string
	DaysLeft int64
}

// Inventory é o inventário de tudo que vence, com responsável e data. Determinístico para um instante.
type Inventory struct{ Items []Item }

// floorSeconds: segundos arredondados para baixo.
func floorSeconds(d time.Duration) int64 {
	s := int64(d / time.Second)
	if d < 0 && d%time.Second != 0 {
		s--
	}
	return s
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// Alarms ordenados do mais grave ao mais brando, depois pela data, pelo id e pelo código.
func (inv Inventory) Alarms(now time.Time) []Alarm {
	type ranked struct {
		a        Alarm
		notAfter time.Time
	}
	var out []ranked
	const d = 24 * time.Hour
	for _, i := range inv.Items {
		left := i.NotAfter.Sub(now)
		days := floorDiv(floorSeconds(left), 86400)
		var a *Alarm
		switch {
		case !i.NotAfter.After(now):
			a = &Alarm{i.ID, Critical, "EXPIRED", days}
		case left <= 7*d:
			a = &Alarm{i.ID, Critical, "EXPIRES_IN_7", days}
		case left <= 30*d:
			a = &Alarm{i.ID, WarningLevel, "EXPIRES_IN_30", days}
		case left <= 60*d:
			a = &Alarm{i.ID, Notice, "EXPIRES_IN_60", days}
		}
		if a != nil {
			out = append(out, ranked{*a, i.NotAfter})
		}
		if strings.TrimSpace(i.Owner) == "" {
			out = append(out, ranked{Alarm{i.ID, WarningLevel, "NO_OWNER", days}, i.NotAfter})
		}
	}
	slices.SortStableFunc(out, func(x, y ranked) int {
		return cmp.Or(cmp.Compare(y.a.Level.rank(), x.a.Level.rank()), x.notAfter.Compare(y.notAfter),
			strings.Compare(x.a.ItemID, y.a.ItemID), strings.Compare(x.a.Code, y.a.Code))
	})
	alarms := make([]Alarm, len(out))
	for i, r := range out {
		alarms[i] = r.a
	}
	return alarms
}

// ---- RevocationWindow (BK-A40, BK-A44) ----

// MaxCacheTTL e MaxInterval são os limites da janela de revogação.
const (
	MaxCacheTTL = 60 * time.Second
	MaxInterval = time.Hour
)

// RevocationWindow é o tempo real de revogação, como o possessio doctor o reporta.
type RevocationWindow struct {
	// RegistryCacheTTL é o TTL do cache do cadastro nos leitores (gate, IdP).
	RegistryCacheTTL time.Duration
	// CRLPublishInterval é o intervalo de publicação da CRL.
	CRLPublishInterval time.Duration
	// EdgeRefreshInterval é o intervalo em que o edge recarrega a CRL.
	EdgeRefreshInterval time.Duration
}

// Binding é até quando um aparelho revogado ainda passa no vínculo DPoP.
func (w RevocationWindow) Binding() time.Duration { return w.RegistryCacheTTL }

// Handshake é até quando um certificado revogado ainda passa no TLS, no pior caso.
func (w RevocationWindow) Handshake() time.Duration {
	return w.CRLPublishInterval + w.EdgeRefreshInterval
}

// Findings confere os limites.
func (w RevocationWindow) Findings() []Finding {
	out := []Finding{}
	if w.RegistryCacheTTL > MaxCacheTTL {
		out = append(out, errorf("CACHE_TTL", "TTL do cache do cadastro acima de 60 s (BK-A33)"))
	}
	if w.CRLPublishInterval > MaxInterval {
		out = append(out, errorf("CRL_PUBLISH_INTERVAL", "CRL publicada menos de uma vez por hora (BK-A24)"))
	}
	if w.EdgeRefreshInterval > MaxInterval {
		out = append(out, errorf("EDGE_REFRESH_INTERVAL", "o edge recarrega a CRL menos de uma vez por hora (BK-A24)"))
	}
	return out
}
