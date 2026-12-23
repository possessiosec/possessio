// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

// Proof that a connection comes from our Cloudflare zone: per-hostname Authenticated Origin Pulls (stage 3 of
// spec/suite/cloudflare.md, BK-BAN17..BAN22). Cloudflare's address ranges are shared by every Cloudflare customer;
// a client certificate that only our zone holds is what tells our traffic from theirs.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Names and lifetimes of what the integration creates. The CA and leaf keys live only in memory: the leaf key is
// sent to Cloudflare (which must present it) and both are then dropped, so nothing on the server can mint another
// certificate the edge trusts (BK-BAN18).
const (
	OriginCAName      = "Possessio origin pull CA"
	OriginLeafName    = "Possessio origin pull"
	OriginLeafLife    = 397 * 24 * time.Hour
	OriginCALife      = 3 * 365 * 24 * time.Hour
	OriginRenewBefore = 30 * 24 * time.Hour
	// OriginTrustPath is the edge's trust file for Cloudflare's client certificate, on the host
	// (/etc/possessio/tls/cloudflare-origin-ca.crt inside the Envoy container).
	OriginTrustPath  = "/etc/possessio/pki/envoy/cloudflare-origin-ca.crt"
	OriginAuthFile   = "/etc/possessio/secrets/cloudflare-origin.token"
	CloudflareEnv    = "/etc/possessio/cloudflare.env"
	OriginCommand    = "sudo /opt/possessio/current/deploy/container/cloudflare.sh origin-proof apply cloudflare.env"
	OriginAuthCmd    = "sudo /opt/possessio/current/deploy/container/cloudflare.sh token origin-proof"
	trustMarker      = "# possessio-origin cert_id="
	maxOriginHosts   = 32
	maxTrustEntries  = 4
	originRSABits    = 3072
	originClockSkew  = time.Hour
	originStatusDone = "active"
)

var (
	// hostnameRe: lower-case LDH labels; the last one is letters or an IDN TLD in A-label form (xn--p1ai).
	hostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9]([a-z0-9-]{0,57}[a-z0-9])?)$`)
	certIDRe   = regexp.MustCompile(`^[A-Za-z0-9-]{1,36}$`)
	cfKeyRe    = regexp.MustCompile(`^POSSESSIO_CF_(ZONE|ORIGIN_HOSTS)$`)
)

// CFSettings is cloudflare.env: the zone and the names that get the origin certificate (BK-BAN17).
type CFSettings struct {
	Zone  string
	Hosts []string
}

// ParseCFEnv reads cloudflare.env with the known keys only; nothing is executed.
func ParseCFEnv(text string) (CFSettings, error) {
	var s CFSettings
	seen := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !cfKeyRe.MatchString(k) {
			return s, bad("key")
		}
		if !envValueRe.MatchString(v) {
			return s, bad("value " + k)
		}
		if seen[k] {
			return s, bad("repeated " + k)
		}
		seen[k] = true
		switch k {
		case "POSSESSIO_CF_ZONE":
			s.Zone = v
		case "POSSESSIO_CF_ORIGIN_HOSTS":
			for _, h := range strings.Split(v, ",") {
				if h != "" {
					s.Hosts = append(s.Hosts, h)
				}
			}
		}
	}
	return s, s.Validate()
}

// Validate checks the zone id and the names: lower-case DNS names, no wildcard, no repeats, 1..32.
func (s CFSettings) Validate() error {
	if !zoneRe.MatchString(s.Zone) {
		return bad("POSSESSIO_CF_ZONE")
	}
	if len(s.Hosts) == 0 || len(s.Hosts) > maxOriginHosts {
		return bad("POSSESSIO_CF_ORIGIN_HOSTS")
	}
	seen := map[string]bool{}
	for _, h := range s.Hosts {
		if len(h) > 253 || !hostnameRe.MatchString(h) || seen[h] {
			return bad("POSSESSIO_CF_ORIGIN_HOSTS " + h)
		}
		seen[h] = true
	}
	return nil
}

// RenderCFEnv writes cloudflare.env back.
func (s CFSettings) RenderCFEnv() string {
	return "# Integração com a Cloudflare (S-0052, spec/suite/cloudflare.md). Preparado pela console; aplique com\n" +
		"# " + OriginCommand + "\n" +
		"POSSESSIO_CF_ZONE=" + s.Zone + "\nPOSSESSIO_CF_ORIGIN_HOSTS=" + strings.Join(s.Hosts, ",") + "\n"
}

// OriginPull is a fresh CA and the leaf certificate Cloudflare presents. Key is the leaf key, PKCS#8 PEM; the CA key
// is never returned.
type OriginPull struct {
	CACert, Cert, Key []byte
	NotAfter          time.Time
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// NewOriginPull creates a one-use CA (ECDSA P-256) and a client leaf (RSA 3072, clientAuth only) signed by it.
func NewOriginPull(now time.Time) (OriginPull, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return OriginPull{}, err
	}
	sn, err := serial()
	if err != nil {
		return OriginPull{}, err
	}
	ca := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: OriginCAName},
		NotBefore: now.Add(-originClockSkew), NotAfter: now.Add(OriginCALife),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return OriginPull{}, err
	}
	caParsed, err := x509.ParseCertificate(caDER)
	if err != nil {
		return OriginPull{}, err
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, originRSABits)
	if err != nil {
		return OriginPull{}, err
	}
	if sn, err = serial(); err != nil {
		return OriginPull{}, err
	}
	leaf := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: OriginLeafName},
		NotBefore: now.Add(-originClockSkew), NotAfter: now.Add(OriginLeafLife),
		BasicConstraintsValid: true, IsCA: false,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caParsed, &leafKey.PublicKey, caKey)
	if err != nil {
		return OriginPull{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return OriginPull{}, err
	}
	return OriginPull{
		CACert:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		Cert:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		Key:      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		NotAfter: leaf.NotAfter,
	}, nil
}

// TrustEntry is one CA of the edge's trust file, with the Cloudflare certificate it issued.
type TrustEntry struct {
	CertID string
	PEM    []byte
}

// ParseTrust reads the trust file written by RenderTrust. Anything else is refused: the file decides who may reach
// the edge as Cloudflare.
func ParseTrust(text string) ([]TrustEntry, error) {
	var out []TrustEntry
	rest := []byte(text)
	for {
		s := strings.TrimLeft(string(rest), "\n")
		if s == "" {
			return out, nil
		}
		line, after, _ := strings.Cut(s, "\n")
		if !strings.HasPrefix(line, trustMarker) {
			return nil, errors.New("ban: trust file: unexpected line")
		}
		id := strings.TrimPrefix(line, trustMarker)
		if !certIDRe.MatchString(id) {
			return nil, errors.New("ban: trust file: bad cert id")
		}
		blk, r := pem.Decode([]byte(after))
		if blk == nil || blk.Type != "CERTIFICATE" {
			return nil, errors.New("ban: trust file: bad certificate")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !c.IsCA || c.Subject.CommonName != OriginCAName {
			return nil, errors.New("ban: trust file: not an origin pull CA")
		}
		out = append(out, TrustEntry{CertID: id, PEM: pem.EncodeToMemory(blk)})
		if len(out) > maxTrustEntries {
			return nil, errors.New("ban: trust file: too many entries")
		}
		rest = r
	}
}

// RenderTrust writes the trust file: one marker line and one CA per entry.
func RenderTrust(es []TrustEntry) string {
	var b strings.Builder
	for _, e := range es {
		b.WriteString(trustMarker + e.CertID + "\n")
		b.Write(e.PEM)
	}
	return b.String()
}

// OriginCert is a per-hostname client certificate stored at Cloudflare.
type OriginCert struct {
	ID, Status, Issuer string
	ExpiresOn          time.Time
}

// Ours says whether the integration created the certificate (BK-BAN21: it never touches the others).
func (o OriginCert) Ours() bool { return strings.Contains(o.Issuer, OriginCAName) }

// OriginHost is the per-hostname setting at Cloudflare.
type OriginHost struct {
	Hostname, CertID, Status, CertStatus string
	Enabled                              bool
	ExpiresOn                            time.Time
}

type wireOrigin struct {
	ID         string `json:"id"`
	Hostname   string `json:"hostname"`
	CertID     string `json:"cert_id"`
	Status     string `json:"status"`
	CertStatus string `json:"cert_status"`
	Issuer     string `json:"issuer"`
	ExpiresOn  string `json:"expires_on"`
	Enabled    *bool  `json:"enabled"`
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func (c *Client) originURL() string {
	return c.base() + "/zones/" + c.Zone + "/origin_tls_client_auth/hostnames"
}

// UploadOriginCert stores the leaf and its key at Cloudflare. The key travels only in this request body; errors
// carry the status and Cloudflare's codes, never the body.
func (c *Client) UploadOriginCert(ctx context.Context, p OriginPull) (OriginCert, error) {
	env, _, err := c.do(ctx, http.MethodPost, c.originURL()+"/certificates",
		map[string]string{"certificate": string(p.Cert), "private_key": string(p.Key)})
	if err != nil {
		return OriginCert{}, err
	}
	var w wireOrigin
	if json.Unmarshal(env.Result, &w) != nil || !certIDRe.MatchString(w.ID) {
		return OriginCert{}, errors.New("ban: cloudflare gave no certificate id")
	}
	return OriginCert{ID: w.ID, Status: w.Status, Issuer: w.Issuer, ExpiresOn: parseTime(w.ExpiresOn)}, nil
}

// OriginCerts lists the zone's per-hostname client certificates.
func (c *Client) OriginCerts(ctx context.Context) ([]OriginCert, error) {
	env, _, err := c.do(ctx, http.MethodGet, c.originURL()+"/certificates", nil)
	if err != nil {
		return nil, err
	}
	var ws []wireOrigin
	if err := json.Unmarshal(env.Result, &ws); err != nil {
		return nil, errors.New("ban: cloudflare certificate list unreadable")
	}
	out := make([]OriginCert, 0, len(ws))
	for _, w := range ws {
		out = append(out, OriginCert{ID: w.ID, Status: w.Status, Issuer: w.Issuer, ExpiresOn: parseTime(w.ExpiresOn)})
	}
	return out, nil
}

// DeleteOriginCert removes one certificate; one already gone counts as removed.
func (c *Client) DeleteOriginCert(ctx context.Context, id string) error {
	if !certIDRe.MatchString(id) {
		return errors.New("ban: bad certificate id")
	}
	_, code, err := c.do(ctx, http.MethodDelete, c.originURL()+"/certificates/"+url.PathEscape(id), nil)
	if code == http.StatusNotFound {
		return nil
	}
	return err
}

// SetOriginHosts binds the names to a certificate and turns them on (true), off (false) or drops the association
// (nil, which lets the certificate be deleted) in one call.
func (c *Client) SetOriginHosts(ctx context.Context, hosts []string, certID string, enabled *bool) error {
	if !certIDRe.MatchString(certID) {
		return errors.New("ban: bad certificate id")
	}
	type item struct {
		Hostname string `json:"hostname"`
		CertID   string `json:"cert_id"`
		Enabled  *bool  `json:"enabled"`
	}
	cfg := make([]item, 0, len(hosts))
	for _, h := range hosts {
		cfg = append(cfg, item{h, certID, enabled})
	}
	_, _, err := c.do(ctx, http.MethodPut, c.originURL(), map[string]any{"config": cfg})
	return err
}

// OriginHostStatus reads one name's setting. A name never configured answers 404 and comes back empty.
func (c *Client) OriginHostStatus(ctx context.Context, host string) (OriginHost, error) {
	if !hostnameRe.MatchString(host) {
		return OriginHost{}, errors.New("ban: bad hostname")
	}
	env, code, err := c.do(ctx, http.MethodGet, c.originURL()+"/"+url.PathEscape(host), nil)
	if code == http.StatusNotFound {
		return OriginHost{Hostname: host}, nil
	}
	if err != nil {
		return OriginHost{}, err
	}
	var w wireOrigin
	if json.Unmarshal(env.Result, &w) != nil {
		return OriginHost{}, errors.New("ban: cloudflare hostname status unreadable")
	}
	return OriginHost{Hostname: host, CertID: w.CertID, Status: w.Status, CertStatus: w.CertStatus,
		Enabled: w.Enabled != nil && *w.Enabled, ExpiresOn: parseTime(w.ExpiresOn)}, nil
}

// OriginState is what the server sees for the configured names.
type OriginState struct {
	Hosts []OriginHost
	// Current is the certificate every name uses, when they all use the same one and it is enabled.
	Current string
	// Ready: every name enabled, active, on the same certificate, which the trust file holds and which is far from
	// expiry.
	Ready bool
	// Renew: a new certificate is needed (none, mixed, unknown to the trust file, or within 30 days of expiry).
	Renew bool
}

// ReadOrigin reads the state of every configured name.
func (c *Client) ReadOrigin(ctx context.Context, s CFSettings, trust []TrustEntry, now time.Time) (OriginState, error) {
	var st OriginState
	ids := map[string]bool{}
	for _, h := range s.Hosts {
		oh, err := c.OriginHostStatus(ctx, h)
		if err != nil {
			return st, err
		}
		st.Hosts = append(st.Hosts, oh)
		if oh.Enabled {
			ids[oh.CertID] = true
		} else {
			ids[""] = true
		}
	}
	trusted := map[string]bool{}
	for _, e := range trust {
		trusted[e.CertID] = true
	}
	if len(ids) == 1 && !ids[""] {
		for id := range ids {
			st.Current = id
		}
	}
	st.Renew = st.Current == "" || !trusted[st.Current]
	st.Ready = !st.Renew
	for _, h := range st.Hosts {
		if h.CertStatus != "" && h.CertStatus != originStatusDone || h.Status != originStatusDone {
			st.Ready = false
		}
		if !h.ExpiresOn.IsZero() && h.ExpiresOn.Sub(now) < OriginRenewBefore {
			st.Renew, st.Ready = true, false
		}
	}
	return st, nil
}

// PrepareOrigin creates and uploads a new certificate and returns the trust file with its CA added (the previous
// ones stay until Prune: Cloudflare takes a while to switch every location). The caller writes the trust file and
// restarts the edge before EnableOrigin (BK-BAN19).
func (c *Client) PrepareOrigin(ctx context.Context, trust []TrustEntry, now time.Time) (string, []TrustEntry, error) {
	if len(trust) >= maxTrustEntries {
		return "", nil, errors.New("ban: trust file full; run prune first")
	}
	p, err := NewOriginPull(now)
	if err != nil {
		return "", nil, err
	}
	oc, err := c.UploadOriginCert(ctx, p)
	p.Key = nil
	if err != nil {
		return "", nil, err
	}
	return oc.ID, append(append([]TrustEntry{}, trust...), TrustEntry{CertID: oc.ID, PEM: p.CACert}), nil
}

// EnableOrigin binds every configured name to the certificate and turns it on.
func (c *Client) EnableOrigin(ctx context.Context, s CFSettings, certID string, trust []TrustEntry) error {
	found := false
	for _, e := range trust {
		found = found || e.CertID == certID
	}
	if !found {
		return fmt.Errorf("ban: certificate %s is not in the trust file; the edge would refuse Cloudflare", certID)
	}
	on := true
	return c.SetOriginHosts(ctx, s.Hosts, certID, &on)
}

// PruneReport says what a prune removed.
type PruneReport struct {
	Deleted []string
	Kept    []TrustEntry
}

// PruneOrigin removes the integration's certificates that no configured name uses and drops their CAs from the trust
// file. It does nothing unless every name is active on one certificate: while Cloudflare is switching, the old CA
// must stay (BK-BAN20).
func (c *Client) PruneOrigin(ctx context.Context, s CFSettings, trust []TrustEntry, now time.Time) (PruneReport, error) {
	st, err := c.ReadOrigin(ctx, s, trust, now)
	if err != nil {
		return PruneReport{}, err
	}
	if st.Current == "" || !st.Ready {
		return PruneReport{Kept: trust}, errors.New("ban: not every name is active on one certificate yet; nothing pruned")
	}
	certs, err := c.OriginCerts(ctx)
	if err != nil {
		return PruneReport{}, err
	}
	var rep PruneReport
	for _, oc := range certs {
		if oc.Ours() && oc.ID != st.Current {
			if err := c.DeleteOriginCert(ctx, oc.ID); err != nil {
				return rep, err
			}
			rep.Deleted = append(rep.Deleted, oc.ID)
		}
	}
	for _, e := range trust {
		if e.CertID == st.Current {
			rep.Kept = append(rep.Kept, e)
		}
	}
	sort.Strings(rep.Deleted)
	return rep, nil
}

// DisableOrigin turns every configured name off and removes the integration's certificates. The edge must stop
// requiring the certificate first (apps.env), or Cloudflare's connections are refused.
func (c *Client) DisableOrigin(ctx context.Context, s CFSettings) (int, error) {
	certs, err := c.OriginCerts(ctx)
	if err != nil {
		return 0, err
	}
	var ours []string
	for _, oc := range certs {
		if oc.Ours() {
			ours = append(ours, oc.ID)
		}
	}
	for _, h := range s.Hosts {
		oh, err := c.OriginHostStatus(ctx, h)
		if err != nil {
			return 0, err
		}
		if oh.CertID != "" {
			if err := c.SetOriginHosts(ctx, []string{h}, oh.CertID, nil); err != nil {
				return 0, err
			}
		}
	}
	n := 0
	for _, id := range ours {
		if err := c.DeleteOriginCert(ctx, id); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
