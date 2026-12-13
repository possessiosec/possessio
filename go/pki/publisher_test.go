// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki_test

import (
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
)

// BK-A27 (o cRLNumber de cada intermediária só cresce), BK-A28 (regressão detectada), ST-193.

func fileStore(t *testing.T) (*pki.FileCRLNumberStore, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "crl-numbers.json")
	return pki.NewFileCRLNumberStore(p), p
}

func number(t *testing.T, crl []byte) int64 {
	t.Helper()
	return parseCRL(t, crl).Number.Int64()
}

func TestPublisherStartsAtOneAndOnlyGrows(t *testing.T) { // BK-A27
	st, _ := fileStore(t)
	p := pki.NewCRLPublisher(st)
	sg := hier.Current.Signer()
	n, err := p.Next(sg.Certificate())
	if err != nil || n.Int64() != 1 {
		t.Fatalf("Next sem histórico = %v, %v; quer 1", n, err)
	}
	for want := int64(1); want <= 3; want++ {
		crl, got, err := p.Publish(sg, now, now.Add(time.Hour), []pki.RevokedEntry{entry(0x10, pki.KeyCompromise)})
		if err != nil {
			t.Fatal(err)
		}
		if got.Int64() != want || number(t, crl) != want {
			t.Fatalf("Publish nº %d, CRL nº %d; quer %d", got, number(t, crl), want)
		}
	}
	if n, _ := p.Next(sg.Certificate()); n.Int64() != 4 {
		t.Fatalf("Next = %v; quer 4", n)
	}
}

func TestPublisherRefusesLowerOrEqualNumber(t *testing.T) { // BK-A27, ST-193
	st, _ := fileStore(t)
	p := pki.NewCRLPublisher(st)
	sg := hier.Current.Signer()
	if _, err := p.PublishNumber(sg, big.NewInt(7), now, now.Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int64{5, 7, 1} {
		b, err := p.PublishNumber(sg, big.NewInt(n), now.Add(time.Minute), now.Add(time.Hour), nil)
		if !errors.Is(err, pki.ErrCRLNumberRegression) || b != nil {
			t.Fatalf("nº %d depois do 7: %v, %d bytes; quer ErrCRLNumberRegression e nada", n, err, len(b))
		}
	}
	if err := p.Accept(sg.Certificate(), big.NewInt(7)); !errors.Is(err, pki.ErrCRLNumberRegression) {
		t.Fatalf("Accept(7) depois do 7: %v", err)
	}
	if b, err := p.PublishNumber(sg, big.NewInt(8), now.Add(time.Minute), now.Add(time.Hour), nil); err != nil || number(t, b) != 8 {
		t.Fatalf("nº 8: %v", err)
	}
	if _, _, err := p.Publish(sg, now.Add(2*time.Minute), now.Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if r, _ := p.Last(sg.Certificate()); r.Number.Int64() != 9 {
		t.Fatalf("último = %v; quer 9", r.Number)
	}
}

func TestPublisherRefusesNonPositiveAndOversizedNumbers(t *testing.T) {
	st, _ := fileStore(t)
	p := pki.NewCRLPublisher(st)
	huge := new(big.Int).Lsh(big.NewInt(1), 159) // 21 octetos em DER: acima do limite do RFC 5280 §5.2.3
	for _, n := range []*big.Int{nil, big.NewInt(0), big.NewInt(-3), huge} {
		if err := p.Accept(hier.Current.Certificate, n); !errors.Is(err, pki.ErrInvalidCRL) {
			t.Fatalf("Accept(%v) = %v; quer ErrInvalidCRL", n, err)
		}
	}
}

// signer que olha o armazenamento no momento da assinatura.
type peekSigner struct {
	pki.CaSigner
	st   pki.CRLNumberStore
	seen *big.Int
	fail bool
}

func (s *peekSigner) Sign(data []byte) ([]byte, error) {
	k, _ := pki.IssuerKey(s.Certificate())
	if r, err := s.st.Load(k); err == nil && r != nil {
		s.seen = r.Number
	}
	if s.fail {
		return nil, errors.New("kms fora")
	}
	return s.CaSigner.Sign(data)
}

func TestPublisherReservesTheNumberBeforeSigning(t *testing.T) { // BK-A27
	st, _ := fileStore(t)
	p := pki.NewCRLPublisher(st)
	sg := &peekSigner{CaSigner: hier.Current.Signer(), st: st}
	if _, n, err := p.Publish(sg, now, now.Add(time.Hour), nil); err != nil || sg.seen == nil || sg.seen.Cmp(n) != 0 {
		t.Fatalf("na assinatura o armazenamento tinha %v; quer o nº reservado %v (%v)", sg.seen, n, err)
	}
	// assinatura falhou: o número fica queimado, o próximo não o repete
	sg.fail = true
	if _, _, err := p.Publish(sg, now.Add(time.Minute), now.Add(time.Hour), nil); !errors.Is(err, pki.ErrCRLSignature) {
		t.Fatalf("KMS fora: %v", err)
	}
	sg.fail = false
	if _, n, err := p.Publish(sg, now.Add(2*time.Minute), now.Add(time.Hour), nil); err != nil || n.Int64() != 3 {
		t.Fatalf("depois da falha: nº %v, %v; quer 3", n, err)
	}
}

func TestEachIntermediateHasItsOwnCounter(t *testing.T) { // BK-A27: cada intermediária em sobreposição tem a sua CRL
	st, _ := fileStore(t)
	p := pki.NewCRLPublisher(st)
	if _, err := p.PublishNumber(hier.Current.Signer(), big.NewInt(40), now, now.Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if _, n, err := p.Publish(hier.Next.Signer(), now, now.Add(time.Hour), nil); err != nil || n.Int64() != 1 {
		t.Fatalf("outra intermediária: nº %v, %v; quer 1", n, err)
	}
}

func TestConcurrentPublishersNeverRepeatANumber(t *testing.T) { // dois publicadores no mesmo arquivo
	_, path := fileStore(t)
	pubs := []*pki.CRLPublisher{pki.NewCRLPublisher(pki.NewFileCRLNumberStore(path)), pki.NewCRLPublisher(pki.NewFileCRLNumberStore(path))}
	const each = 12
	var (
		mu   sync.Mutex
		seen = map[int64]int{}
		wg   sync.WaitGroup
		errs []error
	)
	for i := 0; i < 2*each; i++ {
		wg.Add(1)
		go func(p *pki.CRLPublisher) {
			defer wg.Done()
			_, n, err := p.Publish(hier.Current.Signer(), now, now.Add(time.Hour), nil)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			seen[n.Int64()]++
		}(pubs[i%2])
	}
	wg.Wait()
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for n := int64(1); n <= 2*each; n++ {
		if seen[n] != 1 {
			t.Fatalf("nº %d saiu %d vezes: %v", n, seen[n], seen)
		}
	}
}

func TestFileStorePersistsAtomicallyWith0600(t *testing.T) {
	st, path := fileStore(t)
	p := pki.NewCRLPublisher(st)
	if _, err := p.PublishNumber(hier.Current.Signer(), big.NewInt(7), now, now.Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("modo %v, %v; quer 0600", fi.Mode().Perm(), err)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".crl-numbers-*"))
	if len(left) > 0 {
		t.Fatalf("temporários sobraram: %v", left)
	}
	again := pki.NewCRLPublisher(pki.NewFileCRLNumberStore(path)) // reabrir = reiniciar o processo
	if _, err := again.PublishNumber(hier.Current.Signer(), big.NewInt(6), now, now.Add(time.Hour), nil); !errors.Is(err, pki.ErrCRLNumberRegression) {
		t.Fatalf("depois de reabrir, nº 6: %v", err)
	}
	if n, _ := again.Next(hier.Current.Certificate); n.Int64() != 8 {
		t.Fatalf("Next depois de reabrir = %v", n)
	}
}

func TestFileStoreRefusesLooseOrTamperedState(t *testing.T) {
	key, _ := pki.IssuerKey(hier.Current.Certificate)
	good := `{"version":1,"issuers":{"` + key + `":{"number":"7"}}}`
	cases := map[string]string{
		"campo a mais":        `{"version":1,"issuers":{},"x":1}`,
		"membro duplicado":    `{"version":1,"version":1,"issuers":{}}`,
		"versão desconhecida": `{"version":2,"issuers":{}}`,
		"número com zero":     strings.Replace(good, `"7"`, `"07"`, 1),
		"número negativo":     strings.Replace(good, `"7"`, `"-7"`, 1),
		"número zero":         strings.Replace(good, `"7"`, `"0"`, 1),
		"número em JSON":      strings.Replace(good, `"7"`, `7`, 1),
		"chave não hex":       strings.Replace(good, key, "XYZ", 1),
		"chave maiúscula":     strings.Replace(good, key, strings.ToUpper(key), 1),
		"resumo curto":        strings.Replace(good, `"7"}`, `"7","tbs_sha256":"abcd"}`, 1),
		"lixo depois":         good + "x",
		"vazio":               ``,
	}
	for name, body := range cases {
		st, path := fileStore(t)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Load(key); !errors.Is(err, pki.ErrCRLNumberStore) {
			t.Errorf("%s: Load = %v; quer ErrCRLNumberStore", name, err)
		}
	}
	st, path := fileStore(t)
	// O arquivo nasce 0600 e o teste afrouxa a permissão no próprio descritor: o que se prova é a recusa do
	// Load diante de um estado legível por outros.
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(good); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load(key); !errors.Is(err, pki.ErrCRLNumberStore) {
		t.Errorf("arquivo legível por outros: %v; quer ErrCRLNumberStore", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := st.Load(key); err != nil || r.Number.Int64() != 7 {
		t.Fatalf("estado bom: %v, %v", r, err)
	}
	// publicador nunca segue com estado ilegível (falha fechado)
	_ = os.WriteFile(path, []byte("{"), 0o600)
	if _, _, err := pki.NewCRLPublisher(st).Publish(hier.Current.Signer(), now, now.Add(time.Hour), nil); !errors.Is(err, pki.ErrCRLNumberStore) {
		t.Fatalf("Publish com estado ilegível: %v", err)
	}
}

func TestStoreCompareAndSetLosesOnStaleExpectation(t *testing.T) {
	for name, st := range map[string]pki.CRLNumberStore{"arquivo": func() pki.CRLNumberStore { s, _ := fileStore(t); return s }(), "memória": pki.NewMemoryCRLNumberStore()} {
		k := "0a0b"
		if err := st.CompareAndSet(k, nil, pki.CRLRecord{Number: big.NewInt(3)}); err != nil {
			t.Fatal(name, err)
		}
		if err := st.CompareAndSet(k, nil, pki.CRLRecord{Number: big.NewInt(4)}); !errors.Is(err, pki.ErrCRLNumberConflict) {
			t.Fatalf("%s: CAS com ausência esperada sobre nº 3: %v", name, err)
		}
		if err := st.CompareAndSet(k, big.NewInt(2), pki.CRLRecord{Number: big.NewInt(4)}); !errors.Is(err, pki.ErrCRLNumberConflict) {
			t.Fatalf("%s: CAS com nº 2 esperado sobre nº 3: %v", name, err)
		}
		if err := st.CompareAndSet(k, big.NewInt(3), pki.CRLRecord{Number: big.NewInt(2)}); !errors.Is(err, pki.ErrCRLNumberRegression) {
			t.Fatalf("%s: CAS para trás: %v", name, err)
		}
		if err := st.CompareAndSet(k, big.NewInt(3), pki.CRLRecord{Number: big.NewInt(4)}); err != nil {
			t.Fatal(name, err)
		}
	}
}

// ---- detecção (BK-A28) ----

func seen(t *testing.T, crl []byte) *pki.CRLRecord {
	t.Helper()
	_, r, err := pki.CRLSeen(crl)
	if err != nil {
		t.Fatal(err)
	}
	return &r
}

func build(t *testing.T, ca pkitest.Ca, n int64, this time.Time, e ...pki.RevokedEntry) []byte {
	t.Helper()
	b, err := pki.BuildCRL(ca.Signer(), big.NewInt(n), this, this.Add(12*time.Hour), e)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInspectCRLAgainstFlagsRegressionAndRepeatedNumber(t *testing.T) { // BK-A28, ST-193
	trusted := []*x509.Certificate{hier.Current.Certificate, hier.Next.Certificate}
	at := now.Add(10 * time.Minute)
	seven := build(t, hier.Current, 7, now, entry(0x10, pki.KeyCompromise))
	prev := seen(t, seven)

	if got := codes(pki.InspectCRLAgainst(seven, trusted, at, nil)); got != codes(pki.InspectCRL(seven, trusted, at)) {
		t.Fatalf("sem anterior, igual ao InspectCRL: %s", got)
	}
	if fs := pki.InspectCRLAgainst(seven, trusted, at, prev); !pki.Passes(fs) {
		t.Fatalf("a mesma CRL de novo (o edge rebaixou): %s", codes(fs))
	}
	five := build(t, hier.Current, 5, now.Add(time.Minute)) // sem a série revogada
	if got := codes(pki.InspectCRLAgainst(five, trusted, at, prev)); got != "CRL_NUMBER_REGRESSION" {
		t.Fatalf("nº 5 depois do 7: %s", got)
	}
	sevenAgain := build(t, hier.Current, 7, now.Add(2*time.Minute))
	if got := codes(pki.InspectCRLAgainst(sevenAgain, trusted, at, prev)); got != "CRL_NUMBER_REPEATED" {
		t.Fatalf("nº 7 com outro conteúdo: %s", got)
	}
	unknown := &pki.CRLRecord{Number: big.NewInt(7)} // anterior sem resumo: igual não dá para julgar
	if fs := pki.InspectCRLAgainst(sevenAgain, trusted, at, unknown); !pki.Passes(fs) {
		t.Fatalf("igual sem resumo anterior: %s", codes(fs))
	}
	eight := build(t, hier.Current, 8, now.Add(3*time.Minute))
	if fs := pki.InspectCRLAgainst(eight, trusted, at, prev); !pki.Passes(fs) {
		t.Fatalf("nº 8: %s", codes(fs))
	}
}

func codes(fs []pki.Finding) string {
	var c []string
	for _, f := range fs {
		c = append(c, f.Code)
	}
	return strings.Join(c, ",")
}

func TestMonitorAlarmsWhenTheNumberGoesBack(t *testing.T) { // BK-A28: monitor da borda com estado próprio
	trusted := []*x509.Certificate{hier.Current.Certificate, hier.Next.Certificate}
	st := pki.NewMemoryCRLNumberStore()
	m := pki.NewCRLMonitor(st)
	at := now.Add(10 * time.Minute)
	obs := func(crl []byte) string {
		t.Helper()
		fs, err := m.Observe(crl, trusted, at)
		if err != nil {
			t.Fatal(err)
		}
		return codes(fs)
	}
	if got := obs(build(t, hier.Current, 7, now, entry(0x10, pki.KeyCompromise))); got != "" {
		t.Fatalf("nº 7: %s", got)
	}
	if got := obs(build(t, hier.Current, 5, now)); got != "CRL_NUMBER_REGRESSION" {
		t.Fatalf("nº 5 depois do 7: %s", got)
	}
	if got := obs(build(t, hier.Current, 7, now.Add(time.Minute))); got != "CRL_NUMBER_REPEATED" {
		t.Fatalf("nº 7 com outro conteúdo: %s", got)
	}
	// uma CRL forjada (mesmo nome, outra chave) com número alto não mexe no estado
	forged := pkitest.Intermediate(hier.Root, hier.Current.Certificate.Subject.CommonName, now, 48*time.Hour)
	forged.Certificate.SubjectKeyId = hier.Current.Certificate.SubjectKeyId // o AKI da CRL forjada aponta para a confiada
	if got := obs(build(t, forged, 1000, now)); !strings.Contains(got, "BAD_SIGNATURE") {
		t.Fatalf("forjada: %s", got)
	}
	key, _ := pki.IssuerKey(hier.Current.Certificate)
	if r, _ := st.Load(key); r == nil || r.Number.Int64() != 7 {
		t.Fatalf("estado depois da forjada: %v; quer 7", r)
	}
	if got := obs(build(t, hier.Current, 8, now.Add(2*time.Minute))); got != "" {
		t.Fatalf("nº 8: %s", got)
	}
	if got := obs(build(t, hier.Next, 1, now)); got != "" { // a outra intermediária começa do zero
		t.Fatalf("outra intermediária nº 1: %s", got)
	}
}
