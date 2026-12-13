// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package enroll é a matrícula de aparelhos e o único escritor do cadastro (S-0025;
// spec/suite/pki.md §2–§3 e spec/suite/enroll.md, BK-A10..A19, BK-A30..A35).
// Recebe o chamador já verificado (token e proof DPoP válidos) e decide: desafio, CSR, atestação, passo a
// mais, emissão, renovação, nova sessão, suspensão e revogação. Toda escrita vai para a auditoria.
//
// Inclui a atestação da chave mTLS depois da matrícula (EnrollPendingAttestation e
// CompleteAttestation). No iOS a App Attest só se vincula à chave mTLS depois do certificado instalado;
// até lá o aparelho fica pending_attestation, não vale no gate, e é revogado se o prazo acabar.
package enroll

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"possessiosec.com/possessio/go/server"
)

// AttestationLevel é o nível com que o aparelho foi matriculado (BK-A10, BK-A31).
type AttestationLevel string

const (
	// Attested: atestação da plataforma verificada.
	Attested AttestationLevel = "attested"
	// Unattested: sem atestação (nível reduzido, ou ainda pendente).
	Unattested AttestationLevel = "unattested"
)

// DeviceState é o estado no cadastro (BK-A31). Só a matrícula muda (BK-A30).
type DeviceState string

const (
	Active    DeviceState = "active"
	Suspended DeviceState = "suspended"
	Revoked   DeviceState = "revoked"
	// PendingAttestation: certificado emitido, esperando a atestação da chave mTLS; inativo no gate.
	PendingAttestation DeviceState = "pending_attestation"
)

// Caller é quem chama, já verificado pela camada HTTP: access token válido e proof DPoP válido para ele
// (BK-A11, BK-I21). StepUp diz se a sessão passou pelo passo a mais (BK-A15).
type Caller struct {
	Subject   string
	JKT       string
	StepUp    bool
	RequestID string
}

// ErrInvalidCaller — sub ou jkt vazios.
var ErrInvalidCaller = errors.New("enroll: sub e jkt não podem ser vazios")

func (c Caller) valid() error {
	if c.Subject == "" || c.JKT == "" {
		return ErrInvalidCaller
	}
	return nil
}

// Challenge é o desafio de uso único (BK-A11): base64url de 32 bytes, ligado ao jkt de quem pediu.
type Challenge struct {
	Value     string
	JKT       string
	ExpiresAt time.Time
}

// AttestationEvidence é a atestação enviada na matrícula: formato e bytes já decodificados do transporte.
type AttestationEvidence struct {
	Format string
	Data   []byte
}

// InstalledKeyEvidence é a atestação da chave mTLS já instalada, como a ponte do SDK a entrega: formato,
// evidência (objeto App Attest, ou cadeia com a folha primeiro) e o keyId do App Attest.
type InstalledKeyEvidence struct {
	Format   string
	Evidence [][]byte
	KeyID    string
}

// InstalledKeyResult é o resultado aceito. AttestedSPKI, quando a plataforma atesta a própria chave
// (Key Attestation do Android), precisa ser o SPKI da chave mTLS do aparelho.
type InstalledKeyResult struct {
	Level        AttestationLevel
	AttestedSPKI []byte
}

// Reason é o motivo tipado de uma recusa. A mensagem nunca leva token, proof, CSR ou certificado.
type Reason string

const (
	ChallengeUnknown      Reason = "CHALLENGE_UNKNOWN"
	ChallengeExpired      Reason = "CHALLENGE_EXPIRED"
	ChallengeKeyMismatch  Reason = "CHALLENGE_KEY_MISMATCH"
	BadCSR                Reason = "BAD_CSR"
	AttestationRequired   Reason = "ATTESTATION_REQUIRED"
	AttestationInvalid    Reason = "ATTESTATION_INVALID"
	StepUpRequired        Reason = "STEP_UP_REQUIRED"
	KeyReused             Reason = "KEY_REUSED"
	JKTAlreadyBound       Reason = "JKT_ALREADY_BOUND"
	CertificateRequired   Reason = "CERTIFICATE_REQUIRED"
	DeviceUnknown         Reason = "DEVICE_UNKNOWN"
	DeviceNotActive       Reason = "DEVICE_NOT_ACTIVE"
	UserMismatch          Reason = "USER_MISMATCH"
	KeyNotRegistered      Reason = "KEY_NOT_REGISTERED"
	CAExpiresTooSoon      Reason = "CA_EXPIRES_TOO_SOON"
	IssuanceFailed        Reason = "ISSUANCE_FAILED"
	AttestationNotPending Reason = "ATTESTATION_NOT_PENDING"
	AttestationExpired    Reason = "ATTESTATION_EXPIRED"
)

// EnrollmentError é a recusa da matrícula.
type EnrollmentError struct {
	Reason Reason
	Cause  error
}

func (e *EnrollmentError) Error() string { return string(e.Reason) }
func (e *EnrollmentError) Unwrap() error { return e.Cause }

func refuse(r Reason) error            { return &EnrollmentError{Reason: r} }
func refuseBy(r Reason, c error) error { return &EnrollmentError{Reason: r, Cause: c} }

var (
	// ErrRegistryUnavailable: o cadastro não respondeu. Quem lê falha fechado (BK-A33, BK-X5).
	ErrRegistryUnavailable = errors.New("enroll: cadastro indisponível")
	// ErrConflict: o registro mudou no meio (concorrência otimista) ou id, chave ou jkt repetidos.
	ErrConflict = errors.New("enroll: registro mudou ou repetido")
)

func unavailable(err error) error {
	if err == nil || errors.Is(err, ErrRegistryUnavailable) || errors.Is(err, ErrConflict) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrRegistryUnavailable, err)
}

// RevocationCause é por que a matrícula revoga um certificado; o emissor traduz para o CRLReason.
type RevocationCause string

const (
	// Superseded: substituído numa renovação, depois da carência (BK-A14).
	Superseded RevocationCause = "superseded"
	// DeviceRevokedCause: o aparelho foi revogado (sequência S5).
	DeviceRevokedCause RevocationCause = "device_revoked"
	// AttestationMissing: o prazo da atestação depois da matrícula acabou sem atestação válida.
	AttestationMissing RevocationCause = "attestation_missing"
)

// PendingRevocation é um certificado a revogar na CA quando DueAt chegar (BK-A14, S5).
type PendingRevocation struct {
	Serial string
	DueAt  time.Time
	Cause  RevocationCause
}

// IssuanceRequest é o que a matrícula pede à CA. Só a chave vem do aparelho; o resto a matrícula decide
// (BK-A12, BK-A13, BK-A34).
type IssuanceRequest struct {
	CSRDER           []byte
	SPKIDER          []byte
	DeviceID         string
	SANURI           string
	NotBefore        time.Time
	NotAfter         time.Time
	AttestationLevel AttestationLevel
}

func (r IssuanceRequest) String() string {
	return fmt.Sprintf("IssuanceRequest[deviceId=%s, sanUri=%s, notBefore=%s, notAfter=%s, level=%s]", r.DeviceID, r.SANURI,
		r.NotBefore.UTC().Format(time.RFC3339), r.NotAfter.UTC().Format(time.RFC3339), r.AttestationLevel)
}

// IssuedCertificate é o certificado emitido: DER, cadeia sem a raiz, série em hexadecimal (como a CA revoga).
type IssuedCertificate struct {
	DER       []byte
	Chain     [][]byte
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
}

// X5tS256 é o x5t#S256 do certificado (RFC 8705), o que o gate vê no handshake.
func (c *IssuedCertificate) X5tS256() string { return server.X5tS256(c.DER) }

func (c *IssuedCertificate) String() string {
	return "IssuedCertificate[serial=" + c.Serial + ", notAfter=" + c.NotAfter.UTC().Format(time.RFC3339) + "]"
}

// CertificateIssuer é a CA de aparelhos vista pela matrícula. PkiCertificateIssuer liga esta porta ao
// go/pki, sempre através do CheckedIssuer (BK-A17, BK-A20).
type CertificateIssuer interface {
	// Issue emite pela intermediária atual.
	Issue(r IssuanceRequest) (*IssuedCertificate, error)
	// Revoke revoga pela série (hexadecimal); idempotente. Entra na próxima CRL (BK-A24).
	Revoke(serial string, cause RevocationCause) error
	// IssuingCANotAfter é o fim da intermediária que emite agora; nenhum certificado passa dele (BK-A13).
	IssuingCANotAfter() (time.Time, error)
}

// AttestationVerifier verifica a atestação enviada na matrícula contra o desafio e o CSR (BK-A10, BK-A18).
type AttestationVerifier interface {
	Verify(e AttestationEvidence, challenge []byte, csr *Pkcs10Request) (AttestationLevel, error)
}

// InstalledKeyAttestationVerifier verifica a atestação da chave mTLS já instalada contra o clientDataHash que a
// matrícula recalcula (BK-B8, BK-B15). PlatformAttestation liga os verificadores de App Attest e Key Attestation
// de go/attest (BK-B16..B19), sem o consumo do desafio, que é da matrícula.
type InstalledKeyAttestationVerifier interface {
	VerifyInstalledKey(e InstalledKeyEvidence, clientDataHash []byte, now time.Time) (InstalledKeyResult, error)
}

// ChallengeStore guarda os desafios (Redis em produção, SET NX com expiração). Take precisa ser atômico:
// dois pedidos com o mesmo desafio, só um leva.
type ChallengeStore interface {
	Put(c Challenge) error
	// Take remove e devolve o desafio; nil se não existe ou já foi usado.
	Take(value string) (*Challenge, error)
}

// DeviceNotifier avisa os outros aparelhos do usuário (BK-A15) e o IdP, que encerra sessões das chaves do
// aparelho revogado (S5, BK-I41). Uma falha aqui não desfaz a escrita.
type DeviceNotifier interface {
	NewDevice(subject, newDeviceID string, otherDeviceIDs []string)
	Revoked(subject, deviceID string, jkts []string)
}

// AuditEntry é uma escrita no cadastro (BK-A32): quem, o quê, antes, depois, id da requisição. Sem tokens,
// proofs, CSRs ou certificados. DeviceID e RequestID vazios valem nulo.
type AuditEntry struct {
	At        time.Time
	Actor     string
	Action    string
	DeviceID  string
	Before    map[string]string
	After     map[string]string
	RequestID string
}

func (e AuditEntry) clone() AuditEntry {
	e.Before, e.After = maps.Clone(e.Before), maps.Clone(e.After)
	if e.Before == nil {
		e.Before = map[string]string{}
	}
	if e.After == nil {
		e.After = map[string]string{}
	}
	return e
}

func (e AuditEntry) String() string {
	return "AuditEntry[" + javaInstant(e.At) + " " + e.Actor + " " + e.Action + " " + e.DeviceID + " " + Canonical(e.Before) + " " +
		Canonical(e.After) + " " + e.RequestID + "]"
}

// AuditLog é o log de auditoria só de anexar, exportado ao SIEM (BK-A32).
type AuditLog interface {
	Append(e AuditEntry) error
}

// Observation é uma observação de vínculo vinda do gate ou do IdP (BK-A30, BK-I22). Só identificadores;
// campos vazios valem ausentes.
type Observation struct {
	At                                                time.Time
	Source                                            string
	DeviceID, Subject, JKT, X5tS256, RouteID, Outcome string
}

// RegisteredDevice é o registro completo do aparelho (BK-A31). PreviousJKT vazio = sem chave anterior;
// AttestationDueAt zero = sem atestação pendente.
type RegisteredDevice struct {
	DeviceID           string
	Subject            string
	CurrentJKT         string
	PreviousJKT        string
	Serial             string
	X5tS256            string
	SPKIS256           string
	AttestationLevel   AttestationLevel
	State              DeviceState
	CreatedAt          time.Time
	UpdatedAt          time.Time
	PendingRevocations []PendingRevocation
	AttestationDueAt   time.Time
}

// JKTs são as chaves DPoP aceitas: a atual e, se houver, a anterior.
func (d RegisteredDevice) JKTs() []string {
	if d.PreviousJKT != "" && d.PreviousJKT != d.CurrentJKT {
		return []string{d.CurrentJKT, d.PreviousJKT}
	}
	return []string{d.CurrentJKT}
}

// DeviceRecord é a visão do validador e do gate. Só active vale; pending_attestation não.
func (d RegisteredDevice) DeviceRecord() *server.DeviceRecord {
	x5t := d.X5tS256
	return &server.DeviceRecord{DeviceID: d.DeviceID, Subject: d.Subject, RegisteredJKTs: d.JKTs(), CertificateX5t: &x5t, Active: d.State == Active}
}

// AuditView são os campos de estado para a auditoria: identificadores e hashes (BK-A32).
func (d RegisteredDevice) AuditView() map[string]string {
	m := map[string]string{"state": string(d.State), "subject": d.Subject, "jkt": d.CurrentJKT, "serial": d.Serial,
		"x5tS256": d.X5tS256, "attestation": string(d.AttestationLevel)}
	if d.PreviousJKT != "" {
		m["previousJkt"] = d.PreviousJKT
	}
	if len(d.PendingRevocations) > 0 {
		var s []string
		for _, p := range d.PendingRevocations {
			s = append(s, p.Serial)
		}
		m["pendingRevocations"] = strings.Join(s, ",")
	}
	if !d.AttestationDueAt.IsZero() {
		m["attestationDueAt"] = javaInstant(d.AttestationDueAt)
	}
	return m
}

// Equal compara todos os campos (a concorrência otimista do cadastro em memória).
func (d RegisteredDevice) Equal(o RegisteredDevice) bool {
	return d.DeviceID == o.DeviceID && d.Subject == o.Subject && d.CurrentJKT == o.CurrentJKT && d.PreviousJKT == o.PreviousJKT &&
		d.Serial == o.Serial && d.X5tS256 == o.X5tS256 && d.SPKIS256 == o.SPKIS256 && d.AttestationLevel == o.AttestationLevel &&
		d.State == o.State && d.CreatedAt.Equal(o.CreatedAt) && d.UpdatedAt.Equal(o.UpdatedAt) && d.AttestationDueAt.Equal(o.AttestationDueAt) &&
		slices.EqualFunc(d.PendingRevocations, o.PendingRevocations, func(a, b PendingRevocation) bool {
			return a.Serial == b.Serial && a.Cause == b.Cause && a.DueAt.Equal(b.DueAt)
		})
}

func (d RegisteredDevice) clone() RegisteredDevice {
	d.PendingRevocations = slices.Clone(d.PendingRevocations)
	return d
}

func (d RegisteredDevice) withState(s DeviceState, at time.Time) RegisteredDevice {
	d = d.clone()
	d.State, d.UpdatedAt = s, at
	return d
}

func (d RegisteredDevice) withJKT(jkt string, at time.Time) RegisteredDevice {
	d = d.clone()
	d.PreviousJKT, d.CurrentJKT, d.UpdatedAt = d.CurrentJKT, jkt, at
	return d
}

func (d RegisteredDevice) withCertificate(serial, x5t, spki string, pending []PendingRevocation, at time.Time) RegisteredDevice {
	d = d.clone()
	d.Serial, d.X5tS256, d.SPKIS256, d.PendingRevocations, d.UpdatedAt = serial, x5t, spki, slices.Clone(pending), at
	return d
}

func (d RegisteredDevice) withPending(pending []PendingRevocation, at time.Time) RegisteredDevice {
	d = d.clone()
	d.PendingRevocations, d.UpdatedAt = slices.Clone(pending), at
	return d
}

// DeviceRegistry é o lado de escrita do cadastro (BK-A30). Só o EnrollmentService recebe esta interface; o
// gate e o IdP recebem um RegistryReader. Falhas de armazenamento voltam como ErrRegistryUnavailable.
type DeviceRegistry interface {
	ByID(deviceID string) (*RegisteredDevice, error)
	// ByJKT procura pelo jkt atual ou anterior.
	ByJKT(jkt string) (*RegisteredDevice, error)
	// ByX5t procura pelo certificado atual.
	ByX5t(x5t string) (*RegisteredDevice, error)
	BySubject(subject string) ([]RegisteredDevice, error)
	// WithPendingRevocations são os aparelhos com certificado por revogar.
	WithPendingRevocations() ([]RegisteredDevice, error)
	// WithPendingAttestation são os aparelhos esperando a atestação depois da matrícula.
	WithPendingAttestation() ([]RegisteredDevice, error)
	// KeyUsed diz se a chave já foi usada por qualquer aparelho, em qualquer época (BK-A34).
	KeyUsed(spkiS256 string) (bool, error)
	// Insert grava um aparelho novo; ErrConflict se id, chave ou jkt já existem.
	Insert(d RegisteredDevice) error
	// Replace troca before por after só se o registro ainda for before; ErrConflict se mudou.
	Replace(before, after RegisteredDevice) error
	// AppendObservation anexa uma observação; nunca muda registro.
	AppendObservation(o Observation) error
}

// Transactions é a unidade de escrita: o registro e a auditoria da mesma mudança entram juntos ou não
// entram (BK-A32). work recebe o cadastro e a auditoria ligados à transação.
type Transactions interface {
	Run(work func(DeviceRegistry, AuditLog) error) error
}

// RegistryReader é o que o gate e o IdP veem do cadastro (BK-A30, BK-A33). Nada aqui muda um aparelho.
// Toda leitura falha com ErrRegistryUnavailable quando o cadastro não responde; nunca devolve vazio por erro.
type RegistryReader interface {
	FindByJKT(jkt string) (*server.DeviceRecord, error)
	FindByDeviceID(deviceID string) (*server.DeviceRecord, error)
	FindByX5t(x5t string) (*server.DeviceRecord, error)
	// HasBoundDevice diz se o usuário tem algum aparelho ativo (anti-downgrade, BK-X3).
	HasBoundDevice(subject string) (bool, error)
	// Observe anexa uma observação. Uma observação incoerente é auditada como recusada.
	Observe(o Observation) error
}

// EnrollmentResult é a resposta de uma matrícula ou renovação. RenewAfter é quando o SDK renova (BK-M5,
// BK-A35); AttestationDueAt é o prazo da atestação, na matrícula pendente.
type EnrollmentResult struct {
	DeviceID         string
	Certificate      *IssuedCertificate
	RenewAfter       time.Time
	AttestationLevel AttestationLevel
	AttestationDueAt time.Time
}
