-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Lado de escrita do cadastro para o possessio-enroll, o único escritor (S-0006, BK-A30..A34).
-- Roda antes ou depois de gate-read-side.sql: as duas criam a mesma possessio_devices e esta completa as colunas.
-- O registro e a linha de auditoria da mesma mudança entram na mesma transação (PostgresEnrollmentStore).

CREATE TABLE IF NOT EXISTS possessio_devices (
  device_id     text PRIMARY KEY,
  sub           text NOT NULL,
  jkt_current   text NOT NULL,
  jkt_previous  text,
  cert_serial   text,
  x5t_s256      text,
  attestation   text,
  state         text NOT NULL CHECK (state IN ('active', 'suspended', 'revoked', 'pending_attestation')),
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE possessio_devices ADD COLUMN IF NOT EXISTS spki_s256 text;
-- Atestação da chave mTLS depois da matrícula (App Attest no iOS): prazo do estado pending_attestation.
ALTER TABLE possessio_devices ADD COLUMN IF NOT EXISTS attestation_due_at timestamptz;
-- Cadastros criados antes do estado pending_attestation: troca as checagens pelas atuais.
ALTER TABLE possessio_devices DROP CONSTRAINT IF EXISTS possessio_devices_state_check;
ALTER TABLE possessio_devices ADD CONSTRAINT possessio_devices_state_check
  CHECK (state IN ('active', 'suspended', 'revoked', 'pending_attestation'));
CREATE UNIQUE INDEX IF NOT EXISTS possessio_devices_jkt_current ON possessio_devices (jkt_current);
CREATE INDEX IF NOT EXISTS possessio_devices_sub ON possessio_devices (sub) WHERE state = 'active';
-- consulta fria pela chave anterior (R14): sem índice, a visão do gate varre a tabela
CREATE INDEX IF NOT EXISTS possessio_devices_jkt_previous ON possessio_devices (jkt_previous) WHERE jkt_previous IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS possessio_devices_x5t ON possessio_devices (x5t_s256) WHERE x5t_s256 IS NOT NULL;

-- Toda chave de certificado já usada, para sempre (BK-A34).
CREATE TABLE IF NOT EXISTS possessio_used_keys (
  spki_s256  text PRIMARY KEY,
  device_id  text NOT NULL,
  at         timestamptz NOT NULL
);

-- Certificados anteriores por revogar na CA (BK-A14, S5).
CREATE TABLE IF NOT EXISTS possessio_pending_revocations (
  device_id  text NOT NULL REFERENCES possessio_devices (device_id),
  serial     text NOT NULL,
  due_at     timestamptz NOT NULL,
  cause      text NOT NULL CHECK (cause IN ('superseded', 'device_revoked', 'attestation_missing')),
  PRIMARY KEY (device_id, serial)
);
ALTER TABLE possessio_pending_revocations DROP CONSTRAINT IF EXISTS possessio_pending_revocations_cause_check;
ALTER TABLE possessio_pending_revocations ADD CONSTRAINT possessio_pending_revocations_cause_check
  CHECK (cause IN ('superseded', 'device_revoked', 'attestation_missing'));

-- Auditoria só de anexar (BK-A32), encadeada por hash: hash = SHA-256(prev || linha canônica).
CREATE TABLE IF NOT EXISTS possessio_audit (
  id          bigserial PRIMARY KEY,
  at          timestamptz NOT NULL,
  actor       text NOT NULL,
  action      text NOT NULL,
  device_id   text,
  before      text NOT NULL,
  after       text NOT NULL,
  request_id  text,
  prev_hash   text NOT NULL,
  hash        text NOT NULL UNIQUE
);

-- Observações vindas do IdP também caem aqui, com a origem.
CREATE TABLE IF NOT EXISTS possessio_binding_observations (
  id         bigserial PRIMARY KEY,
  at         timestamptz NOT NULL,
  device_id  text,
  sub        text,
  jkt        text,
  x5t_s256   text,
  route_id   text,
  outcome    text NOT NULL
);
ALTER TABLE possessio_binding_observations ADD COLUMN IF NOT EXISTS source text;
CREATE INDEX IF NOT EXISTS possessio_binding_observations_at ON possessio_binding_observations (at);

-- Último cRLNumber publicado por intermediária (BK-A27, ST-193): o possessio-crl reserva o número aqui antes de
-- assinar (enroll.PostgresCRLNumberStore). A chave é o keyIdentifier da intermediária em hex. Sem DELETE para o papel
-- (apagar a linha zeraria o contador) e um gatilho recusa número menor.
CREATE TABLE IF NOT EXISTS possessio_crl_numbers (
  issuer_key  text PRIMARY KEY CHECK (issuer_key ~ '^([0-9a-f]{2}){1,64}$'),
  crl_number  numeric(48, 0) NOT NULL CHECK (crl_number > 0 AND crl_number < power(2::numeric, 159)),
  tbs_sha256  text CHECK (tbs_sha256 ~ '^[0-9a-f]{64}$'),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION possessio_crl_numbers_only_grow() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.issuer_key <> OLD.issuer_key OR NEW.crl_number < OLD.crl_number THEN
    RAISE EXCEPTION 'possessio_crl_numbers: o cRLNumber de % não volta', OLD.issuer_key USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS possessio_crl_numbers_only_grow ON possessio_crl_numbers;
CREATE TRIGGER possessio_crl_numbers_only_grow BEFORE UPDATE ON possessio_crl_numbers
  FOR EACH ROW EXECUTE FUNCTION possessio_crl_numbers_only_grow();

-- Papel da matrícula: escreve o cadastro; na auditoria só anexa.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'possessio_enroll') THEN
    CREATE ROLE possessio_enroll LOGIN;
  END IF;
END $$;
GRANT SELECT, INSERT, UPDATE ON possessio_devices, possessio_used_keys TO possessio_enroll;
GRANT SELECT, INSERT, DELETE ON possessio_pending_revocations TO possessio_enroll;
GRANT SELECT, INSERT ON possessio_audit TO possessio_enroll;
REVOKE UPDATE, DELETE, TRUNCATE ON possessio_audit FROM possessio_enroll;
GRANT INSERT ON possessio_binding_observations TO possessio_enroll;
GRANT USAGE ON SEQUENCE possessio_audit_id_seq, possessio_binding_observations_id_seq TO possessio_enroll;
GRANT SELECT, INSERT, UPDATE ON possessio_crl_numbers TO possessio_enroll;
REVOKE DELETE, TRUNCATE ON possessio_crl_numbers FROM possessio_enroll;
