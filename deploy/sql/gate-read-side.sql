-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Lado de leitura do cadastro para o possessio-gate (S-0006, BK-A30..A33).
-- O possessio-enroll é o único escritor de possessio_devices. O gate só lê a visão
-- possessio_gate_device_keys e só insere em possessio_binding_observations: a regra
-- "o gate não muda o estado de um aparelho" é imposta pelas permissões do banco.
--
-- A tabela possessio_devices abaixo é a forma mínima do BK-A31 para o laboratório;
-- o store PostgreSQL do possessio-enroll deve criá-la (ou expor a mesma visão).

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
CREATE UNIQUE INDEX IF NOT EXISTS possessio_devices_jkt_current ON possessio_devices (jkt_current);
CREATE INDEX IF NOT EXISTS possessio_devices_sub ON possessio_devices (sub) WHERE state = 'active';

-- Uma linha por chave aceita (a atual e, durante a troca, a anterior).
CREATE OR REPLACE VIEW possessio_gate_device_keys AS
  SELECT device_id, sub, jkt_current AS jkt, x5t_s256, state FROM possessio_devices
  UNION ALL
  SELECT device_id, sub, jkt_previous AS jkt, x5t_s256, state FROM possessio_devices WHERE jkt_previous IS NOT NULL;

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

-- Papel do gate: lê a visão, anexa observações, e nada mais.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'possessio_gate') THEN
    CREATE ROLE possessio_gate LOGIN;
  END IF;
END $$;
REVOKE ALL ON possessio_devices FROM possessio_gate;
GRANT SELECT ON possessio_gate_device_keys TO possessio_gate;
GRANT INSERT ON possessio_binding_observations TO possessio_gate;
GRANT USAGE ON SEQUENCE possessio_binding_observations_id_seq TO possessio_gate;
