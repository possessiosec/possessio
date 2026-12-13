-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Papel da manutenção de longo prazo (S-0055, BK-LG10..LG12), usado pelo possessio-ops: apaga observações de
-- vínculo mais velhas que a retenção, em lotes, e lê o tamanho das tabelas. Nada mais: não lê o conteúdo das
-- tabelas do cadastro e nunca apaga nem altera a auditoria encadeada, os aparelhos, as chaves usadas nem os
-- números de CRL. Rodar depois de enroll-write-side.sql (ou gate-read-side.sql), com o papel dono das tabelas.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'possessio_maint') THEN
    CREATE ROLE possessio_maint LOGIN;
  END IF;
END $$;
-- SELECT só da coluna de tempo e da chave: o DELETE em lote precisa achar as linhas velhas, não ler o conteúdo.
GRANT SELECT (id, at) ON possessio_binding_observations TO possessio_maint;
GRANT DELETE ON possessio_binding_observations TO possessio_maint;
REVOKE INSERT, UPDATE, TRUNCATE ON possessio_binding_observations FROM possessio_maint;
REVOKE ALL ON possessio_audit, possessio_devices FROM possessio_maint;
