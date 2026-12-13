-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Só laboratório: inclui o SQL do aparelho de teste que possessio-bench setup gravou (0600) e o serviço bench-files
-- entregou ao PostgreSQL no volume bench-pg, com dono postgres e modo 0400 (deploy/lab/bench/compose.yaml).
\i /possessio-bench/20-bench-device.sql
