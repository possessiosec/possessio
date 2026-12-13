-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Configuração do plugin possessio (S-0023). Só o endereço do adaptador e o transporte até ele: nenhuma
-- opção muda o veredito, e não existe "falhar aberto".
local typedefs = require "kong.db.schema.typedefs"

return {
  name = "possessio",
  fields = {
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
          -- POST /v1/check do possessio-gate (listener de decisão, mTLS)
          { adapter_url = typedefs.url { required = true } },
          { timeout_ms = { type = "integer", default = 250, between = { 10, 5000 } } },
          -- certificado de salto do Kong até o gate (BK-X20): o SAN URI é o id em callers[] do gate
          { client_cert_path = { type = "string", required = false } },
          { client_key_path = { type = "string", required = false } },
          { ssl_verify = { type = "boolean", default = true } },
          -- repassar o certificado do cliente que o Kong validou ($ssl_client_escaped_cert), quando houver
          { forward_client_cert = { type = "boolean", default = true } },
          -- mandar o corpo ao gate (só se o possessio-guard precisar vê-lo)
          { send_body = { type = "boolean", default = false } },
          { max_body_bytes = { type = "integer", default = 65536, between = { 0, 1048576 } } },
        },
      },
    },
  },
}
