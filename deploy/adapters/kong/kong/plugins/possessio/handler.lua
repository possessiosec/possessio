-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Plugin Kong do Possessio (S-0023, BK-E30): invólucro fino que chama POST /v1/check do adaptador e aplica o
-- veredito. Não decide nada: repassa ou responde exatamente o que o gate devolveu. Qualquer falha até o gate
-- (conexão, tempo, status diferente de 200, JSON ilegível) é recusa 503, nunca permissão (BK-X21, BK-E32).
--
-- A identidade do certificado vai no campo "tls" do pedido, escrita pelo próprio Kong; com "tls" presente o
-- adaptador descarta qualquer XFCC ou cabeçalho de certificado que o cliente tenha mandado. Possessio-Context,
-- X-Possessio-* e Possessio-* do cliente são descartados pelo adaptador e removidos aqui, antes do backend.
local http = require "resty.http"
local cjson = require "cjson.safe"

-- prioridade: depois dos plugins de autenticação do Kong (jwt 1450, key-auth 1250), antes de acl (950) e rate limiting (910)
local Possessio = { PRIORITY = 1100, VERSION = "0.1.0" }

local UNAVAILABLE = '{"error":"temporarily_unavailable","reason":"unavailable.GATE"}'

local function unavailable(why)
  kong.log.err("possessio: gate não respondeu, recusando com 503: ", why)
  return kong.response.exit(503, UNAVAILABLE, { ["content-type"] = "application/json", ["retry-after"] = "5" })
end

-- cabeçalhos como listas, nomes em minúsculas (o Kong já entrega em minúsculas)
local function header_lists(h)
  local out = {}
  for k, v in pairs(h) do
    out[string.lower(k)] = type(v) == "table" and v or { v }
  end
  return out
end

-- teto de cabeçalhos lidos do pedido (o máximo que o PDK aceita)
local MAX_HEADERS = 1000

-- Monta o JSON do /v1/check. Exportado para os testes. Com mais cabeçalhos do que o teto, o PDK devolve só os
-- primeiros e avisa "truncated": o gate decidiria sobre um pedido diferente do que o backend recebe, então o
-- segundo retorno diz que o pedido não pode ser conferido.
function Possessio.build(conf)
  local all, herr = kong.request.get_headers(MAX_HEADERS)
  if herr == "truncated" or type(all) ~= "table" then
    return nil, "cabeçalhos demais"
  end
  local req = {
    requestId = kong.request.get_header("x-request-id") or ngx.var.request_id,
    method = kong.request.get_method(),
    path = kong.request.get_path_with_query(),
    authority = kong.request.get_host(),
    headers = header_lists(all),
    tls = {},
  }
  if conf.forward_client_cert then
    local cert = ngx.var.ssl_client_escaped_cert
    -- só certificado que o próprio Kong verificou contra a CA (ssl_verify_client optional + CRL)
    if cert and cert ~= "" and ngx.var.ssl_client_verify == "SUCCESS" then
      req.tls.clientCertificate = cert
    end
  end
  if conf.send_body then
    local body = kong.request.get_raw_body()
    if body and #body > 0 and #body <= conf.max_body_bytes then
      req.body = ngx.encode_base64(body)
    end
  end
  return req
end

-- Aplica o veredito. Exportado para os testes.
function Possessio.apply(v)
  if type(v) ~= "table" or type(v.decision) ~= "string" or type(v.status) ~= "number" then
    return unavailable("resposta ilegível")
  end
  if v.decision == "allow" or v.decision == "monitor-allow" then
    local up = type(v.upstream) == "table" and v.upstream or {}
    -- remover antes de escrever: a asserção do gate fica, a forjada sai
    for _, name in ipairs(type(up.remove) == "table" and up.remove or {}) do
      kong.service.request.clear_header(name)
    end
    for name, value in pairs(type(up.set) == "table" and up.set or {}) do
      kong.service.request.set_header(name, value)
    end
    return
  end
  local resp = type(v.response) == "table" and v.response or {}
  local headers = {}
  for name, value in pairs(type(resp.headers) == "table" and resp.headers or {}) do
    headers[name] = value
  end
  local body = resp.body
  if type(body) == "string" and body ~= "" then
    headers["content-type"] = "application/json"
  else
    body = nil
  end
  return kong.response.exit(v.status, body, headers)
end

function Possessio:access(conf)
  local req, why = Possessio.build(conf)
  if not req then
    -- pedido que o gate não viu inteiro nunca passa: recusa do próprio plugin, sem chamar o gate
    kong.log.err("possessio: pedido recusado sem consulta ao gate: ", why)
    return kong.response.exit(431, '{"error":"invalid_request","reason":"request.TOO_MANY_HEADERS"}',
      { ["content-type"] = "application/json" })
  end
  local payload, err = cjson.encode(req)
  if not payload then
    return unavailable(err)
  end
  local httpc = http.new()
  httpc:set_timeout(conf.timeout_ms)
  local opts = { method = "POST", body = payload, ssl_verify = conf.ssl_verify,
                 headers = { ["content-type"] = "application/json" } }
  if conf.client_cert_path and conf.client_key_path then
    local ssl = require "ngx.ssl"
    local function read(p)
      local f = io.open(p, "rb")
      if not f then return nil end
      local s = f:read("*a")
      f:close()
      return s
    end
    local c, k = read(conf.client_cert_path), read(conf.client_key_path)
    if not c or not k then
      return unavailable("certificado de salto ilegível")
    end
    opts.ssl_client_cert = ssl.parse_pem_cert(c)
    opts.ssl_client_priv_key = ssl.parse_pem_priv_key(k)
  end
  local res, rerr = httpc:request_uri(conf.adapter_url, opts)
  if not res then
    return unavailable(rerr)
  end
  if res.status ~= 200 then
    return unavailable("status " .. tostring(res.status))
  end
  local verdict = cjson.decode(res.body)
  return Possessio.apply(verdict)
end

return Possessio
