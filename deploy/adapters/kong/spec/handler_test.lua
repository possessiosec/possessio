-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Testes do plugin sem Kong: PDK, ngx, resty.http e cjson são falsos. Rode com: luajit spec/handler_test.lua
package.path = "./?.lua;" .. package.path

local state
local function reset(opts)
  opts = opts or {}
  state = { cleared = {}, set = {}, exit = nil, sent = nil, logs = {},
            http = opts.http or { status = 200, verdict = {} },
            headers = opts.headers or {}, var = opts.var or {} }
end

-- cjson falso: encode guarda a tabela; decode devolve o veredito do adaptador falso
package.loaded["cjson.safe"] = {
  encode = function(t) state.sent = t; return "<json>" end,
  decode = function(s) if s == "<veredito>" then return state.http.verdict end return nil end,
}
package.loaded["resty.http"] = {
  new = function()
    return {
      set_timeout = function() end,
      request_uri = function(_, url, opts)
        state.url, state.opts = url, opts
        if state.http.err then return nil, state.http.err end
        return { status = state.http.status, body = state.http.body or "<veredito>" }
      end,
    }
  end,
}
_G.ngx = { var = setmetatable({}, { __index = function(_, k) return state.var[k] end }),
           encode_base64 = function(s) return "b64:" .. s end }
_G.kong = {
  log = { err = function(...) table.insert(state.logs, table.concat({ ... })) end },
  request = {
    get_header = function(n) local v = state.headers[n]; return type(v) == "table" and v[1] or v end,
    get_headers = function(max)
      state.max_headers = max
      if state.truncated then return state.headers, "truncated" end
      return state.headers
    end,
    get_method = function() return "POST" end,
    get_path_with_query = function() return "/v1/accounts?page=2" end,
    get_host = function() return "api.example.com" end,
    get_raw_body = function() return '{"a":1}' end,
  },
  service = { request = {
    clear_header = function(n) table.insert(state.cleared, n) end,
    set_header = function(n, v) state.set[n] = v end,
  } },
  response = { exit = function(status, body, headers) state.exit = { status = status, body = body, headers = headers } end },
}

local P = require "kong.plugins.possessio.handler"
local conf = { adapter_url = "https://gate:9001/v1/check", timeout_ms = 250, ssl_verify = true,
               forward_client_cert = true, send_body = false, max_body_bytes = 65536 }

local failures = 0
local function check(name, ok)
  if not ok then failures = failures + 1; print("FALHOU: " .. name) else print("ok: " .. name) end
end

-- 1. permissão: remove o forjado antes de escrever a asserção do gate
reset({ headers = { authorization = "DPoP t", ["possessio-context"] = "forjado", ["x-forwarded-client-cert"] = "Hash=00" },
        http = { status = 200, verdict = { decision = "allow", status = 200, mode = "enforce",
          upstream = { set = { ["possessio-context"] = "eyJ.ok" }, remove = { "possessio-context", "x-possessio-user", "x-forwarded-client-cert" } } } } })
P:access(conf)
check("permissão sem exit", state.exit == nil)
check("asserção do gate escrita", state.set["possessio-context"] == "eyJ.ok")
check("forjados limpos", #state.cleared == 3 and state.cleared[1] == "possessio-context")
check("pedido com tls vazio: XFCC do cliente não vale", type(state.sent.tls) == "table" and state.sent.tls.clientCertificate == nil)
check("cabeçalhos como listas", state.sent.headers.authorization[1] == "DPoP t")
check("método, caminho e autoridade", state.sent.method == "POST" and state.sent.path == "/v1/accounts?page=2" and state.sent.authority == "api.example.com")
check("sem corpo por padrão", state.sent.body == nil)
check("POST no adaptador", state.url == conf.adapter_url and state.opts.method == "POST" and state.opts.ssl_verify == true)

-- 2. certificado verificado pelo Kong vai em tls; não verificado, não
reset({ var = { ssl_client_escaped_cert = "-----BEGIN%20CERT", ssl_client_verify = "SUCCESS" },
        http = { status = 200, verdict = { decision = "deny", status = 401, response = { headers = {} } } } })
P:access(conf)
check("certificado verificado repassado", state.sent.tls.clientCertificate == "-----BEGIN%20CERT")
reset({ var = { ssl_client_escaped_cert = "-----BEGIN%20CERT", ssl_client_verify = "FAILED:x" },
        http = { status = 200, verdict = { decision = "deny", status = 401, response = { headers = {} } } } })
P:access(conf)
check("certificado não verificado não repassado", state.sent.tls.clientCertificate == nil)

-- 3. não decide: cada recusa sai exatamente como o gate mandou
for _, v in ipairs({
  { decision = "deny", status = 401, reason = "proof.MISSING", response = { headers = { ["www-authenticate"] = "DPoP" }, body = '{"error":"invalid_token"}' } },
  { decision = "challenge", status = 401, response = { headers = { ["secure-session-challenge"] = '"c"' } } },
  { decision = "deny", status = 403, response = { headers = {}, body = '{"error":"forbidden"}' } },
  { decision = "deny", status = 503, response = { headers = { ["retry-after"] = "5" }, body = '{"error":"temporarily_unavailable"}' } },
  { decision = "deny", status = 404, response = { headers = {}, body = cjson_null } },
}) do
  reset({ http = { status = 200, verdict = v } })
  P:access(conf)
  local ok = state.exit and state.exit.status == v.status and next(state.set) == nil
  for k, x in pairs(v.response.headers) do ok = ok and state.exit.headers[k] == x end
  ok = ok and state.exit.body == v.response.body
  check("recusa repassada " .. v.decision .. " " .. v.status, ok)
end
reset({ http = { status = 200, verdict = { decision = "monitor-allow", status = 200, mode = "monitor", reason = "unavailable.REPLAY",
        upstream = { set = { ["possessio-context"] = "eyJ.mon" }, remove = {} } } } })
P:access(conf)
check("monitor-allow do gate repassa (modo é do gate)", state.exit == nil and state.set["possessio-context"] == "eyJ.mon")

-- 4. falha até o gate: 503, nunca permissão
for name, h in pairs({ conexao = { err = "connection refused" }, status500 = { status = 500 }, status400 = { status = 400 },
                       ilegivel = { status = 200, body = "lixo" }, semcampos = { status = 200, verdict = { decision = "allow" } } }) do
  reset({ http = h })
  P:access(conf)
  check("falha fechada: " .. name, state.exit and state.exit.status == 503 and next(state.set) == nil
    and state.exit.headers["retry-after"] == "5")
end

-- 5. corpo só com send_body e dentro do limite
reset({ http = { status = 200, verdict = { decision = "deny", status = 401, response = {} } } })
P:access({ adapter_url = "u", timeout_ms = 1, ssl_verify = true, forward_client_cert = false, send_body = true, max_body_bytes = 10 })
check("corpo em base64", state.sent.body == 'b64:{"a":1}')
reset({ http = { status = 200, verdict = { decision = "deny", status = 401, response = {} } } })
P:access({ adapter_url = "u", timeout_ms = 1, ssl_verify = true, forward_client_cert = false, send_body = true, max_body_bytes = 3 })
check("corpo acima do limite não vai", state.sent.body == nil)

-- 6. mais cabeçalhos do que o plugin lê: recusa sem chamar o gate, nunca um pedido pela metade
reset({ http = { status = 200, verdict = { decision = "allow", status = 200, upstream = { set = { ["possessio-context"] = "eyJ" }, remove = {} } } } })
state.truncated = true
P:access(conf)
check("cabeçalhos truncados: recusa 431 sem consulta ao gate", state.exit and state.exit.status == 431 and state.url == nil
  and next(state.set) == nil)
reset({ http = { status = 200, verdict = { decision = "deny", status = 401, response = {} } } })
P:access(conf)
check("teto de cabeçalhos pedido ao PDK", state.max_headers == 1000 and state.url ~= nil)

if failures > 0 then print(failures .. " falha(s)"); os.exit(1) end
print("todos os testes do plugin passaram")
