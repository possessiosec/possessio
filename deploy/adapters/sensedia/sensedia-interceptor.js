// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
//
// EXEMPLO de interceptor customizado (JavaScript, fluxo de requisição) para o Sensedia API Platform, que chama o
// callout do Possessio. Cole antes deste trecho o conteúdo de possessio-callout.js. Os nomes do objeto $call e
// do cliente $http seguem a documentação pública de interceptores customizados; confira contra a versão do seu
// ambiente (ver docs/adapters/sensedia.pt-BR.md, "o que validar"). Todo acesso à plataforma está nas funções
// abaixo: a lógica fica em possessio-callout.js, testada fora do Sensedia.
//
// Variáveis de ambiente esperadas no ambiente da API:
//   POSSESSIO_CHECK_URL   https://gate.internal.example.com:9001/v1/check (mTLS do gateway até o gate)
//   POSSESSIO_TIMEOUT_MS  250
// O certificado do cliente vem do mTLS que o Sensedia terminou; se o seu ambiente expõe só o hash, mande
// clientCertSha256. Nunca leia o certificado de um cabeçalho enviado pelo cliente.

(function () {
  var req = $call.request;
  var headers = {};
  var names = req.getAllHeaders(); // Map<String, String>
  var it = names.keySet().iterator();
  while (it.hasNext()) {
    var n = it.next();
    headers[n] = String(names.get(n));
  }
  var payload = possessioBuildCheck({
    requestId: req.getHeader("x-request-id"),
    method: req.getMethod(),
    path: req.getRequestedUrl().getPath() + (req.getQueryString() ? "?" + req.getQueryString() : ""),
    host: req.getHeader("host"),
    headers: headers,
    clientCertificate: $call.contextVariables.get("clientCertificatePem") || null,
    clientCertSha256: $call.contextVariables.get("clientCertificateSha256") || null
  });

  var result;
  try {
    var resp = $http.post($call.environmentVariables.get("POSSESSIO_CHECK_URL"),
                          { "content-type": "application/json" }, payload,
                          { timeout: Number($call.environmentVariables.get("POSSESSIO_TIMEOUT_MS") || 250) });
    result = possessioApplyVerdict(resp.getStatus(), String(resp.getBody()));
  } catch (e) {
    result = POSSESSIO_UNAVAILABLE; // falha até o gate = recusa, nunca permissão
  }

  if (result.action === "forward") {
    for (var i = 0; i < result.remove.length; i++) req.removeHeader(result.remove[i]);
    for (var k in result.set) req.setHeader(k, result.set[k]);
    return;
  }
  $call.decision.setAccept(false);
  $call.response = new com.sensedia.interceptor.externaljar.dto.ApiResponse();
  $call.response.setStatus(result.status);
  for (var h in result.headers) $call.response.addHeader(h, result.headers[h]);
  if (result.body !== null) $call.response.getBody().setString(result.body, "utf-8");
  $call.stopFlow = true;
})();
