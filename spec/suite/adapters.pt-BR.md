# Adaptadores de gateway e o terminador TLS da borda

[English](adapters.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-29. Decisões: [S-0001](adr/S-0001-decision-service-thin-adapters.pt-BR.md), [S-0010](adr/S-0010-envoy-reference-proxy.pt-BR.md), [S-0023](adr/S-0023-gateway-adapters.pt-BR.md). Regras: [edge.md](edge.pt-BR.md) `BK-E3x`, [cli.md](cli.pt-BR.md) `BK-L46..L49`.

## 1. O que é um adaptador

O gate decide; o adaptador traduz. O adaptador lê a requisição do jeito que o gateway dele a vê, entrega ao gate um `CheckRequest` e aplica o `Decision` que o gate devolve: repassar com os cabeçalhos a remover e a escrever, ou responder com o status, os cabeçalhos e o corpo do gate. Não tem lista de rotas, nem modos, nem leitura de token ou de prova, nem caminho de exceção que permita.

```
cliente ──TLS/mTLS──> borda (Envoy | nginx | Kong | Sensedia | F5 XC + Envoy)
                         │  terminador: verifica o certificado do aparelho (CA + CRL), descarta identidade
                         │  forjada, escreve ele mesmo o XFCC ou o cabeçalho de certificado
                         ├──mTLS──> adaptador (go/adapter) ──> gate.Check (decisão)
                         │             traduz na ida, traduz na volta; nunca decide
                         └──> backend, com o Possessio-Context do gate e nada forjado
```

| Gateway | Adaptador (onde a chamada chega) | Lado do gateway | Identidade do certificado |
|---|---|---|---|
| Envoy (referência) | `ext_authz` v3 gRPC, `go/adapter/envoy` | `possessio edge render --target envoy` | XFCC com `SANITIZE_SET` (ou `FORWARD_ONLY` atrás de balanceador autenticado) |
| Envoy `http_service` | `/v1/authz/<caminho>`, `go/adapter/httpapi` | `--target envoy --ext-authz http` | idem |
| nginx | `/v1/auth-request`, `go/adapter/httpapi` | `--target nginx` (trecho para `http {}`) | `$ssl_client_escaped_cert` em `edge.certificateHeader`, só com `$ssl_client_verify = SUCCESS` |
| Kong | `POST /v1/check` | plugin Lua `deploy/adapters/kong` + `--target kong` | `tls.clientCertificate`, só certificado que o Kong verificou |
| Sensedia (6C) e outros gateways de callout | `POST /v1/check` | exemplo de interceptor em `deploy/adapters/sensedia` | `tls.clientCertificate` ou `tls.clientCertSha256` |
| F5 Distributed Cloud | nenhum: o XC não tem chamada de autorização externa | `--target f5xc`: load balancer, origin pool, Envoy atrás do XC | o XC escreve o XFCC; o Envoy atrás dele só o aceita por mTLS vindo do XC |

Todos os adaptadores rodam no processo do gate (`cmd/possessio-gate`: gRPC em `POSSESSIO_GATE_GRPC_PORT`, listener HTTP de decisão em `POSSESSIO_GATE_DECISION_PORT`), sobre um núcleo só.

## 2. O núcleo de tradução (`go/adapter/core`)

| Etapa | O que o núcleo faz |
|---|---|
| Chamador | Vem só do transporte: o SAN URI (ou o CN) do certificado de salto com mTLS, ou o chamador de loopback declarado sem TLS (perfil A). É borda só se `callers[].edge` disser (BK-X20). |
| Cabeçalhos na ida | Nomes em minúsculas, valores juntados. `Possessio-Context`, `X-Possessio-*` e `Possessio-*` saem sempre. `X-Forwarded-Client-Cert` e `edge.certificateHeader` saem, salvo quando o chamador é borda e o pedido não declara o objeto `tls`. |
| `tls` (callouts) | O gateway declara o certificado que ele verificou. Aí XFCC e cabeçalho de certificado dentro de `headers` são do cliente e saem mesmo vindos da borda; o XFCC que o gate vê é montado só de `tls`, com os valores escapados, para que o cliente não injete `;By=` nem um segundo elemento (o gate recusa valor malformado). Ignorado de chamador que não é borda. |
| Veredito na volta | Devolvido sem mudança: tipo, status, motivo, modo, rota, cabeçalhos a escrever, cabeçalhos e corpo da resposta. Os nomes descartados entram na lista de remoção, e por isso nunca chegam ao backend. `UpstreamRemove` é aplicado antes de `UpstreamSet`; gateways que removem depois de escrever (Envoy) usam `RemoveAfterSet`. |
| Gate não respondeu | `503 unavailable.GATE`, `retry-after: 5`, **sem modo** e sem rota: o adaptador não os conhece e não os inventa. Quando o gate responde, mesmo um `monitor-allow` durante a queda de uma dependência dele, o adaptador aplica exatamente isso. |

Testes: um gate falso devolve cada tipo de veredito e o adaptador o repassa intacto; cabeçalhos forjados nunca chegam ao gate falso; os 57 casos `gate` de `spec/contract/gate-cases.json` rodam através do núcleo, do mapeamento gRPC do Envoy e da ida e volta pelo JSON do `/v1/check`, com as mesmas expectativas do próprio gate (BK-X30).

### O corpo do pedido: uma regra para todo modo e todo adaptador

Aceita em 2026-12-09. Um backend pode ler um access token de um campo de formulário ou de um corpo JSON, então o gate varre o corpo que a borda entrega. A regra tem quatro partes.

1. **O que conta como visto.** O corpo só é visto quando a borda entregou ele inteiro: a borda não marcou como parcial, ele é menor que o limite de inspeção (`InspectLimit`, 64 KiB, `go/adapter/core`) e, quando o pedido tem um `content-length`, esse é o tamanho dele. Corpo de 64 KiB ou mais nunca é visto, diga a borda o que disser: foi medido o Envoy entregando o corpo cortado em `max_request_bytes` sem o `x-envoy-auth-partial-body`.
2. **Token achado na parte que chegou** é recusado em todo modo (`token.OUTSIDE_AUTHORIZATION`, `token.QUERY`), visto inteiro ou não. O gate lê cada camada do pedido como os decodificadores tolerantes leem (percent-encoding, escapes JSON, UTF-16, base64 com caracteres pulados), até seis camadas; `deploy/lab/decoders` confere essa leitura contra PHP, Node, Python e Java.
3. **Corpo não visto que pode levar um token** (formulário, JSON, multipart, sem tipo ou de tipo desconhecido) numa rota que recebe token: o pedido que cumpriu a exigência da rota passa, em todo modo; o pedido que só passa porque a rota está em `off` ou `monitor` é recusado com 413 `request.BODY_NOT_INSPECTED`. Em `enforce` o segundo tipo já era recusado pela própria falha. Com `"gate": { "refuseUnseenBody": true }` o primeiro tipo também é recusado, em todo modo: sem isso, um cliente com aparelho próprio provado poderia levar o token de outra pessoa na parte que o gate não viu. O preço são os envios acima do limite de inspeção; por isso vem desligado.
4. **Dois casos recusam em todo modo**, inclusive o pedido conforme: corpo num charset que o gate não lê (`request.CHARSET_UNKNOWN`, 415), e corpo não visto num `POST` cujo caminho cai em outra rota com `PUT`, `PATCH` ou `DELETE` (uma troca de método que o gate não enxerga).

O que o operador precisa manter verdadeiro:

- `InspectLimit` é uma constante, não é lida da configuração da borda. A borda precisa entregar pelo menos 64 KiB (`with_request_body.max_request_bytes: 65536` no modelo do Envoy). Com um valor menor, um corpo entre esse valor e 64 KiB chega cortado, e o gate só fica sabendo pelo aviso de corpo parcial da borda.
- O modelo do Envoy também recusa `content-length` acima de 64 KiB antes do gate, para todo cliente, e, também com 413, todo corpo acima de 64 KiB que chega sem `content-length` ou em HTTP/2, no buffer de conexão do mesmo tamanho (BK-L7-13). Uma aplicação que recebe corpos maiores precisa desse teto mais alto na rota dela, e aí vale a parte 3.
- O `auth_request` do nginx e o Kong com `send_body` desligado nunca entregam o corpo. O gate só sabe que há corpo pelo `content-length` ou pelo `transfer-encoding`: com um deles, a parte 3 vale para todo pedido com corpo; sem nenhum (pedido HTTP/2 sem `content-length`), o gate entende que não há corpo e a parte 3 não se aplica. Nesses gateways um token dentro do corpo não é detectado, e não se deve contar com a rota relaxada para barrar isso.
- Corpo comprimido que não abre inteiro dentro do limite do gate conta como não visto.

## 3. Contratos de fio

### `POST /v1/check` (callouts)

Igual a [`go/gate/README.pt-BR.md` §3](../../go/gate/README.pt-BR.md), mais:

```json
{
  "method": "POST",
  "path": "/v1/payments?x=1",
  "authority": "api.example.com",
  "headers": { "authorization": ["DPoP eyJ…"], "dpop": ["eyJ…"] },
  "tls": { "clientCertificate": "-----BEGIN%20CERTIFICATE-----%0A…", "clientCertSha256": "3f…" },
  "body": "<base64, opcional>",
  "bodyPartial": false
}
```

`tls` presente (mesmo `{}`) quer dizer "o gateway escreve a identidade do certificado". Mande sempre a partir de um callout. A resposta é HTTP 200 com o veredito; 400 para pedido malformado; quem chama trata qualquer coisa diferente de 200, tempo esgotado ou erro de conexão como 503.

### `/v1/authz/<caminho>` (Envoy `http_service`)

Permissão: 200 com os cabeçalhos a escrever e `x-envoy-auth-headers-to-remove`. Recusa: status, cabeçalhos e corpo do gate.

### `/v1/auth-request` (nginx)

O nginx só entende 2xx, 401 e 403 de um `auth_request` e transforma o resto em 500. O adaptador responde 200 para permitir, 401 para um 401 do gate e 403 para qualquer outra recusa, com o status real em `possessio-status` e o corpo do gate em `possessio-body`. O trecho gerado devolve esse status e esse corpo sem mudança (`@possessio_denied`) e leva erro, tempo esgotado ou 500 do adaptador para `503 unavailable.GATE` (`@possessio_unavailable`). A requisição original vem em `X-Original-URI`, `X-Original-Method` e `X-Original-Host`.

### Mapeamento do Sensedia

O Sensedia não lê DPoP. O interceptor manda ao `/v1/check`: método, URI com query, `Host`, todos os cabeçalhos do cliente (entre eles `Authorization` e `DPoP`, que o gate valida) e, em `tls`, o PEM url-encoded ou o SHA-256 hex do certificado que o próprio Sensedia validou no mTLS. Nunca leia o certificado de um cabeçalho mandado pelo cliente. Só o PEM inteiro pode ser escrito como o `Client-Cert` da RFC 9440, o padrão do gate (S-0062): com só o `clientCertSha256`, ponha `edge.certificateSource` em `xfcc` no gate, ou faça o interceptor mandar o certificado inteiro. Senão nada é escrito e o gate trata o pedido como sem certificado, e um token preso a certificado é recusado (falha fechada). A resposta vira: permitir (remover `upstream.remove`, escrever `upstream.set`) ou responder `status`, `response.headers` e `response.body`; qualquer falha é 503. Ver `deploy/adapters/sensedia`.

## 4. O terminador TLS da borda (`possessio edge render`)

`possessio edge render --target envoy|nginx|kong|f5xc [--ext-authz grpc|http] [--layout l1|l2|l3] [--out pasta | --stdout]` lê as rotas e a seção `edge` do `possessio.yaml` e escreve a configuração do terminador. O Envoy é a referência.

```yaml
edge:
  listen: 8443
  serverCert: /etc/possessio/pki/edge-server.crt
  serverKey: /run/secrets/edge-server-key
  deviceCa: /etc/possessio/pki/device-ca-bundle.crt   # raiz e intermediárias
  crl: /etc/possessio/pki/device.crl                  # publicada pelo possessio-crl, sem IDP
  certificateHeader: x-client-cert                    # igual ao edge.certificateHeader do gate (nginx)
  gate: { host: gate.internal.example.com, grpcPort: 9191, httpPort: 9001, hopCert: …, hopKey: …, ca: … }
  balancerSan: balancer.internal.example.com          # layouts l2/l3
  f5xc: { namespace: possessio, originHost: edge-proxy.internal.example.com, originClientSan: xc-hop.internal.example.com }
```

| Propriedade | Envoy | nginx | Kong | F5 XC |
|---|---|---|---|---|
| CA de aparelhos e CRL | `validation_context` com `crl` | `ssl_client_certificate`, `ssl_crl` | `nginx_proxy_ssl_client_certificate`, `nginx_proxy_ssl_crl` | objeto de CA confiável; CRL manual (ver `MANUAL-STEPS.md`) |
| CRL sem IDP | o `render` recusa um `pki.crl` local com Issuing Distribution Point | idem | idem | idem |
| Certificado obrigatório num host em que toda rota é `dpop+device+mtls` | `require_client_certificate: true` na filter chain do host (SNI) | `ssl_verify_client on` | só o gate (`nginx_proxy_*` é global) | `client_certificate_optional: false` quando todo host exige |
| Certificado obrigatório por rota num host misto | RBAC `authenticated` na rota | `if ($ssl_client_verify != SUCCESS) { return 403; }` | só o gate | só o gate |
| Identidade forjada pelo cliente | `header_mutation` remove os quatro cabeçalhos de identidade; o adaptador descarta `Possessio-*`/`X-Possessio-*` e os põe na remoção | `proxy_set_header … ""` nos de identidade, no XFCC e no cabeçalho de certificado | o plugin aplica a lista de remoção do adaptador | `request_headers_to_remove`, e depois o Envoy atrás do XC |
| XFCC confiável | `SANITIZE_SET` (L1) ou `FORWARD_ONLY` sobre mTLS de salto (L2/L3) | nunca XFCC; o cabeçalho de certificado vindo do TLS verificado | `tls` vindo do TLS verificado | o XC escreve; aceito só por mTLS XC→Envoy |
| Ligação ao adaptador | `ext_authz` gRPC ou `http_service`, certificado de salto mTLS, 250 ms | `auth_request` para `/v1/auth-request`, mTLS, 250 ms | plugin para `/v1/check`, mTLS, 250 ms | pelo Envoy atrás do XC |
| Falha fechada | `failure_mode_allow: false`, `status_on_error: 503` | `error_page 500 = @possessio_unavailable` | qualquer erro → 503 | o Envoy atrás do XC |

A saída do Envoy passa nas verificações de adaptador do `possessio doctor` (BK-L21, BK-X13, BK-E11), o que os testes da CLI conferem. Os golden de cada alvo ficam em `java/cli/src/test/resources/edge/golden`; `tools/edge/validate.sh` roda `envoy --mode validate` e `nginx -t` sobre eles com o binário local ou uma imagem já presente.

## 5. Limites e o que falta

- O nginx copia uma lista fixa de cabeçalhos de resposta numa recusa (`www-authenticate`, `retry-after`, `dpop-nonce`, `secure-session-challenge`) e só escreve `Possessio-Context` para o backend: a exceção de cabeçalhos simples do BK-X14 não é gerada para o nginx. Um cabeçalho que começa com `x-possessio-` e não é um dos quatro sai antes do gate, mas o nginx não o limpa no caminho até o backend (o nginx não limpa por prefixo sem `njs`); backends confiam só no `Possessio-Context` (BK-X14).
- O Kong OSS não consegue exigir o certificado do cliente por rota no handshake; o gate recusa rotas `dpop+device+mtls` sem ele.
- F5 XC: o JSON segue os esquemas públicos `views.http_loadbalancer` e `views.origin_pool` e precisa ser conferido contra a versão da API do tenant; subir os objetos de CA, de CRL e do certificado de salto é manual; o XC não tem autorização externa, então a decisão acontece no Envoy atrás dele.
- Sensedia: o interceptor usa os objetos `$call`/`$http` documentados; os nomes exatos dependem da versão da plataforma e não foram rodados num tenant. A lógica de mapeamento está em `possessio-callout.js` e é testada à parte.
- Não validado localmente: Kong (sem Kong instalado; o plugin é testado com LuaJIT contra um PDK falso) e F5 XC. Faltam execuções ponta a ponta com cada gateway real na frente de um gate rodando, e a matriz de compatibilidade do BK-E33.
- O `possessio doctor` ainda verifica só adaptadores Envoy (BK-L21); as verificações de nginx e Kong estão pendentes.
