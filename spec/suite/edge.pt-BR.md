# Edge: `possessio-gate` e adaptadores de gateway

[English](edge.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-27 · gate implementado em `go/gate`, adaptadores em `go/adapter` e `deploy/adapters`; ver [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). Decisões: [S-0001](adr/S-0001-decision-service-thin-adapters.pt-BR.md), [S-0002](adr/S-0002-signed-context-assertion.pt-BR.md), [S-0003](adr/S-0003-modes-and-anti-downgrade.pt-BR.md).

## 1. Por quê

APIs legadas aceitam bearer tokens e cookies. Ensinar a cada uma DPoP, vínculo de certificado e DBSC significa alterar código que ninguém quer tocar, em várias linguagens, cada uma com chance de falhar aberta. O gate concentra essa lógica em um único lugar, na frente do backend, e dá ao backend uma única coisa em que confiar: uma assertion assinada de curta duração sobre quem chamou e de qual dispositivo.

## 2. Regras transversais para todo ponto de enforcement (`BK-X`)

### Modos

| ID | Regra |
|---|---|
| BK-X1 | Toda rota protegida tem um modo: `off`, `monitor` ou `enforce`. Sem configuração, o modo é `enforce`. |
| BK-X2 | Em `monitor`, o gate executa todas as verificações que `enforce` executaria, na mesma ordem, e registra o motivo exato pelo qual teria recusado; depois permite a requisição e marca a context assertion com `mode=monitor`. |
| BK-X3 | Anti-downgrade em todos os modos: um token com `cnf.jkt` ou `cnf.x5t#S256` é recusado sem a sua proof (BK-S1); um dispositivo ou sessão DBSC que já foi vinculado é recusado sem a sua proof (aparelho revogado ou suspenso continua contando: revogar um celular roubado não devolve o usuário ao caminho sem vínculo, e ele volta pelo recadastro); nem `off` nem `monitor` alteram isso. O vínculo é julgado pelo que o backend pode ler, não só pelo que o gate conseguiu interpretar: um token com `cnf` dentro de um `Authorization` que o gate não lê como um token só (repetido, separado por tab, com vírgula), uma sessão vinculada atrás de um cookie da aplicação repetido e o aparelho do usuário nomeado por um token que o gate não conseguiu verificar contam como vinculados. O gate olha um número limitado de tokens candidatos e de valores de cookie; um pedido com mais do que isso conta como vinculado, porque o gate não consegue dizer que nenhum deles é. |
| BK-X4 | `monitor` e `off` exigem um responsável e uma data de expiração na configuração (máximo de 30 dias, renovável). Um `monitor` ou `off` expirado vira `enforce` e dispara um alarme 7 dias e 1 dia antes. |
| BK-X5 | Fail closed: se o cache, o registry, o JWKS ou a verificação de relógio estiver indisponível, uma rota em `enforce` recusa com 503 e um motivo tipado; uma rota em `monitor` permite apenas requisições que não carregam vínculo (BK-X3) e registra a falha. O gate nunca permite por meio de um exception handler. |
| BK-X6 | O modo é configuração do servidor, assinada ou entregue por um canal autenticado, lida com cache de no máximo 60 s. Nenhum header, cookie, parâmetro de query ou claim do cliente seleciona um modo. Toda mudança é auditada com quem, quando, valor antigo e novo. |

### Context assertion para o backend

| ID | Regra |
|---|---|
| BK-X10 | Após uma decisão de permissão, o adaptador envia ao backend um header `Possessio-Context` contendo um JWS (ES256) assinado pelo gate, com `iss` (gate), `aud` (id do backend), `iat`, `exp` ≤ 30 s, `jti`, `sub`, `device_id` quando vinculado, `jkt` quando DPoP, `x5t#S256` quando um certificado foi verificado, `acr`/`amr` do token, `mode`, `checks`, `htm`, `htu` e o id da requisição. `checks` vale `passed` quando todas as checagens passaram e `failed` quando o pedido foi repassado em `monitor` ou `off` com alguma checagem recusada ou sem resposta; com `failed`, `jkt` e `sub` são o que o cliente apresentou, não o que o gate conferiu, e a biblioteca do backend expõe a diferença. O backend na exceção de cabeçalhos simples (BK-X14) recebe o mesmo resultado em `X-Possessio-Checks`. |
| BK-X11 | A assertion é vinculada à requisição: `htm` e `htu` correspondem à requisição que o backend recebe, e a biblioteca do backend (`possessio-context`, JVM, Kotlin, Node, Go, .NET planejados) rejeita uma divergência, uma assertion expirada e um `jti` reutilizado dentro do seu tempo de vida. |
| BK-X12 | O gate assina com uma chave em um KMS ou HSM, publicada como JWKS em um endpoint interno; a rotação publica a nova chave antes do uso e mantém a antiga por pelo menos `exp` + tolerância de relógio. |
| BK-X13 | O adaptador remove `Possessio-Context`, `X-Possessio-*` e todo header de identidade configurado que chegue de fora antes de chamar o gate, e os escreve somente após a decisão. Grafias com `_` no lugar de `-` (`X_Possessio_User`) também saem, porque há backend que as lê como o mesmo header. |
| BK-X14 | Todo backend verifica `Possessio-Context` (S-0002 variante B). Os headers simples `X-Possessio-User`, `X-Possessio-Device`, `X-Possessio-Mode`, derivados da assertion, são uma exceção por backend, habilitada somente quando (a) `doctor --probe` mostra que o backend não verifica o JWS, (b) o salto adaptador → backend é mTLS ou uma rede isolada que só o adaptador alcança (`trust: hop-mtls`), e (c) o operador confirmou o risco no wizard. A exceção tem um responsável e uma expiração (≤ 90 dias, renovável) e é listada pelo `doctor`. Sem os três requisitos, o gate se recusa a iniciar com headers simples habilitados. |
| BK-X15 | A assertion carrega apenas identificadores: sem nome, CPF/CNPJ, e-mail ou telefone; sem token, proof, cookie ou corpo de certificado. |

### Chamadores e contrato

| ID | Regra |
|---|---|
| BK-X20 | O gate autentica o adaptador que o chama (mTLS, ou um Unix socket com permissões de arquivo no perfil sidecar) e aceita identidade de certificado apenas de chamadores declarados como edge-capable. |
| BK-X21 | O adaptador aplica o veredito como retornado: em deny, devolve o status, o `WWW-Authenticate` e o corpo do gate sem alteração; em challenge, devolve o challenge; nunca transforma um erro do gate em allow. |
| BK-X22 | As respostas seguem BK-S2: 401 para problemas de proof e token, 403 para vínculo e política, 503 para dependências indisponíveis; nunca 500 ou 502 com detalhe interno. |
| BK-X30 | A suíte de contrato (BK-S8) ganha casos para modos, anti-downgrade, assinatura da assertion e remoção de headers. O gate, todo adaptador e toda integração embarcada passam pelos mesmos casos com os mesmos motivos. |

## 3. `possessio-gate` (`BK-E`)

### Entradas

| ID | Regra |
|---|---|
| BK-E10 | O gate aceita três estilos de chamada com um único núcleo de decisão: Envoy `ext_authz` v3 (gRPC), uma API HTTP de verificação (`POST /v1/check`, para o `auth_request` do nginx e gateways com HTTP callout) e, no perfil C, a validação embarcada em processo pela biblioteca da integração JVM. |
| BK-E11 | A identidade de certificado entra somente como (a) o certificado TLS do peer quando o próprio gate termina o TLS, (b) o `x-forwarded-client-cert` do Envoy vindo de um chamador autenticado como edge (BK-X20), ou (c) um nome de header configurado vindo desse chamador. Qualquer outra coisa é removida e registrada em log. |
| BK-E12 | A identidade de certificado usada no vínculo é o SHA-256 do DER do certificado leaf, recalculado pelo gate a partir do certificado quando ele é encaminhado, e comparado com o hash encaminhado quando ambos estão presentes (XFCC `Hash` e `Cert`). |
| BK-E13 | XFCC com mais de um elemento é recusado; quando o edge escreve `By`, ele deve ser igual à identidade de edge configurada. |
| BK-E14 | A URL pública para `htu` vem da configuração por rota; host e porta encaminhados são usados somente de um salto autenticado e somente se corresponderem a uma origem pública configurada (BK-S3). Uma porta diferente de 443 é mantida. |

### Decisão

| ID | Regra |
|---|---|
| BK-E20 | A decisão é uma de `allow`, `deny(reason)`, `challenge(nonce or step-up)`, `monitor-allow(reason)`. O adaptador a recebe com os headers a adicionar, remover e devolver. |
| BK-E21 | Ordem: política da rota → DPoP proof (ordem BK-S1..S8) → access token → vínculo de certificado → vínculo de dispositivo (BK-S5) → step-up (BK-W*) ou sessão DBSC (BK-D*) → modo. O `jti` é registrado somente depois que todas as verificações passaram. |
| BK-E22 | O vínculo de dispositivo lê o registry com cache de no máximo 60 s; um dispositivo revogado é recusado dentro desse tempo. |
| BK-E23 | A política por rota declara quais proofs são exigidas: `dpop`, `dpop+device`, `dpop+device+mtls`, `dbsc`, `dbsc-or-dpop`, além de `acr` opcional e operações de step-up. |

### Adaptadores (`BK-E3x`)

Implementação, contratos de fio e o terminador gerado: [adapters.md](adapters.pt-BR.md).

| ID | Regra |
|---|---|
| BK-E30 | Adaptadores open source: Envoy (configuração do filtro `ext_authz`, sem C++ customizado), nginx (`auth_request` + `njs` apenas para cópia de headers), Kong (plugin em Lua ou Go que chama a API HTTP de verificação). |
| BK-E31 | Adaptadores de gateways comerciais (Apigee, Azure API Management, outros) são finos: mapeiam os objetos de requisição e resposta do gateway para a API de verificação e chamam o gate por HTTP ou gRPC (perfil B, o padrão, mantendo o código da Possessio fora do processo do gateway). Hospedar o `possessio-server` in-process (perfil C) só é oferecido quando a descoberta mede uma latência que não cabe no orçamento da rota (BK-L29). Eles não contêm lógica de validação. |
| BK-E32 | Todo adaptador documenta o comportamento de falha do próprio gateway (por exemplo, `failure_mode_allow` no Envoy, políticas de timeout em gateways comerciais) e entrega configuração que falha fechada. O `possessio doctor` verifica isso (BK-L21). |
| BK-E33 | Os adaptadores são versionados junto com o gate; uma matriz de compatibilidade lista as versões de gateway contra as quais cada adaptador foi testado, e uma atualização do gateway reexecuta a suíte de contrato antes da produção. |
| BK-E34 | Todo adaptador passa por um núcleo de tradução só (`go/adapter/core`). O núcleo remove `Possessio-Context`, `X-Possessio-*` e `Possessio-*` antes do gate, e a identidade de certificado salvo quando o salto é uma borda autenticada; devolve o veredito do gate sem mudança e acrescenta à remoção o que removeu. O único veredito que um adaptador escreve é `503 unavailable.GATE` quando o gate não respondeu, sem modo ([adapters.md](adapters.pt-BR.md), S-0023). |
| BK-E35 | Um callout que não consegue sanear cabeçalhos declara o certificado que verificou no objeto `tls` do `POST /v1/check`; aí XFCC e cabeçalho de certificado dentro de `headers` são do cliente e são descartados, mesmo vindos de chamador de borda. |
| BK-E36 | Gateways que só entendem alguns status de um subpedido de autorização (nginx `auth_request`) recebem o status real em `possessio-status` e o devolvem sem mudança; erro do adaptador, tempo esgotado ou status desconhecido viram 503, nunca permissão. |
| BK-E37 | A configuração do terminador de cada borda suportada é gerada por `possessio edge render` (BK-L46..L49) e validada com a ferramenta da própria borda onde ela estiver instalada. |

### Layouts com load balancer

Veja [architecture.md §8](architecture.pt-BR.md).

| ID | Regra |
|---|---|
| BK-E40 | O IP do cliente vem do PROXY protocol v2 atrás de um balanceador L4, ou da entrada mais à direita de `X-Forwarded-For` escrita por um salto autenticado atrás de L7; nunca da entrada mais à esquerda. |
| BK-E41 | Atrás de um balanceador L7 que termina mTLS, o proxy aceita XFCC somente por mTLS a partir do certificado do balanceador (fixado por SPKI ou por CA emissora mais subject). |
| BK-E42 | A origem pública é configuração. Host e porta encaminhados pelo balanceador são aceitos somente se corresponderem a ela. |
| BK-E43 | Em edges de várias camadas, cada salto aceita somente o salto anterior e remove os headers de identidade que não escreveu; o primeiro salto que termina o TLS do cliente é o único escritor da identidade de certificado. |
| BK-E44 | `jti`, estado de nonce e challenges ficam em um único cache compartilhado entre todas as instâncias, com set-if-absent atômico e TTL ≥ a janela da proof. Uma conexão que o cache fechou (reinício, troca) é descartada antes do uso, para nenhum pedido bom ser recusado por ela. |
| BK-E45 | Nenhum componente depende de sticky sessions para segurança. |
| BK-E46 | Os health checks usam um listener separado, fora do mTLS e fora do gate; o listener de health nunca faz proxy para o backend. |
| BK-E48 | Atrás de uma CDN ou WAF de terceiros, a identidade de certificado só é confiável por mTLS de origin-pull autenticado como a conta dessa CDN (seu certificado de cliente, não suas faixas de IP); caso contrário, o host mTLS de dispositivos contorna a CDN (layout L4a) ou usa TCP passthrough (L4c). |
| BK-E49 | O Envoy é o proxy de referência (decisão `ext_authz`, XFCC nativo com `SANITIZE_SET`, SDS para rotação de certificados). nginx e Kong são adaptadores suportados por meio de `auth_request` ou de um plugin que chama a API de verificação, sem módulo C nativo ([S-0010](adr/S-0010-envoy-reference-proxy.pt-BR.md)). |
| BK-E47 | Proxies, gates e o IdP são sincronizados por NTP; desvio acima de 2 s dispara um alarme; o gate se recusa a iniciar com desvio acima de 30 s. |

## 4. Critérios de aceitação

1. Sem configuração, uma rota protegida recusa um bearer token simples (BK-X1).
2. Uma rota em `monitor` aceita um bearer token simples, registra `MISSING` e ainda recusa um token `cnf.jkt` apresentado como `Bearer` (BK-X2, BK-X3).
3. Uma rota `monitor` cuja expiração passou se comporta como `enforce`, e um alarme foi disparado antes (BK-X4).
4. Com o Redis parado, uma rota `enforce` responde 503 com um motivo tipado e nada chega ao backend (BK-X5).
5. Um `Possessio-Context` enviado pelo cliente nunca chega ao backend; a biblioteca do backend rejeita uma assertion para outro caminho ou reaproveitada (BK-X10, BK-X11, BK-X13).
6. Os headers de identidade simples não podem ser habilitados sem `trust: hop-mtls` (BK-X14).
7. XFCC enviado ao proxy por qualquer origem que não seja o balanceador autenticado é removido (BK-E11, BK-E41).
8. Duas instâncias do gate atrás de um balanceador recusam o segundo uso de um `jti` enviado à outra instância (BK-E44).
9. Todo adaptador passa pela suíte de contrato (BK-X30).
