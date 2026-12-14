# Desafio anti-robô no gate (`BK-CH`)

[English](challenge.md) · **Português (Brasil)**

Decisão: [S-0032](adr/S-0032-challenge.pt-BR.md). Código: `go/challenge`, ligado ao `go/gate`.

## 1. Por quê

Sob ataque, os limites baratos do `possessio-l7` (S-0029) freiam cada cliente por endereço, certificado e aparelho, mas uma campanha distribuída, com muitos endereços e chaves DPoP recém-geradas, ainda chega às rotas caras (cadastro, login, troca de senha) no ritmo máximo do limite. O gate precisa fazer cada cliente novo pagar antes de custar algo ao backend, sem mandar dados do usuário a terceiros por padrão e sem quebrar apps nativos que já provam a posse de um aparelho cadastrado.

## 2. O padrão: prova de trabalho nativa, só sob ataque

| ID | Regra |
| --- | --- |
| BK-CH01 | O desafio está sempre embutido no gate. Sem o bloco `challenge`, o provedor é `native` e vale só quando a postura é `paranoia` ("sob ataque"). Não existe `off`: `when` é `under-attack` ou `always`. |
| BK-CH02 | A postura é a união do campo fixo `posture` (`normal` ou `paranoia`) e, quando `postureRuntimeRoot` existe, da camada de runtime do `possessio-l7` (`<raiz>/current/envoy/possessio/l7/paranoia`, `0` ou `100`, BK-L7-22). Basta uma em `paranoia`. Camada ausente, ilegível ou com outro valor conta como `paranoia`. Relida no máximo uma vez por segundo. |
| BK-CH03 | O desafio só roda num pedido que o gate deixaria passar. Toda recusa (proof, token, vínculo, certificado, aparelho, indisponível e as extensões de decisão, como guard e deceive) vem antes e mantém o próprio status. |
| BK-CH04 | Pedido que provou a posse de um aparelho cadastrado e ativo (rotas `dpop+device` com aparelho encontrado) ou token vinculado a certificado fica isento: essa prova é mais forte que qualquer prova de trabalho. |
| BK-CH05 | A resposta a quem precisa resolver é `429` com `possessio-challenge: pow <token>` e corpo JSON `{"error":"challenge_required","reason":…,"algorithm":"sha256-leading-zero-bits","difficulty":N}`. Nunca `401`, para não disparar a lógica de nova tentativa do DPoP. |

## 3. Protocolo (`BK-CH1x`)

| ID | Regra |
| --- | --- |
| BK-CH10 | Cabeçalhos: `possessio-challenge` (resposta), `possessio-pow` (pedido, `<token>~<nonce>`), `possessio-challenge-response` (pedido, token do provedor externo), `possessio-pass` (resposta e pedido). O gate consome os três cabeçalhos de pedido e sempre os tira antes do backend. |
| BK-CH11 | Token `v1.<payload>.<mac>` em base64url sem preenchimento. Payload (59 bytes): versão `1`, 16 bytes aleatórios (id), validade em segundos Unix (8 bytes, big endian), dificuldade em bits, marca de postura, SHA-256 do sujeito. MAC: HMAC-SHA-256 sobre `possessio-challenge/v1`, um byte zero e o payload. |
| BK-CH12 | Solução: um nonce de 1 a 32 caracteres `[A-Za-z0-9_-]` tal que o SHA-256 da string ASCII `<token>~<nonce>` comece com pelo menos `difficulty` bits zero. `challenge.Solve` é o resolvedor de referência. |
| BK-CH13 | Verificação, nesta ordem: tamanho ≤ 4096; formato; MAC com a chave atual ou uma anterior (rotação); sujeito; validade (`challenge.EXPIRED`); dificuldade pelo menos a da postura atual (`challenge.WEAK`); trabalho (`challenge.INVALID`); uso único no cache de repetição (`challenge.REPLAY`; cache fora do ar é `challenge.UNAVAILABLE`, nunca passe). |
| BK-CH14 | O sujeito é `jkt:<thumbprint>` da chave DPoP validada, senão `ip:<endereço>` do par visto pelo Envoy (`source.address` do `ext_authz` gRPC; `sourceAddress` no `/v1/check` quando o gateway o declara). Desafio ou passe de um sujeito não vale para outro. |
| BK-CH15 | Solução aceita devolve `possessio-pass: p1.<payload>.<mac>` (validade, marca de postura, hash do sujeito; rótulo `possessio-pass/v1`) como cabeçalho de resposta pelo `response_headers_to_add` do `ext_authz`. O passe dispensa o desafio até vencer. Passe emitido em `normal` não vale em `paranoia`. |
| BK-CH16 | A chave HMAC vem de `POSSESSIO_CHALLENGE_KEY` (base64url, ≥ 32 bytes), a mesma em todas as instâncias; `POSSESSIO_CHALLENGE_KEY_PREVIOUS` (separadas por vírgula) só verifica. Sem a chave, cada processo sorteia uma ao subir: o desafio continua ligado, mas o passe só vale na instância que o emitiu. |

## 4. Configuração (`BK-CH3x`)

O bloco é o mesmo da versão em inglês (§4).

| ID | Regra |
| --- | --- |
| BK-CH30 | Campo desconhecido, tipo errado e valor fora da faixa recusam a configuração inteira. Bits 12..26; desafio 30..300 s; passe 60..3600 s. |
| BK-CH31 | Sob ataque só aperta: `underAttackBits ≥ difficultyBits`, `underAttackPassSeconds ≤ passSeconds`, `underAttackMinScore ≥ minScore`. Padrões sob ataque: 18 bits e 300 s. |
| BK-CH32 | A postura nunca vem de pedido, cabeçalho ou campo do cliente. |

## 5. Provedores externos opcionais (`BK-CH4x`)

| ID | Regra |
| --- | --- |
| BK-CH40 | `provider: "turnstile"` com `turnstile: {siteKey, hostname?, sendRemoteIp?}` ou `provider: "recaptcha-v3"` com `recaptchaV3: {siteKey, action, minScore?, underAttackMinScore?, hostname?, sendRemoteIp?}` substitui o nativo. O cabeçalho do desafio passa a nomear o provedor e a chave do site. |
| BK-CH41 | O segredo vem só de `POSSESSIO_CHALLENGE_SECRET` ou do arquivo indicado por `POSSESSIO_CHALLENGE_SECRET_FILE` (segredo do Compose gravado por `apps.sh challenge-secret`, BK-CO32; os dois juntos são erro), nunca do arquivo de configuração. O gate não sobe com provedor externo sem segredo. |
| BK-CH42 | O token é marcado uma vez no cache de repetição e depois enviado ao siteverify do provedor, com prazo de 3 s, sem redirecionamento, resposta de no máximo 64 KiB e o parser JSON estrito. Só passa com `success: true`, o `hostname` configurado e, no reCAPTCHA, a `action` configurada e nota igual ou acima do mínimo da postura (`challenge.LOW_SCORE`). |
| BK-CH43 | O endereço do usuário só vai ao provedor com `sendRemoteIp: true` (minimização de dados). |
| BK-CH44 | Provedor fora do ar (prazo, erro de transporte, 5xx, 429) nunca abre: a resposta é o desafio nativo com `challenge.PROVIDER_UNAVAILABLE`. Solução nativa é sempre aceita, com ou sem provedor externo. |

## 6. Clientes

- Os SDKs (Swift, Kotlin, Web, React Native, Flutter) resolvem o `pow` em segundo plano, repetem uma vez com proof DPoP novo e guardam o `possessio-pass`. Até isso chegar, app nativo em rota isenta (BK-CH04) não é afetado; app que chama rota de cadastro sob ataque recebe o `429`.
- Clientes sem JavaScript (scripts, parceiros, servidor a servidor) resolvem o nativo: é SHA-256 sobre um cabeçalho, sem página para desenhar. Provedores externos exigem widget no navegador, mais um motivo para o nativo ser o padrão.
- Acessibilidade: o nativo não tem quebra-cabeça, imagem nem áudio; nada é pedido à pessoa. Custa tempo em aparelho fraco (18 bits ≈ 260 000 hashes em média).
- Navegador em outra origem precisa expor `possessio-challenge` e `possessio-pass` em `Access-Control-Expose-Headers`.

### 6.1 Navegador sem SDK (`BK-CH5x`)

Site legado (sem SDK do Possessio nas páginas) continua funcionando sob ataque: o gate responde à navegação de topo com uma página pequena que resolve o desafio nativo no navegador e devolve a pessoa ao mesmo endereço.

| ID | Regra |
| --- | --- |
| BK-CH50 | Navegação é `GET` ou `HEAD` com `sec-fetch-mode: navigate`; sem os cabeçalhos Fetch Metadata, `accept` com `text/html` e sem `x-requested-with`. `sec-fetch-mode` ou `accept` repetido não é navegação. Todo outro pedido (API, XHR, `fetch`, SDKs) continua com o JSON de BK-CH05. |
| BK-CH51 | A navegação que precisa resolver recebe `429` com `content-type: text/html` e o mesmo `possessio-challenge`. A página é sempre a prova de trabalho nativa, também com provedor externo (BK-CH44). O passe também vale do cookie `__Host-possessio-pass` (exatamente um; dois ou mais contam como nenhum), com as mesmas conferências de sujeito, prazo e postura do cabeçalho, mas os pontos de ritmo não sobem o piso dele: depois da página o navegador busca estilos, imagens e scripts em rajada e o ritmo sobe. Os demais sinais de risco (listas de endereço, impressão TLS) sobem o piso como no passe do cabeçalho, e uma enxurrada segue encontrando o balde por endereço do `possessio-l7` antes do gate. O passe do cabeçalho segue BK-RS21. |
| BK-CH52 | A página resolve em JavaScript (SHA-256 puro, em fatias para não travar), manda `GET` ao mesmo endereço com `possessio-pow` e `possessio-pass-cookie: 1` e recarrega o endereço. Só com `possessio-pass-cookie: 1` o gate acrescenta `Set-Cookie: __Host-possessio-pass=…; Max-Age=<passe>; Path=/; Secure; HttpOnly; SameSite=Lax`. Depois de três tentativas na mesma aba a página para e pede cookies ligados. |
| BK-CH53 | O gate tira `__Host-possessio-pass` do `Cookie` antes do backend, mantendo os outros; `possessio-pass-cookie` é consumido como os outros cabeçalhos do desafio (BK-CH10). |
| BK-CH54 | A página não carrega nada externo. A `content-security-policy` dela libera só o próprio estilo e o próprio script pelo hash SHA-256 (`default-src 'none'`, `connect-src 'self'`, `frame-ancestors 'none'`), com `cache-control: no-store`, `x-frame-options: DENY` e `referrer-policy: no-referrer`. A CSP do site não vale para ela e não é alterada. |

Notas: o desafio roda depois de toda outra conferência (BK-CH03), então as recusas da assinatura do navegador (`browser-sig`) e do DBSC mantêm a própria resposta. Com o service worker da assinatura do navegador instalado, ele já resolve o `pow` da navegação e a página não aparece. Sem o endereço do cliente (`xff_num_trusted_hops` atrás de CDN), todos atrás do mesmo endereço da borda dividem um sujeito. Sem JavaScript, a página explica que a conferência precisa dele (ST-270).

## 7. Ameaças

As ameaças ST-263 a ST-272 estão na tabela da versão em inglês (§7), com o mesmo texto de mitigação e risco residual.

## 8. Detecção de robôs e IAs estudada para o proxy (não implementada aqui)

O mantenedor pediu uma comparação de detectores que poderiam ser embutidos no proxy. Os dois nomes são projetos de código aberto: `bot-signal` (`okasi/bot-signal`, MIT, TypeScript) e `motion-attestation` (`libcaptcha/motion-attestation`, MIT). O mantenedor se referia à detecção comportamental de robôs; a continuação está em [bot-score.pt-BR.md](bot-score.pt-BR.md) (S-0033). A tabela comparativa está na versão em inglês (§8).

Recomendação registrada no S-0032: manter a prova de trabalho nativa como única peça obrigatória; em seguida, um estágio de sinais pontuados no proxy, alimentado por JA4 e heurísticas de pedido, que possa levantar o desafio para um cliente só, mesmo em postura `normal`; avaliar Web Bot Auth e Private Access Tokens quando os rascunhos e os emissores amadurecerem. BotD e sinais de movimento ficam como entradas opcionais dos SDKs, nunca confiáveis sozinhas, porque o cliente controla esses sinais.
