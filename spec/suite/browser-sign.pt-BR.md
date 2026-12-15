# Assinatura transparente do navegador para aplicações web legadas

[English](browser-sign.md) · **Português (Brasil)**

ADR: [S-0046](adr/S-0046-browser-sign.pt-BR.md). Regras `BK-BS01..BS52`. Ameaças `ST-490..ST-509` e `ST-950..ST-954` (§8). Código: `go/bsig`, `go/gate/bsig.go`, `go/cmd/possessio-bslab` (laboratório). Bateria de navegador: `tools/bsig-lab/browsers.ts`.

## 1. Problema

Uma aplicação web legada guarda a sessão num cookie, ou, numa aplicação de página única, num token que o JavaScript manda no cabeçalho `Authorization`. Quem rouba o cookie ou o token (malware no computador, extensão, XSS, proxy) entra na sessão de outro navegador e o servidor não percebe. A aplicação não muda, o usuário não instala nada e não clica em nada. O DBSC resolve isso só no Chrome com TPM. O DPoP precisa de SDK na aplicação.

## 2. Solução em uma frase

O gate serve ao navegador uma página de partida que registra um Service Worker. O SW cria uma chave ECDSA P-256 **não exportável** no WebCrypto, guarda no IndexedDB da origem e assina cada pedido com RFC 9421 (HTTP Message Signatures), incluindo o `Content-Digest` (RFC 9530) do corpo, o método, a URL, um nonce e o horário. O gate confere tudo antes de encaminhar e vincula o cookie de sessão da aplicação (e, se configurado, o token de um cabeçalho como o `Authorization`) à chave que o usou primeiro. A aplicação não muda e o usuário não faz nada.

## 3. Como liga

- Rota nova `"require": "browser-sig"`: o navegador sem DPoP é decidido pela assinatura; aparelho nativo com DPoP continua provando tudo no núcleo, como numa rota `dpop` (BK-BS01).
- Rota de re-onboarding com `"browserSig": true`: a assinatura roda antes do fluxo do re-onboarding, que continua terminando o DBSC quando o Chrome oferece (BK-BS02). `browserSig` em outro tipo de rota é recusado na carga.
- No `possessio-gate`: `POSSESSIO_BSIG_CONFIG` (JSON com `sessionCookies`, `sessionHeaders`, `sessionCookiePath`, `appWorkers`, `crossOrigins`) e `POSSESSIO_BSIG_TICKET_KEY` (base64url, ≥ 32 bytes, igual em todas as réplicas). Sem `POSSESSIO_BSIG_CONFIG`, nenhuma rota `browser-sig` sobe.
- A borda precisa mandar o corpo ao gate (ext_authz com `with_request_body`), como o re-onboarding já exige.

## 4. Regras

### Partida e caminhos próprios

- **BK-BS03** Navegação sem assinatura (`Sec-Fetch-Mode: navigate`, ou `Accept` com `text/html` sem `Sec-Fetch-*`) recebe a página de partida, com CSP própria (`default-src 'none'; script-src 'self'`) e `no-store`. A partida nunca encaminha nada à aplicação, então serve também quem tem cookie vinculado: primeiro acesso, recarga forçada que pula o SW e armazenamento limpo caem aqui.
- **BK-BS04** O gate serve, em qualquer rota e antes do núcleo, só estes caminhos sob `/.possessio/bs/`: `sw.js` (com `Service-Worker-Allowed: /`), `boot.js`, `start`, `challenge`, `register` e `report`. Qualquer outro é 404, nunca o backend.
- **BK-BS05** A partida registra o SW com escopo `/`, pede a chave e recarrega o mesmo endereço. Navegador sem Service Worker, WebCrypto ou IndexedDB fica na página com o aviso; três tentativas em um minuto na mesma aba encerram o ciclo.
- **BK-BS06** Pedido sem assinatura que não é navegação: recusado (401 `bsig.MISSING`) em `enforce`; em `monitor` passa como `monitor-allow` com o motivo no log.

### Assinatura

- **BK-BS10** Rótulo `bs`, `alg="ecdsa-p256-sha256"`, `tag="possessio-bs"`, com `created`, `nonce` (22 a 64 caracteres base64url) e `keyid` (thumbprint RFC 7638, 43 caracteres). `expires` é opcional e no máximo 300 s depois de `created`.
- **BK-BS11** Componentes obrigatórios: `@method` e `@target-uri`. Com corpo (corpo visto, `Content-Length` maior que zero ou `Transfer-Encoding`), também `content-digest`. Aceitos além desses: `@authority`, `@path`, `@query`, `content-type`.
- **BK-BS12** Só a forma canônica: um membro por cabeçalho, um valor por cabeçalho, sem parâmetro repetido ou desconhecido, sem componente com parâmetro, cada cabeçalho com até 2 KiB. Fora disso, `bsig.MALFORMED`, `bsig.MULTIPLE`, `bsig.COMPONENTS`, `bsig.ALG` ou `bsig.NONCE`.
- **BK-BS13** A base é a da RFC 9421 §2.5. `@target-uri` é a origem configurada da rota mais o caminho cru com a query, exatamente como chegou. `@signature-params` é re-serializado na forma canônica.
- **BK-BS14** `created` fica numa janela de ±90 s do relógio do gate (`bsig.STALE`); o nonce vale uma vez por chave, no mesmo cache de replay do gate (Redis em produção), por duas janelas (`bsig.REPLAY`). O nonce só é gasto depois de toda a conferência.
- **BK-BS15** Com corpo, o gate só passa se a borda mostrou o corpo inteiro (`bsig.BODY_UNSEEN`) e o `Content-Digest` (só `sha-256`) confere com ele (`bsig.DIGEST`).
- **BK-BS16** Assinatura ECDSA P-256 com SHA-256 em `r||s` de 64 bytes (IEEE P1363, o formato do WebCrypto).
- **BK-BS17** O SW corrige o relógio do aparelho com o horário que o gate devolve no registro, e registra de novo quando recebe `bsig.STALE`.
- **BK-BS18** Toda recusa leva `possessio-bs-error: bsig.<MOTIVO>`. Com `bsig.UNKNOWN_KEY` o SW registra a chave de novo e repete o pedido uma vez.

### Chave

- **BK-BS20** A chave é criada pelo WebCrypto com `extractable: false`; só a pública sai do navegador.
- **BK-BS21** Registro: `GET challenge` devolve um nonce de uso único (2 min) e o horário; `POST register` traz o JWK público e a assinatura de `possessio-bs-register\n<nonce>\n<origem>`. Sem prova de posse, com desafio gasto ou corpo acima de 4 KiB: 400 `bsig.REGISTRATION`.
- **BK-BS22** A chave fica presa à origem em que foi registrada; pedido para outra origem é `bsig.ORIGIN`.
- **BK-BS23** Chave sem uso por 30 dias vence (`bsig.UNKNOWN_KEY`, e o SW registra de novo).
- **BK-BS24** O armazenamento em memória tem teto de 100 000 entradas por tabela; cheio, recusa entrada nova como indisponível (503), nunca como permissão.

### Vínculo à sessão (anti-downgrade)

- **BK-BS30** Para cada cookie de sessão configurado, o gate guarda o hash (`SHA-256` de nome e valor), nunca o valor, ligado à chave. Em `enforce`, o primeiro pedido assinado com o cookie cria o vínculo (12 h, renovado a cada uso). Em `monitor` nada é vinculado.
- **BK-BS31** Cookie vinculado em pedido sem assinatura, ou com assinatura inválida, é recusado em qualquer modo (`bsig.UNSIGNED_BOUND` ou o motivo da assinatura). É o mesmo princípio do BK-X3: o que já está vinculado não volta atrás.
- **BK-BS32** Cookie vinculado assinado por outra chave: recusa em qualquer modo (`bsig.SESSION_KEY_MISMATCH`) e o gate apaga o cookie **naquele** navegador. O vínculo nunca é desfeito por esse caminho, senão o ladrão o desfaria.
- **BK-BS33** Quem perdeu a chave (armazenamento limpo, perfil novo) cai no mesmo caso: o SW transforma a recusa de uma navegação num redirecionamento para o mesmo endereço, o cookie já foi apagado, e a aplicação mostra o login. Fazer login de novo é a única ação, e é a mesma de uma sessão expirada.

### Service Worker da aplicação

- **BK-BS40** Caminho listado em `appWorkers` pedido com `Service-Worker: script` recebe um invólucro: o nosso SW, e depois o script original importado com o marcador `possessio-bs=orig`. Os ouvintes de `fetch` da aplicação rodam primeiro; o que eles não respondem, e todo `fetch` que eles fazem, sai assinado.
- **BK-BS41** Só `GET` sem assinatura com o marcador, num caminho listado, passa sem assinatura. Fora da lista, o script do SW da aplicação chega sem assinatura e é recusado: o registro do SW dela falha, o nosso continua, e a aplicação segue sem cache offline até o operador listar o caminho.

### Várias origens, CORS, CSP

- **BK-BS45** O SW assina só a própria origem e as listadas em `crossOrigins`. Cada origem tem sua chave; a origem extra precisa aceitar `signature`, `signature-input` e `content-digest` no CORS.
- **BK-BS46** A CSP da aplicação não se aplica à partida nem ao SW, que vêm do gate com CSP própria. Nada é injetado no HTML da aplicação.
- **BK-BS47** Pedidos `no-cors` da mesma origem (imagem, script, CSS) saem como `same-origin`, que mantém os cabeçalhos da assinatura e devolve a mesma resposta.

### WebSocket e desafio anti-robô

- **BK-BS50** O SW não vê o upgrade do WebSocket. Cada pedido assinado renova um bilhete `__Host-possessio-bs-ws` (HttpOnly, Secure, SameSite=Strict, 120 s) com HMAC sobre a chave e o prazo. O upgrade sem assinatura só passa com bilhete válido (`bsig.TICKET`).
- **BK-BS51** O bilhete não vale para cookie vinculado a outra chave (`bsig.SESSION_KEY_MISMATCH`).
- **BK-BS52** O desafio anti-robô (S-0032) roda depois da assinatura. O SW resolve a prova de trabalho sozinho e guarda o passe. O upgrade com bilhete não é desafiado de novo, porque o bilhete só sai em pedido que já passou pelo desafio.

## 5. Ordem no gate

Remoção dos cabeçalhos de identidade → caminhos próprios (`/.possessio/bs/`) → rota → aparelho nativo com DPoP vai ao núcleo → extensões (guard, deceive) → assinatura → desafio anti-robô → backend. Na rota de re-onboarding com `browserSig`, a assinatura entra entre as extensões e o desafio, antes do fluxo.

## 6. Combinação com o que já existe

| Recurso | Papel aqui |
|---|---|
| DBSC (S-0015) | Onde o Chrome oferece, o re-onboarding continua terminando o DBSC (chave no TPM). A assinatura do SW se soma: cobre corpo e cada pedido. Use `require: "reonboard"` com `browserSig: true` para ter os dois. |
| SDK Web com DPoP | Aplicação que já usa o SDK manda DPoP e é tratada como aparelho nativo. A assinatura é para quem não tem SDK. |
| Passkey (step-up) | Só nas operações de risco, como hoje. A assinatura não pede nada ao usuário. |
| Desafio anti-robô | O SW resolve sozinho (BK-BS52). |

## 7. Limites conhecidos

- Navegador sem Service Worker (algumas WebViews dentro de apps, modo privado de navegadores antigos) não passa em rota `enforce`: vê o aviso da partida. Recusar com aviso.
- O Safari apaga o armazenamento de sites sem visita há 7 dias (ITP). Na volta, o usuário faz login de novo (BK-BS33).
- `navigator.sendBeacon` e pedidos que o navegador manda por fora do SW chegam sem assinatura e são recusados em `enforce`. Rotas assim ficam numa rota própria em `monitor`.
- Formulário POST enviado justo quando o SW sumiu perde o corpo: a partida recarrega com GET.
- O passe do desafio não é lido de resposta de redirecionamento (opaca para o SW); ele é guardado na primeira resposta comum.
- **BK-BS34** `sessionHeaders` (opcional) lista cabeçalhos que levam a credencial de sessão da aplicação, como o `Authorization` de uma aplicação de página única. Nomes em minúsculas, só letras, dígitos e hífen; os cabeçalhos da própria assinatura, `cookie`, `dpop`, `host` e os de transporte são recusados na carga.
- **BK-BS35** O valor de um cabeçalho de sessão é vinculado à chave como um cookie de sessão (BK-BS30..BS33): hash com rótulo, nunca o valor; vínculo no primeiro pedido assinado em `enforce`; sem assinatura ou com outra chave, recusa em qualquer modo. O gate não apaga o token no navegador (ele vive no armazenamento da página); a recusa basta, e o login novo dá outro token.
- **BK-BS36** No `Authorization` a credencial é o valor sem o esquema e sem espaços em volta: `Bearer x`, `bearer x` e `BEARER  x` são a mesma. Nos outros cabeçalhos de sessão a credencial é o valor inteiro sem espaços em volta (`tok x` não é `x`). Assim a grafia do esquema não escapa do vínculo. `Authorization` sem esquema já é recusado pelo núcleo do gate.
- **BK-BS37** Com cabeçalhos de sessão configurados, o valor de um cookie de sessão também vale como a mesma credencial: o token vinculado pelo cabeçalho fica vinculado no cookie e vice-versa. Aplicações como o Juice Shop leem o mesmo token dos dois lugares.
- **BK-BS38** Credencial de sessão ambígua é recusada em qualquer modo (`bsig.SESSION_AMBIGUOUS`): cabeçalho de sessão repetido, valor de cabeçalho de sessão com vírgula (o Envoy entrega ao gate cabeçalhos repetidos juntados por vírgula num valor só, ST-954), ou mais de 8 credenciais distintas no pedido. O gate não sabe qual delas a aplicação lê, e o ladrão esconderia a roubada entre outras. Antes, acima de 8 cookies o excedente era ignorado em silêncio. Dois `Authorization` o núcleo do gate já recusa (`token.MULTIPLE`).
- O armazenamento de chaves e vínculos é em memória: uma réplica do gate, ou afinidade de sessão, até existir o armazenamento compartilhado (pendência, como no re-onboarding).
- Uma chave não exportável no navegador protege contra roubo do cookie e da chave por cópia, não contra código rodando dentro da página (XSS) enquanto ela está aberta: ele pode pedir ao SW que assine.

## 8. Ameaças

| ID | STRIDE | Ameaça | Mitigação | Regras | Risco residual |
|---|---|---|---|---|---|
| ST-490 | S | Cookie de sessão roubado usado de outro computador, sem assinatura | Cookie vinculado sem assinatura é recusado em qualquer modo | BK-BS30, BS31 | Baixo |
| ST-491 | S | Cookie roubado usado em outro navegador que instalou o próprio SW e chave | Vínculo ao primeiro uso; outra chave recusada e cookie apagado lá | BK-BS32 | Baixo |
| ST-492 | S | Ladrão usa o cookie antes do primeiro pedido assinado da vítima (corrida no vínculo) | Vínculo atômico no primeiro pedido assinado; a vítima assina logo no redirecionamento do login | BK-BS30 | Médio: janela de milissegundos entre o Set-Cookie e o próximo pedido |
| ST-493 | T | Corpo trocado em trânsito depois da borda ou por extensão do navegador | Content-Digest assinado e conferido contra o corpo inteiro | BK-BS11, BS15 | Baixo |
| ST-494 | R, S | Pedido assinado capturado e repetido | Nonce de uso único por chave no cache de replay; janela de ±90 s | BK-BS14 | Baixo |
| ST-495 | T | Assinatura válida reaproveitada em outro método, caminho ou origem | Método e URL de destino na base; chave presa à origem | BK-BS11, BS13, BS22 | Baixo |
| ST-496 | E | Downgrade: atacante manda pedido sem assinatura ou finge ser aparelho nativo | Sem assinatura com cookie vinculado é recusado; DPoP forjado vai ao núcleo e é recusado lá | BK-BS01, BS31 | Baixo |
| ST-497 | I, E | XSS na aplicação usa o SW para assinar pedidos enquanto a página está aberta | Fora do alcance da assinatura; passkey nas operações de risco e guard/WAF contra o XSS | BK-BS02 | Alto, aceito e documentado |
| ST-498 | I | Malware no computador lê a chave do IndexedDB | Chave não exportável (sem bytes para copiar); onde há DBSC, chave no TPM | BK-BS20 | Médio: malware com controle do navegador ainda assina enquanto roda |
| ST-499 | S | Registro da chave pública de outra pessoa | Prova de posse sobre desafio de uso único | BK-BS21 | Baixo |
| ST-500 | D | Inundação de registros ou desafios enche o armazenamento | Teto por tabela, recusa como indisponível; desafio anti-robô depois da assinatura | BK-BS24, BS52 | Médio até o armazenamento compartilhado |
| ST-501 | E | SW da aplicação se registra no lugar do nosso e para de assinar | Script do SW só é servido pelo invólucro; fora da lista é recusado | BK-BS40, BS41 | Baixo |
| ST-502 | E | Marcador do script original usado para passar pedido sem assinatura | Só GET, só caminhos listados | BK-BS41 | Baixo |
| ST-503 | S | Bilhete do WebSocket roubado | HttpOnly, Secure, SameSite=Strict, 120 s, preso à chave e ao vínculo do cookie | BK-BS50, BS51 | Médio: dois minutos de uso para quem rouba cookie e bilhete juntos |
| ST-504 | D | Partida em laço ou navegador sem suporte trava o usuário | Três tentativas por minuto; aviso claro; recusa com aviso | BK-BS05 | Médio |
| ST-505 | D | Relógio do aparelho errado recusa todos os pedidos | Diferença corrigida no registro e novo registro em `bsig.STALE` | BK-BS17 | Baixo |
| ST-506 | T | Leitor diferente entre gate e backend nos cabeçalhos de assinatura (forma ambígua) | Forma canônica estrita; o adaptador tira a assinatura antes do backend | BK-BS12 | Baixo |
| ST-507 | I | Hash do cookie no armazenamento ajuda a achar a sessão | Só o hash com rótulo; cookies de sessão têm entropia alta | BK-BS30 | Baixo |
| ST-508 | D | Corpo maior que o que a borda mostra ao gate impede a conferência | Recusa `bsig.BODY_UNSEEN`; rotas de upload grande ficam em rota própria | BK-BS15 | Médio: operação |
| ST-509 | D | Gate esquece as chaves (reinício, réplica nova) e todos são recusados | O SW registra de novo sozinho em `bsig.UNKNOWN_KEY` e repete; os vínculos em memória somem com o reinício | BK-BS18 | Médio até o armazenamento compartilhado |
| ST-950 | S | Token de sessão (cabeçalho `Authorization`) roubado e usado de outro navegador, com ou sem a assinatura dele | Token vinculado à chave como o cookie; sem assinatura ou com outra chave, recusa em qualquer modo | BK-BS34, BS35 | Baixo, com `sessionHeaders` configurado |
| ST-951 | S | Ladrão muda a grafia do esquema (`bearer`, espaços) para o token parecer outra credencial | Credencial sem o esquema e sem espaços; sem esquema o núcleo recusa | BK-BS36 | Baixo |
| ST-952 | S | Ladrão leva o token roubado no cookie quando ele foi vinculado pelo cabeçalho, ou o contrário | Mesmo valor é a mesma credencial nos dois lugares | BK-BS37 | Baixo |
| ST-953 | S, E | Ladrão esconde a credencial roubada entre muitas outras (cookies repetidos, cabeçalho repetido) para ela não ser conferida | Mais de 8 credenciais ou cabeçalho repetido é recusado em qualquer modo | BK-BS38 | Baixo |
| ST-954 | S, E | Ladrão repete um cabeçalho de sessão que não é o `Authorization` (o token roubado e outro valor) e assina com a própria chave: o Envoy entrega ao gate um valor só, juntado por vírgula, que parece credencial nova, enquanto a aplicação pode ler só o primeiro cabeçalho e aceitar o token roubado | Valor de cabeçalho de sessão com vírgula é recusado em qualquer modo como ambíguo; fora do `Authorization` o valor nunca é cortado no espaço | BK-BS38, BK-BS36 | Baixo |

## 9. Testes

- `go test ./bsig/` (base golden, cobertura da assinatura, 16 formas recusadas, fuzz do parser, registro, vínculo, monitor, WebSocket, SW da aplicação, DPoP forjado, configuração; `header_test.go`: token no `Authorization`, grafia do esquema, token no cookie e no cabeçalho, credencial ambígua, monitor, configuração).
- Bateria de navegador (`tools/bsig-lab/browsers.ts`) contra `possessio-bslab`: primeiro acesso, login, formulário, fetch POST com corpo, XHR, imagem, WebSocket, cookie roubado sem assinatura, cookie roubado em outro navegador, armazenamento limpo, SW da aplicação, desafio anti-robô sob ataque e o DVWA do laboratório legado.

Resultados de 2026-12-01 (Mac, tudo a partir do Sabrent):

| Navegador | Resultado |
|---|---|
| Chromium (Playwright) | 13/13; SW da aplicação 2/2; sob ataque ok; DVWA 4/4 |
| Chrome estável | 12/12 |
| Firefox (Playwright, Gecko) | 13/13; SW da aplicação 2/2; sob ataque ok; DVWA 4/4 |
| WebKit (Playwright), em HTTPS | 13/13 |
| Safari do iPhone 18 Pro (simulador, iOS 27.2), em HTTPS | partida, login, fetch, XHR, imagem e WebSocket assinados |

Em `http://localhost` o WebKit não guarda o cookie `Secure` do bilhete, então o WebSocket só passa em HTTPS (o caso real). Tempo de conferência no gate, em 244 pedidos assinados: p50 0,2 ms, p95 1,1 ms. No navegador, o app de teste (fetch, XHR, imagem e WebSocket) levou de 9 a 40 ms com o SW contra 6 a 16 ms sem ele no Chromium e no WebKit; o Firefox headless variou de 185 a 615 ms nos dois casos. O primeiro acesso (partida, SW, chave e registro) custou de 0,6 a 5 s, uma vez por navegador.
