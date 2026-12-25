# Requisitos de servidor

[English](../server-requirements.md) · **Português (Brasil)** · [Español](../es/server-requirements.md) · [简体中文](../zh-Hans/server-requirements.md)

Dentro do app, o Possessio se basta: cria e guarda as chaves, monta os proofs, trata nonce e relógio e faz o handshake mTLS. O que ele não consegue é decidir se um token está vinculado, emitir certificados ou conferi-los na borda. Esta página lista o que o seu backend precisa oferecer.

| Componente | Só DPoP | DPoP + mTLS |
|---|---|---|
| [1. Servidor de autorização (IdP)](#1-servidor-de-autorização-idp) | Obrigatório | Obrigatório |
| [2. Servidor de recurso ou gateway](#2-servidor-de-recurso-ou-gateway) | Obrigatório | Obrigatório |
| [3. PKI de dispositivos](#3-pki-de-dispositivos) | | Obrigatório |
| [4. Serviço de matrícula](#4-serviço-de-matrícula) | | Obrigatório |
| [5. Borda e terminação TLS](#5-borda-e-terminação-tls) | Repassar cabeçalhos | Obrigatório |

## 1. Servidor de autorização (IdP)

### Para o DPoP

- **Suporta a RFC 9449 no token endpoint**: aceita o cabeçalho `DPoP` em `authorization_code`, `refresh_token` e qualquer outro grant que os apps usem, valida o proof (mesmas regras do [§2](#2-servidor-de-recurso-ou-gateway)) e devolve `token_type: DPoP`.
- **Vincula o access token**: `cnf.jkt` nos access tokens JWT, ou na resposta de introspecção para tokens opacos.
- **Vincula o refresh token** dos clientes públicos (apps mobile são clientes públicos). A RFC 9449 §5 exige isso: o refresh precisa vir com proof da mesma chave. Sem isso, um refresh token roubado emite tokens novos para a chave do atacante.
- **Vincula o authorization code** quando possível, com `dpop_jkt` na requisição de autorização ou de PAR. O app obtém o valor por `publicJWK.thumbprint` (Swift) ou `publicJwk.thumbprint()` (Kotlin).
- **Responde erros no formato que o cliente entende**: `400 {"error":"invalid_dpop_proof"}` ou `{"error":"use_dpop_nonce"}` com o cabeçalho `DPoP-Nonce`.
- **Consegue exigir DPoP por cliente**, para que um cliente registrado como DPoP não obtenha tokens sem vínculo. Sem isso, a regra anti-downgrade no servidor de recurso é a única barreira.
- Manda o cabeçalho `Date` (quase todo servidor manda). Os clientes usam esse valor para corrigir o relógio.

### Para o mTLS

- **Suporta opcionalmente os tokens vinculados ao certificado da RFC 8705** (`tls_client_certificate_bound_access_tokens`), gravando `cnf.x5t#S256` a partir do certificado de cliente da requisição de token. Não é necessário no padrão recomendado abaixo, em que o vínculo ao aparelho fica no cadastro do servidor.
- **Conhece o certificado de cliente mesmo sem terminar o TLS.** Na maioria das implantações a borda termina o TLS, então o IdP precisa ler o certificado de um cabeçalho definido pela borda confiável, e só dela. Confira os formatos de cabeçalho que o seu IdP aceita (XFCC, PEM, PEM com URL encoding, DER em base64) e configure a borda para combinar.
- **Aceita o certificado do aparelho para autenticar o cliente ou só para o vínculo.** Apps mobile costumam manter `none` (PKCE) como autenticação de cliente e usar o certificado só para o vínculo; confira se o seu IdP permite essa combinação.

### Padrão recomendado: DPoP obrigatório, vínculo ao aparelho no servidor

O padrão recomendado é:

- **DPoP obrigatório** para os clientes do app: todo token traz `cnf.jkt`, e o anti-downgrade (`BK-S1`) vale em todas as fases;
- **vínculo ao aparelho no servidor**: um cadastro de aparelhos (id do aparelho, usuário, `jkt` DPoP registrados e o certificado quando o aparelho usa mTLS) gravado só pelo serviço de matrícula. O gateway ou a API confere que o `jkt` do proof está registrado para um aparelho ativo do `sub` do token (`DeviceBinding.check` no `possessio-server`, `BK-S5`), com cache curto invalidado na revogação e recusa quando o cadastro estiver fora do ar;
- **`cnf.x5t#S256` no token é opcional**, uma camada extra. Acrescente quando o seu IdP conseguir gravar `cnf.jkt` e `cnf.x5t#S256` no mesmo token. O anti-downgrade continua valendo: a partir do momento em que um token traz `cnf.x5t#S256`, ele nunca passa sem o certificado correspondente.

Esse padrão funciona com qualquer IdP que suporte a RFC 9449, mantém a revogação imediata (o cadastro é conferido em cada requisição) e não depende de suporte à RFC 8705 nem de como o IdP lê o certificado de cliente atrás da borda. O que ele não dá é um token amarrado, dentro dele mesmo, a um certificado específico; com mTLS ligado, o `DeviceBinding.check` ainda exige que o certificado apresentado seja o registrado. Registre essa decisão: ela faz parte do seu modelo de ameaças.

## 2. Servidor de recurso ou gateway

A validação pode ficar em cada API, num plugin de API gateway ou num sidecar. O `possessio-server` cobre isso no gate (Go) e na biblioteca da integração JVM; outras pilhas precisam implementar as mesmas regras ([`spec/README.pt-BR.md` §6](../../spec/README.pt-BR.md#6-validação-no-servidor)) e testar contra os vetores compartilhados.

Requisitos:

1. **Validar o proof** em toda requisição que usa o esquema `DPoP` ou carrega um token vinculado ao DPoP: assinatura, `typ`, `alg`, `htm`, `htu`, `iat`, `jti`, `ath`, `jkt`.
2. **Aplicar o anti-downgrade** em todas as fases do rollout (`BK-S1`): um token com `cnf.jkt` nunca passa como `Bearer`, e um token com `cnf.x5t#S256` nunca passa sem o certificado correspondente.
   No padrão recomendado, **conferir também o cadastro de aparelhos** em cada requisição (`BK-S5`): o `jkt` do proof registrado para um aparelho ativo do `sub` do token e, quando chegar um certificado de cliente, que ele seja o registrado.
3. **Usar o `htu` público** (`BK-S3`). Proxies reescrevem host, porta e caminho. Reconstrua a URL que o cliente usou a partir da configuração (a URL base pública da rota) ou de cabeçalhos de encaminhamento que só a sua borda pode definir. Nunca confie num `Host` vindo do cliente para isso.
4. **Compartilhar o cache de replay** entre todos os nós que atendem a mesma audiência. A operação `firstSeen` precisa ser atômica. Decida e documente o comportamento quando ele estiver fora do ar; prefira recusar.
5. **Compartilhar as chaves de nonce** entre os nós se usar `StatelessNonceService`, e trocá-las com sobreposição (`BK-S6`): o nonce carrega o id da chave, então publique `[nova, antiga]`, espere duas janelas e só então retire a antiga.
6. **Responder com os erros certos** (`BK-S2`): `401` + `WWW-Authenticate: DPoP error="invalid_dpop_proof"|"use_dpop_nonce"|"invalid_token", algs="ES384 ES256"`. Acrescente `DPoP-Nonce` ao pedir um nonce.
7. **Registrar logs com segurança** (`BK-S4`): motivo da recusa e `jkt`, nunca o proof, o token ou o certificado.
8. **Não redirecionar** endpoints protegidos por DPoP. Os clientes não seguem redirects com DPoP ligado.
9. **Sincronizar relógios** (NTP) em todos os nós que validam. As janelas de `iat` são de segundos.
10. **Verificar access tokens contra o JWKS do IdP com várias chaves** (`BK-S7`): um `kid` desconhecido dispara uma nova busca com limite de taxa, nunca uma recusa imediata e nunca uma aceitação sem chave. O `possessio-server` faz isso com o resolvedor de JWKS.
11. **Passar na suíte de contrato** (`BK-S8`): qualquer implementação, inclusive um plugin de gateway que embrulhe o Possessio, roda [`spec/contract/`](../../spec/contract/README.pt-BR.md) e obtém os mesmos resultados.

## 3. PKI de dispositivos

Uma CA dedicada, que emite um certificado por chave de aparelho. Não use uma CA de confiança pública, nem reaproveite a CA dos seus servidores.

| Tema | Recomendação |
|---|---|
| Hierarquia | Raiz offline, intermediária emissora online. A borda confia só na intermediária (ou na raiz, com name constraints) |
| Tipo de chave | EC P-256, igual às chaves dos aparelhos |
| Validade | Curta: de dias a poucas semanas. Validade curta reduz a dependência da revogação |
| Perfil | `keyUsage = digitalSignature`, `extendedKeyUsage = clientAuth`, sem a flag `CA`. Um SAN URI com identificador opaco do aparelho (por exemplo `urn:example:device:<id>`) ajuda em logs e cadastros |
| Subject | Vazio ou um CN pseudônimo. Nunca dado pessoal |
| Revogação | CRL ou OCSP que a sua borda consiga consumir de fato. Teste o formato exato: algumas bordas recusam CRLs com extensões que não suportam, o que pode derrubar todos os handshakes |
| Emissão | Só pelo serviço de matrícula, nunca por chamada direta dos aparelhos |
| Auditoria | Registre toda emissão, renovação e revogação com aparelho, usuário e resultado da atestação |

A biblioteca gera um CSR com subject vazio (ou só CN), SPKI P-256, atributos vazios e `ecdsa-with-SHA256` (`BK-M4`), ou SPKI P-384 com `ecdsa-with-SHA384` (`BK-CA07`). A CA precisa aceitar esse perfil e definir todas as extensões por conta própria.

## 4. Serviço de matrícula

Um endpoint autenticado que transforma um CSR em certificado depois de provar que a chave está num aparelho genuíno, rodando o seu app genuíno.

### Matrícula

1. O usuário está logado. A própria chamada de matrícula é protegida por DPoP.
2. O servidor emite um **desafio** de uso único, amarrado à sessão.
3. O app cria a chave mTLS (com o desafio na Android Key Attestation), monta o CSR e reúne a atestação:
   - **iOS**: uma asserção do App Attest sobre o hash do CSR e o desafio.
   - **Android**: a cadeia da Key Attestation obtida por `attestationChain(alias)` e um token do Play Integrity.
4. O servidor verifica:
   - a autoassinatura do CSR e que a chave é P-256 com SHA-256 ou P-384 com SHA-384, nunca misturados;
   - a atestação: app e aparelho genuínos, desafio correto e (no Android) chave atestada igual à do CSR, com o nível de segurança esperado;
   - limites de taxa por usuário e por aparelho.
5. O servidor registra o aparelho (thumbprint do certificado, `jkt` DPoP se fizer sentido, usuário, resultado da atestação, nível de proteção da chave) e devolve a cadeia do certificado sem a raiz.

### Renovação

- O app renova antes do vencimento (por exemplo a dois terços da validade) com **chave nova e CSR novo**: uma geração nova, nunca uma nova assinatura da chave antiga.
- A requisição de renovação é autenticada pelo certificado atual (via mTLS) e pelo token DPoP.
- Depois do sucesso, o app chama `resetConnections` e renova o token.

### Revogação

- Revogue no logout de todos os aparelhos, na recuperação de conta, na perda do aparelho, em falha de atestação e na reinstalação.
- Publique na CRL/OCSP e atualize o cadastro de aparelhos. Com certificados de curta validade, recusar a renovação costuma ser a revogação efetiva mais rápida.

### Recuperação quando um invasor cadastrou primeiro

Com a autenticação reforçada desligada na primeira matrícula (`POSSESSIO_ENROLL_FIRST_DEVICE_STEP_UP=false`; o padrão é ligada), quem tem a senha pode cadastrar um aparelho antes do usuário. Com ela ligada, precisa também do segundo fator. Nos dois casos, o usuário passa a ser recusado com o cliente antigo, sem vínculo, em toda rota e em todo modo, e revogar o aparelho hostil não muda isso: aparelho revogado ainda conta como cadastro. Recupere nesta ordem:

1. No provedor de identidade: troque a credencial e revogue as sessões e os tokens da conta. É isso que para o invasor nas rotas que exigem só token vinculado; nelas o gate não consulta o aparelho.
2. Revogue o aparelho hostil (`devices.sh revoke ID` no servidor, ou `POST /v1/operator/devices/{id}/revoke`). Isso o para nas rotas que exigem aparelho.
3. O usuário entra de novo com autenticação reforçada e cadastra o próprio aparelho. Sem ela, ninguém cadastra outro aparelho nessa conta.

A sequência é exercitada por `TestRecoveryAfterHostileFirstEnrollment` (`go/gate/recovery_hostile_test.go`), com o serviço de matrícula, o cadastro de aparelhos e o gate reais.
## 5. Borda e terminação TLS

### Para o DPoP

O DPoP viaja em cabeçalhos HTTP. A borda precisa:

- repassar `DPoP`, `Authorization`, `DPoP-Nonce`, `WWW-Authenticate` e `Date` sem mudança;
- não remover nem juntar cabeçalhos `DPoP` repetidos;
- definir cabeçalhos de encaminhamento confiáveis (`X-Forwarded-Proto`, `X-Forwarded-Host` ou `Forwarded`) e sobrescrever qualquer valor vindo do cliente, para que o validador consiga reconstruir o `htu` público;
- não reescrever o caminho de um jeito que o validador não consiga desfazer.

### Para o mTLS

- **Exigir certificado de cliente** no hostname mTLS e validar a cadeia só contra a CA de dispositivos, com revogação.
- **Usar um hostname separado** para o mTLS (por exemplo `mtls-api.example.com`). Certificado de cliente opcional num hostname compartilhado faz versões antigas do app e navegadores falharem de forma imprevisível, e a retomada de sessão TLS pode levar a identidade errada.
- **Repassar o certificado** ao próximo salto num cabeçalho (XFCC com `Hash` e/ou `Cert`, ou um cabeçalho próprio). O IdP e o servidor de recurso precisam receber o certificado.
- **Apagar qualquer cópia recebida** desse cabeçalho em toda requisição vinda de fora. Um cabeçalho de certificado repassado que o cliente consiga definir é um bypass completo.
- **Deixar a origem acessível só pela borda**: mTLS entre borda e origem, ou uma allowlist de rede estrita. Se uma camada intermediária (WAF, application gateway, API manager) puder ser alcançada direto, ela também precisa recusar cabeçalhos forjados.
- **Preservar o cabeçalho em todas as camadas intermediárias.** Teste salto a salto: alguns gateways descartam cabeçalhos desconhecidos ou limitam o tamanho, e um certificado PEM completo tem cerca de 1 KB.

## Checklist

- [ ] O IdP emite `token_type: DPoP` com `cnf.jkt` e vincula os refresh tokens.
- [ ] O IdP consegue exigir DPoP por cliente.
- [ ] Cadastro de aparelhos conferido em cada requisição (`DeviceBinding.check`), cache invalidado na revogação, recusa quando fora do ar.
- [ ] (opcional, mTLS) O IdP grava `cnf.x5t#S256` a partir de um cabeçalho que só a borda pode definir.
- [ ] Os validadores aplicam o anti-downgrade em todas as fases.
- [ ] O `htu` é reconstruído a partir de valores confiáveis da borda.
- [ ] Cache de replay compartilhado e atômico; comportamento em falha decidido.
- [ ] Relógios sincronizados.
- [ ] (mTLS) CA de dispositivos, validade curta, CRL/OCSP funcionando na borda.
- [ ] (mTLS) A matrícula verifica a atestação e registra o aparelho.
- [ ] (mTLS) Hostname separado; a borda remove os cabeçalhos de certificado vindos de fora; a origem só é acessível pela borda.

Próximo: [Rollout](rollout.md).
