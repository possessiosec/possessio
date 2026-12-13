# Conceitos

[English](../concepts.md) · **Português (Brasil)** · [Español](../es/concepts.md) · [简体中文](../zh-Hans/concepts.md)

## O problema: token bearer funciona para quem estiver com ele

Um access token OAuth comum é um token bearer. Quem o obtiver, de um log, de um proxy, de um backup, de um malware no aparelho ou de um intermediário comprometido, consegue reaproveitá-lo de qualquer máquina até ele vencer. O refresh token alonga essa janela.

Tokens restritos ao remetente (sender-constrained) fecham essa brecha. O servidor de autorização registra, dentro do token, qual chave o cliente legítimo tem. O servidor de recurso então recusa o token se a requisição não provar também a posse dessa chave. Um token roubado não serve em outro aparelho nem com `curl`.

O Possessio implementa as duas formas padronizadas de fazer isso e deixa ligar cada uma de forma independente.

## Camada 1: DPoP (RFC 9449)

O aparelho guarda um par de chaves EC P-256, gerado em hardware quando houver (Secure Enclave nas plataformas Apple, StrongBox ou TEE no Android). A chave privada não pode ser exportada.

Em **cada requisição HTTP**, o cliente assina um JWT curto, o *proof DPoP*, e o envia no cabeçalho `DPoP`:

```text
Header  {"alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":"…","y":"…"},"typ":"dpop+jwt"}
Claims  {"ath":"…","htm":"GET","htu":"https://api.example.com/v1/accounts","iat":1764220800,"jti":"…","nonce":"…"}
```

| Claim | Significado |
|---|---|
| `jti` | ID único, novo em cada envio, inclusive nas repetições |
| `htm` | Método HTTP, em maiúsculas |
| `htu` | URL de destino sem query nem fragmento, normalizada (veja abaixo) |
| `iat` | Momento de emissão em segundos, corrigido pelo relógio do servidor |
| `ath` | `base64url(SHA-256(access token))`, presente quando um token é enviado |
| `nonce` | Último `DPoP-Nonce` que o servidor mandou para esta origem, se houver |

O **thumbprint da JWK** (`jkt`, [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) é o `base64url(SHA-256)` do JSON canônico da chave pública. Quando o cliente pede um token com proof, o servidor de autorização grava `cnf.jkt` no token. A partir daí:

- as requisições mandam `Authorization: DPoP <token>` (não `Bearer`) e um proof novo;
- o servidor de recurso confere a assinatura do proof, que `htm`/`htu` batem com a requisição, que o `iat` é recente, que o `jti` não foi visto antes, que o `ath` bate com o token e que o `jkt` da chave do proof é igual ao `cnf.jkt` do token.

O DPoP é HTTP puro. Ele passa por balanceadores, WAFs e API gateways sem mudança, o que o torna a camada mais barata de implantar.

### Normalização do `htu`

Cliente e servidor precisam calcular o mesmo `htu`, ou toda requisição falha. O Possessio aplica uma regra só em todo lugar (regra `BK-P5` da spec): esquema e host em minúsculas, porta padrão removida (443 para https, 80 para http), caminho exatamente como enviado (sem decodificar, sem juntar barras), caminho vazio vira `/`, sem query, sem fragmento.

O servidor precisa comparar com a URL **pública** que o cliente usou, não com a URL interna depois que os proxies a reescreveram. Veja [Requisitos de servidor](server-requirements.md#2-servidor-de-recurso-ou-gateway).

### Nonces

O servidor pode exigir no proof um nonce escolhido por ele, o que limita por quanto tempo um proof calculado antes continua útil. O servidor responde `401` com `WWW-Authenticate: DPoP error="use_dpop_nonce"` (ou `400 {"error":"use_dpop_nonce"}` no token endpoint) e um cabeçalho `DPoP-Nonce`. O cliente guarda o nonce por origem (esquema + host + porta) e repete uma vez com um proof novo. O Possessio faz isso sozinho e atualiza o nonce guardado a partir de qualquer resposta que traga `DPoP-Nonce`.

### Correção do relógio

O relógio do aparelho costuma estar errado. O Possessio lê o cabeçalho `Date` de cada resposta e mantém um deslocamento, então o `iat` sai no horário do servidor. Se o servidor recusar um proof com `invalid_dpop_proof` e o `Date` tiver mudado o deslocamento em pelo menos o limite (5 segundos por padrão), o cliente repete uma vez.

## Camada 2: tokens vinculados ao certificado via mTLS (RFC 8705)

O aparelho guarda um segundo par de chaves, também em hardware, e um certificado X.509 de curta validade emitido pela sua CA de dispositivos. O certificado é apresentado como certificado de cliente no handshake TLS.

A forma recomendada de amarrar o aparelho à sessão fica no servidor: um cadastro de aparelhos guarda o certificado do aparelho e os `jkt` DPoP registrados, e o servidor de recurso confere os dois em cada requisição (`DeviceBinding.check`). Opcionalmente, quando o token é emitido numa conexão com autenticação mútua, o servidor de autorização também pode gravar `cnf.x5t#S256 = base64url(SHA-256(certificado DER))` no token, e o servidor de recurso compara com o certificado visto no handshake.

O mTLS acrescenta o que o DPoP sozinho não dá: a borda pode recusar aparelhos desconhecidos antes de ler qualquer HTTP, e revogar um certificado corta o aparelho já na camada TLS. Em troca, ele exige muito mais infraestrutura: uma PKI, um serviço de matrícula e uma borda que termine e repasse certificados de cliente. Veja [Requisitos de servidor](server-requirements.md).

## Camadas independentes, uma API

| DPoP | mTLS | Na rede | O token carrega |
|---|---|---|---|
| desligado | desligado | `Authorization: Bearer` (modo legado) | nada |
| ligado | desligado | `Authorization: DPoP` + cabeçalho `DPoP` | `cnf.jkt` |
| desligado | ligado | `Authorization: Bearer` + certificado de cliente | `cnf.x5t#S256` |
| ligado | ligado | as duas | `cnf.jkt`; opcionalmente também `cnf.x5t#S256`. Vínculo ao aparelho pelo cadastro no servidor (recomendado) |

**Padrão recomendado:** DPoP obrigatório, vínculo ao aparelho no cadastro do servidor pelo `jkt` registrado e `cnf.x5t#S256` como camada extra opcional. Veja [Requisitos de servidor](server-requirements.md#padrão-recomendado-dpop-obrigatório-vínculo-ao-aparelho-no-servidor).

O mesmo objeto cliente recebe uma seção opcional de DPoP e uma seção opcional de mTLS. Dá para entregar o DPoP primeiro e acrescentar o mTLS depois sem mudar as chamadas. Veja [Rollout](rollout.md).

## O que cada camada prova

O DPoP prova a posse de uma chave. Ele não prova que o app é legítimo, que o usuário está presente nem que o usuário quis aquela operação. Cada uma dessas perguntas tem seu próprio mecanismo:

| Pergunta | Quem responde | O que não responde |
|---|---|---|
| **Posse**: a requisição foi feita com a chave do aparelho cadastrado? | A prova DPoP (e o certificado do aparelho via mTLS) ligada ao token e ao cadastro de aparelhos | Se o aparelho está nas mãos de um atacante |
| **Integridade**: é o app verdadeiro num aparelho verdadeiro? | Atestação da plataforma na matrícula (App Attest, Android Key Attestation e Play Integrity), verificada pelo servidor. A chave de atestação não é a chave DPoP | O que o app faz depois da matrícula |
| **Presença**: o usuário está aqui agora? | Passkey com verificação do usuário (step-up) | Se o usuário leu o que aprovou |
| **Intenção**: esta é a operação que o usuário aprovou? | Step-up ligado ao hash da operação (método, caminho e campos declarados), calculado pelo servidor a partir da requisição que vai executar | Campos que ficaram fora do hash da operação |

**O corpo não é assinado pelo DPoP.** A prova cobre método, URL, horário, um identificador único e o hash do token de acesso, não o corpo da requisição. Nas rotas em que o corpo carrega a decisão (valor, conta de destino, novo telefone), declare esses campos no hash da operação para que o step-up os cubra ([passkey-and-dbsc.md](../../spec/passkey-and-dbsc.md), BK-W4, BK-W9). Uma assinatura sobre a mensagem inteira (HTTP Message Signatures, RFC 9421, com Content-Digest, RFC 9530) não faz parte do Possessio hoje.

**Um app comprometido vira oráculo de assinatura.** Em aparelho com root ou jailbreak, ou com o app instrumentado, o atacante não copia uma chave de hardware, mas pode pedir que ela assine. A posse passa a provar o aparelho, não a pessoa nem a intenção. Por isso operações sensíveis pedem o step-up acima, e a atestação é conferida na matrícula.

## Chaves e seus ciclos de vida

| Chave | Criada | Destruída | Guardada |
|---|---|---|---|
| Chave DPoP | No início de cada login | No logout, ou quando um novo login começa | Secure Enclave, ou StrongBox/TEE |
| Chave mTLS | A cada geração de certificado (matrícula e cada renovação) | Depois que a geração seguinte é instalada, na revogação ou na troca de usuário | Secure Enclave, ou StrongBox/TEE |

As duas chaves nunca são compartilhadas (`BK-K4`). As chaves não exigem autenticação do usuário a cada uso (`BK-K3`): a biometria fica no fluxo de login do app, não em cada assinatura.

Toda chave informa onde de fato está por `KeyProtection` (`secureEnclave`/`software` na Apple, `STRONGBOX`/`TRUSTED_ENVIRONMENT`/`SOFTWARE` no Android). Mande isso para a telemetria e decida o que fazer com aparelhos que só têm chave em software.

## Como é uma requisição

```mermaid
sequenceDiagram
    participant App
    participant Lib as Possessio
    participant Edge as Borda (TLS)
    participant API as Servidor de recurso
    App->>Lib: data(for: request, accessToken)
    Lib->>Lib: proof = sign(htm, htu, iat, jti, ath, nonce)
    Lib->>Edge: handshake TLS (certificado de cliente, se houver mTLS)
    Lib->>Edge: Authorization: DPoP token, DPoP: proof
    Edge->>API: requisição + certificado de cliente repassado
    API->>API: valida o proof, confere cnf.jkt e o cadastro do aparelho (e cnf.x5t#S256, se houver)
    API-->>Lib: 401 use_dpop_nonce + DPoP-Nonce (às vezes)
    Lib->>Lib: guarda o nonce, proof novo (no máximo uma repetição)
    Lib->>Edge: repetição
    API-->>Lib: 200
    Lib-->>App: (data, response)
```

## O que a biblioteca garante no cliente

- Todo envio, inclusive a repetição, ganha proof e `jti` novos (`BK-C1`).
- No máximo uma repetição automática por chamada, só por `use_dpop_nonce` ou correção de relógio (`BK-C3`).
- `invalid_token` nunca é repetido pela biblioteca; renovar tokens é papel do app (`BK-C4`).
- Redirects não são seguidos com DPoP ligado, porque o proof foi assinado para a URL original (`BK-C5`).
- Corpos não reenviáveis (streams, corpos one-shot) desligam a repetição (`BK-C6`).
- Um cabeçalho `DPoP` definido pelo chamador é sempre substituído (`BK-C7`).
- A identidade mTLS é lida a cada handshake, então um certificado renovado passa a ser usado depois de `resetConnections()` (`BK-M1`).

## O que fica com o app e com o servidor

- Login, guarda e renovação de tokens. Use refresh single-flight em `invalid_token`.
- Atestação do app e do aparelho (App Attest, Play Integrity, Android Key Attestation). A biblioteca entrega a cadeia de atestação e o CSR; verificar é papel do servidor.
- A PKI de dispositivos e a emissão de certificados.
- Um cache de replay distribuído em produção.

## Glossário

| Termo | Significado |
|---|---|
| Proof | O `dpop+jwt` assinado, enviado no cabeçalho `DPoP` |
| `jkt` | Thumbprint SHA-256 da JWK da chave pública DPoP |
| `cnf` | Claim de confirmação do token, que indica a chave ou o certificado vinculado |
| `x5t#S256` | Thumbprint SHA-256 do certificado de cliente, em base64url |
| `ath` | Hash do access token, que amarra o proof a um token |
| XFCC | `x-forwarded-client-cert`, cabeçalho que muitas bordas usam para repassar o certificado de cliente |
| Geração | Um par de chave mTLS e certificado; a renovação cria uma geração nova |
| Anti-downgrade | Um token vinculado nunca passa como token bearer simples |
| Matrícula | Enrollment: emissão do primeiro certificado do aparelho, depois da atestação |
