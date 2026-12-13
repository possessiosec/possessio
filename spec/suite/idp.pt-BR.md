# Integração com provedor de identidade

[English](idp.md) · **Português (Brasil)**

> Rascunho 0.2.0 · 2026-11-28 · formatos de fio incluídos (BK-I14, I24, I25, I43..I45). Decisão: [S-0004](adr/S-0004-idp-extensions-minimal.pt-BR.md). As marcas de evidência seguem a regra do projeto: **confirmado** (código ou teste), **provável**, **não verificado**.

> **Opcional.** A instalação padrão não roda Keycloak: o gate verifica a passkey, o `possessio-enroll` cadastra o aparelho, o token vem do IdP do cliente e o gate prende o aparelho em toda chamada ([S-0018](adr/S-0018-reonboard.pt-BR.md) variante 1A, §4 abaixo). Este documento vale quando a instalação escolhe o Keycloak (`install.sh apply --idp keycloak`).

## 1. Por quê

O provedor de identidade emite o token que o gate verifica. Por isso, ele deve emitir o token vinculado à chave do dispositivo (`cnf.jkt`) e deve saber qual certificado se apresentou em `/token`. IdPs prontos acertam parte disso de forma incorreta, como mostrou o laboratório:

- O Keycloak 26.4 não lê o XFCC do Envoy. Ele lê o certificado de `x-ssl-client-cert` e `ssl-client-verify` por meio do seu lookup provider do nginx (**confirmado**, teste de laboratório).
- Um IdP alcançável por qualquer caminho que não seja o edge emite um token vinculado a certificado para um certificado injetado nesse header (**confirmado**, teste ofensivo de laboratório).
- O Keycloak não coloca `cnf.jkt` e `cnf.x5t#S256` no mesmo token, e o vínculo de certificado dele é tudo ou nada por client (**confirmado**, teste de laboratório).

As extensões corrigem os dois primeiros problemas mudando **de onde** o certificado vem, e vinculam o dispositivo no servidor em vez de depender do terceiro.

## 2. `possessio-keycloak` (`BK-I`)

Um único JAR, implantado em `providers/`, com cada funcionalidade habilitada separadamente. Tem como alvo o Keycloak 26.x. Cada release lista as versões do Keycloak testadas.

### Certificado a partir de uma asserção assinada do edge

| ID | Regra |
|---|---|
| BK-I10 | Um provider `X509ClientCertificateLookup` chamado `possessio` lê o certificado do cliente de um header `Possessio-Edge-Cert` que contém um JWS assinado pelo edge (ou pelo gate) com `x5t#S256`, o certificado leaf, `iat`, `exp` ≤ 30 s e o id da requisição. |
| BK-I11 | O provider verifica a assinatura contra um JWKS configurado, a expiração, o hash do certificado contra `x5t#S256`, e rejeita a reutilização do id da requisição. Qualquer falha significa "sem certificado", nunca "certificado aceito". |
| BK-I12 | Headers brutos como `x-ssl-client-cert`, `ssl-client-cert` ou XFCC são ignorados por este provider, mesmo quando presentes. |
| BK-I13 | Os endpoints do Keycloak continuam alcançáveis apenas pelo edge (regra de rede). A asserção assinada é uma segunda camada, não uma substituição. |
| BK-I14 | Formato da asserção: JWS compacto, header `alg` `ES256`, `typ` `possessio-edge-cert+jwt`, `kid`, sem `crit`; claims `x5c` (array com exatamente o certificado folha, DER em base64 padrão), `x5t#S256` (SHA-256 desse DER em base64url), `iat`, `exp` (`exp - iat` ≤ 30 s, tolerância de relógio ≤ 5 s), `rid` (id da requisição, de uso único durante a vida da asserção, no cluster inteiro) e `iss` quando a implantação configura um. O resultado verificado fica guardado até o fim da requisição, então uma segunda consulta na mesma requisição não conta como reuso. |

### Vínculo do dispositivo em `/token`

| ID | Regra |
|---|---|
| BK-I20 | Um executor de client policy `possessio-device-binding` roda no endpoint de token para os clients configurados. Ele exige um proof DPoP (suporte DPoP próprio do Keycloak, GA **provável** na 26.x, a ser fixado na matriz de compatibilidade) e pergunta ao gate se o `jkt` do proof pertence a um dispositivo ativo do usuário. |
| BK-I21 | Resultados: registrado → token emitido com `cnf.jkt`. Não registrado e enrollment permitido para este client → token emitido com escopo restrito (apenas `enroll`). Revogado → recusado. O executor nunca emite um token de escopo completo para uma chave desconhecida. |
| BK-I22 | Quando há uma asserção de certificado assinada (BK-I10), o executor envia também o seu `x5t#S256`, e o gate registra `device_id ↔ jkt` para esse `sub` (BK-A31). |
| BK-I23 | O client não usa o vínculo de certificado do Keycloak (`tls_client_certificate_bound_access_tokens` off). O vínculo é com o dispositivo, por meio do registro, e `cnf.x5t#S256` não é exigido. |
| BK-I24 | Chamada de vínculo: `POST /v1/device-binding` no listener interno do gate, corpo JSON `{"sub", "jkt", "client_id", "x5t#S256"?}`, autenticada por mTLS ou por corpo assinado (BK-I43). A resposta é HTTP 200 com `{"status": "registered" \| "unregistered" \| "revoked" \| "mismatch", "device_id"?}`; `mismatch` quer dizer que a chave ou o certificado pertence a outro usuário ou a outro aparelho. Qualquer outro status, corpo, timeout ou erro de conexão é "indisponível" e o token é recusado (BK-I50). A chamada também é a observação de vínculo da BK-A30. |
| BK-I25 | O escopo só de matrícula é aplicado por um protocol mapper `possessio-binding-scope` ligado aos mesmos clients: ele troca o `scope` do access token pelo escopo de matrícula (padrão `enroll`), a menos que o executor tenha registrado "registered" nesta requisição. Assim, um grant que o executor não viu nunca gera token de escopo completo. No refresh o executor roda de novo, então um aparelho matriculado depois do login recebe o escopo completo no refresh seguinte. O mapper grava o `jkt` na sessão do usuário para a BK-I41. |

### Passkey vinculada à chave da sessão

| ID | Regra |
|---|---|
| BK-I30 | Um authenticator de browser flow `possessio-passkey` envolve o authenticator WebAuthn passwordless do Keycloak (não o reimplementa). Ele permite a etapa de passkey apenas quando a requisição de autorização trouxe `dpop_jkt`, e armazena esse `jkt` junto com a sessão de autenticação. |
| BK-I31 | O código de autorização emitido após uma etapa de passkey só pode ser resgatado com um proof DPoP do mesmo `jkt`. Divergência é recusada. |
| BK-I32 | Registrar uma nova passkey exige uma sessão autenticada vinculada a um dispositivo registrado, mais step-up (`BK-W20`). O authenticator gera um evento de usuário e um hook de notificação no registro. |
| BK-I33 | O token registra a etapa de passkey em `amr` (valores acordados por implantação), para que o gate possa exigi-la por rota. |

### Eventos de revogação

| ID | Regra |
|---|---|
| BK-I40 | Um event listener encaminha logout, usuário desabilitado, credencial removida e troca de senha ao webhook do registro, assinado e com novas tentativas com backoff. Falha de entrega dispara um alarme. |
| BK-I41 | Um recurso de realm `possessio-events` recebe "dispositivo revogado" do registro e revoga as sessões e os refresh tokens do usuário vinculados a esse `jkt`. |
| BK-I42 | Os webhooks nos dois sentidos são autenticados por mTLS ou por corpo assinado com chave rotativa. Nenhum dos dois aceita chamadas não autenticadas. |
| BK-I43 | Corpo assinado: header `Possessio-Signature: t=<segundos unix>,kid=<id da chave>,v1=<base64url HMAC-SHA256(chave, t + "." + corpo)>`, chaves de no mínimo 32 bytes, a chave atual e a anterior aceitas durante uma troca, `t` a até 300 s do relógio de quem recebe. A comparação é em tempo constante. |
| BK-I44 | Os eventos de saída são JSON `{"event", "event_id", "realm", "sub", "at"}`, com `event` igual a `logout`, `user_disabled`, `user_deleted`, `credential_removed` ou `password_changed`; não levam token, senha, dado de credencial nem dado pessoal. A entrega é assíncrona (fora do caminho do login), repetida com espera exponencial e, depois da última tentativa, gera alarme (`possessio.alarm=webhook_delivery_failed`). |
| BK-I45 | `POST /realms/{realm}/possessio-events/device-revoked` recebe `{"event": "device_revoked", "event_id", "sub", "jkt", "device_id"}`, assinado (BK-I43); um `event_id` já visto é confirmado e não é aplicado duas vezes. Ele encerra as sessões do usuário (online e offline) cujo `jkt` gravado é igual, o que invalida os refresh tokens delas, e responde `{"revoked_sessions": n}`. Uma chamada sem assinatura, com assinatura errada, velha ou malformada é recusada com 401 ou 400 e não muda nada. |

### Restrições

| ID | Regra |
|---|---|
| BK-I50 | As extensões não adicionam dependência ao Keycloak além de `possessio-server` e não fazem chamada de rede no caminho crítico do login, exceto a verificação de vínculo no gate (BK-I20), com timeout de 500 ms que falha fechado. |
| BK-I51 | O enrollment (attestation, CSR, emissão) não fica dentro do Keycloak. Uma facade de enrollment hospedada no Keycloak é possível mais tarde, apenas com um ADR próprio. |

## 3. Critérios de aceite

1. Um `x-ssl-client-cert` forjado enviado ao Keycloak nunca produz um token vinculado a certificado. Apenas um `Possessio-Edge-Cert` válido produz (BK-I10..I13).
2. `/token` com uma chave DPoP não registrada retorna um token apenas `enroll` ou uma recusa, nunca um token completo (BK-I21).
3. Um código obtido após uma etapa de passkey não pode ser resgatado com outra chave (BK-I31).
4. Revogar um dispositivo no registro encerra suas sessões no Keycloak dentro da janela de novas tentativas do webhook (BK-I41).

## 4. Outros provedores de identidade

Adaptadores futuros, depois do Keycloak. O que cada um consegue suportar ainda não foi verificado. A tabela é o plano de investigação, não uma promessa.

| Capacidade | Auth0 | Okta | Microsoft Entra ID |
|---|---|---|---|
| Access tokens vinculados a DPoP | **provável** (suporte a DPoP anunciado) | **provável** (DPoP para authorization servers customizados) | **não verificado** |
| Hook em `/token` para checar o vínculo do dispositivo | Actions (**provável**) | Token inline hook (**provável**) | Custom claims provider / authentication extensions (**não verificado**) |
| Passkey vinculada a `dpop_jkt` | **não verificado** | **não verificado** | **não verificado** |
| Certificado a partir de asserção assinada do edge | Não se aplica (hospedado; mTLS no edge do fornecedor) | Idem | Idem |

Quando o IdP hospedado não consegue vincular o dispositivo em `/token`, o gate ainda faz o vínculo em toda chamada de API (BK-S5), e o escopo apenas de enrollment é aplicado (enforce) pelo gate em vez do IdP.
