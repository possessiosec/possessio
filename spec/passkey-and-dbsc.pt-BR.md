# Módulos de passkey e DBSC

[English](passkey-and-dbsc.md) · **Português (Brasil)**

> Rascunho 0.1.1 · 2026-11-28 · `possessio-passkey` 0.1 implementado (§2.1); `possessio-dbsc` só especificação. As regras de módulo de `possessio-passkey` e `possessio-dbsc` usam os IDs de um dígito `BK-W1..W9` e `BK-D1..D9`. Como a suíte de adoção os implanta na frente de sistemas legados está em [suite/web-and-passkey.pt-BR.md](suite/web-and-passkey.pt-BR.md) (`BK-W10+`, `BK-D10+`). Versões em espanhol e chinês simplificado pendentes; o inglês prevalece.
> Base: W3C WebAuthn Level 3, RFC 9449 (§10, `dpop_jkt`), RFC 7636 (PKCE), RFC 9470 (step-up), rascunho W3C WICG Device Bound Session Credentials (DBSC).

## 1. O que cada prova responde

| Pergunta | Provado por | Nunca por |
|---|---|---|
| Quem é o usuário? | Passkey | Chave de aparelho |
| Que aparelho é este? | Chave DPoP (e, com mTLS, o certificado de cliente) conferida no cadastro de aparelhos | Passkey (pode estar sincronizada em qualquer aparelho da conta) |
| Esta sessão do navegador continua no computador que fez login? | Chave DBSC | Cookie de sessão |

Os módulos mantêm as três separadas e só as juntam no servidor.

## 2. `possessio-passkey`

O módulo não implementa WebAuthn: registro e verificação da asserção ficam com o provedor de identidade ou com uma biblioteca de WebAuthn dedicada. Ele acrescenta as regras que amarram o login com passkey à chave do aparelho.

| ID | Regra |
|---|---|
| BK-W1 | O app faz login pelo navegador do sistema (ou pela sessão de autenticação da plataforma) com PKCE e o parâmetro `dpop_jkt` igual ao thumbprint da chave DPoP da sessão (BK-J3). |
| BK-W2 | O código de autorização só é resgatado com proof DPoP cujo `jkt` seja o `dpop_jkt` do pedido de autorização; outra chave, ou nenhum proof, é recusado. |
| BK-W3 | Passkey nunca vale como prova de aparelho. Token emitido depois de login com passkey num aparelho não cadastrado para o usuário só tem o escopo de matrícula até a matrícula terminar. |
| BK-W4 | Step-up para operação sensível usa desafio WebAuthn novo, ligado ao `jkt` da sessão e a um hash da operação; a asserção é aceita uma vez, com verificação do usuário, junto com proof DPoP da mesma chave. |
| BK-W5 | Cadastrar uma passkey exige sessão ligada a aparelho cadastrado e step-up, e avisa os outros aparelhos e canais do usuário. |
| BK-W6 | Metadados da passkey (flags de elegibilidade e estado de backup, AAGUID, idade da credencial) são sinal de risco, não prova de aparelho; falta de atestação sozinha não é recusa. |
| BK-W7 | Revogar um aparelho não remove passkeys, e remover uma passkey não revoga aparelhos. |
| BK-W8 | Erros e logs nunca levam a asserção WebAuthn, o desafio nem o código de autorização. |
| BK-W9 | A operação a que o step-up se liga (BK-W4) é identificada pelo hash de operação do §2.1, calculado pelo servidor a partir da requisição que vai executar, nunca recebido do cliente. |

### 2.1 Formatos (`possessio-passkey` 0.1)

Comuns aos clientes Swift e Kotlin e ao servidor (gate e integração JVM), testados contra `spec/vectors/passkey.json` (gerado por `bun tools/vectors/passkey.ts`, independente das três implementações).

- **Percent-encoding.** Todo valor de query e de formulário é UTF-8 com percent-encoding da RFC 3986: os caracteres não reservados `A-Z a-z 0-9 - . _ ~` ficam, qualquer outro byte vira `%XX` com hexadecimal maiúsculo (espaço é `%20`, nunca `+`).
- **PKCE (RFC 7636).** O cliente gera `code_verifier` = base64url de 32 bytes aleatórios (43 caracteres). Um verifier só é aceito com 43 a 128 caracteres do conjunto não reservado. `code_challenge` = base64url(SHA-256(ASCII(`code_verifier`))) e `code_challenge_method` é sempre `S256`; `plain` nunca é enviado nem aceito.
- **`state`.** base64url de pelo menos 16 bytes aleatórios, novo a cada pedido.
- **Pedido de autorização (BK-W1).** O endpoint é URL `https` absoluta sem fragmento. O cliente acrescenta, nesta ordem, `response_type=code`, `client_id`, `redirect_uri`, `scope` (omitido quando vazio), `state`, `code_challenge`, `code_challenge_method=S256` e `dpop_jkt`, unidos por `&` (depois de `?`, ou de `&` quando o endpoint já tem query). `dpop_jkt` é o thumbprint de 43 caracteres da chave DPoP da sessão (BK-J3); endpoint cuja query já tenha um desses nomes é recusado.
- **Resposta de autorização.** O retorno só é aceito quando esquema, host, porta e caminho são os do `redirect_uri`, cada parâmetro aparece no máximo uma vez, `state` é o guardado e, quando o cliente foi configurado com o emissor, `iss` (RFC 9207) está presente e igual. Um parâmetro `error` devolve só esse código de erro; senão `code` precisa existir e não ser vazio.
- **Pedido de token (BK-W2).** Corpo de formulário nesta ordem: `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier`, enviado com proof DPoP da mesma chave cujo thumbprint foi no `dpop_jkt`.
- **Hash da operação (BK-W9).** `op` = base64url(SHA-256(`I`)), onde `I` é o prefixo ASCII `possessio-op/1` seguido, para cada elemento de [método, caminho, nome₁, valor₁, …, nomeₖ, valorₖ], do seu tamanho em bytes UTF-8 em decimal, `:` e seus bytes UTF-8. O método é um token em maiúsculas (`A-Z`), o caminho começa com `/` e não tem query nem fragmento, os campos são ordenados pelos bytes UTF-8 dos nomes e nome repetido é recusado.
- **Desafio (BK-W4).** 32 bytes aleatórios, válido por no máximo 5 minutos (padrão 2), guardado com o propósito (`login`, `step_up`, `register`), o `jkt` do proof que o pediu e, no step-up, o hash da operação. Só é consumido depois que o verificador WebAuthn aceitou a asserção, para que uma asserção forjada não queime o desafio do usuário; divergência de chave ou de operação depois disso ainda o consome. Step-up exige verificação do usuário (`UV`).

## 3. `possessio-dbsc`

O módulo termina o DBSC no servidor: registro, refresh e o cookie curto vinculado.

| ID | Regra |
|---|---|
| BK-D1 | Depois de login bem-sucedido o servidor oferece o registro DBSC com desafio de uso único (≥ 16 bytes aleatórios, validade ≤ 5 min) e a lista de algoritmos aceitos. |
| BK-D2 | O registro é um JWT assinado por uma chave nova que o navegador gerou para esta sessão; o servidor confere a assinatura com a chave pública do registro, confere o desafio e guarda o thumbprint da chave com a sessão. |
| BK-D3 | Sessão vinculada é autorizada por um cookie curto (prefixo `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` ou mais estrito, validade padrão de 10 min). O cookie de sessão longo sozinho nunca autoriza uma requisição depois que a sessão foi vinculada. |
| BK-D4 | O refresh responde a um desafio novo com JWT assinado pela chave **registrada**; uma chave apresentada no pedido de refresh nunca é aceita como referência. |
| BK-D5 | Logout, troca de senha, revogação do aparelho e expiração da sessão revogam a sessão DBSC; sessão revogada não faz refresh. |
| BK-D6 | Algoritmos: ES256, e RS256 com RSA ≥ 2048 bits (navegadores e TPMs costumam usar RSA). Nunca `none`, HMAC ou outro algoritmo. É o único lugar da Possessio em que RS256 é aceito para chave de cliente. |
| BK-D7 | Os nomes no fio (cabeçalhos, endpoints, membros JSON) seguem a versão do rascunho DBSC fixada na matriz de compatibilidade e **não estão verificados** contra o rascunho atual até essa versão ser fixada. |
| BK-D8 | A chave DBSC prende a sessão a um computador, não a uma pessoa: malware nesse computador pode usá-la ali mesmo. Operações sensíveis continuam exigindo step-up (BK-W4). |
| BK-D9 | Navegador que guarda a chave DBSC em software (sem TPM ou enclave seguro) é registrado como garantia menor na telemetria. |

## 4. Critérios de aceite

1. Código pedido com `dpop_jkt = A` e resgatado com proof da chave `B` é recusado (BK-W2).
2. Login com passkey em aparelho não cadastrado só dá o escopo de matrícula (BK-W3).
3. Asserção de step-up repetida para outra operação, ou com outra chave, é recusada (BK-W4, BK-W9).
4. Refresh DBSC assinado por chave diferente da registrada é recusado (BK-D4).
5. Cookie de sessão longo copiado para de funcionar quando o cookie curto vence (BK-D3, BK-D4).
6. Depois do logout, o refresh da mesma sessão DBSC é recusado (BK-D5).
