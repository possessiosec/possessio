# Passkey e DBSC na suíte

[English](web-and-passkey.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-27 · apenas design. Decisão: [S-0009](adr/S-0009-dbsc-terminated-at-gate.pt-BR.md). Os módulos `possessio-passkey` e `possessio-dbsc` estão especificados em [../passkey-and-dbsc.pt-BR.md](../passkey-and-dbsc.pt-BR.md) (`BK-W1..W9`, `BK-D1..D9`); esta página define apenas como a suíte os implanta na frente de sistemas que não têm nenhum dos dois.

## 1. Papéis

Uma passkey prova **o usuário**. Normalmente ela é sincronizada pela conta de nuvem do usuário e funciona em qualquer dispositivo dessa conta, então nunca prova **o dispositivo**. As chaves DPoP e mTLS da Possessio provam o dispositivo. O DBSC faz para um navegador o que o DPoP faz para um app: vincula uma sessão web a uma chave que o navegador mantém no dispositivo. A suíte mantém os três separados e os associa no servidor.

| Pergunta | Respondida por | Nunca por |
|---|---|---|
| Quem é o usuário? | Passkey (via WebAuthn do IdP) | Chave do dispositivo |
| Qual é este dispositivo? | Chave DPoP + registry; certificado de cliente | Passkey |
| Esta sessão do navegador ainda está no computador que fez o login? | Chave DBSC | Cookie de sessão |

## 2. Passkey (`BK-W`)

| ID | Regra |
|---|---|
| BK-W10 | O login com passkey passa pelo navegador do sistema com PKCE e `dpop_jkt`; o code só é resgatado com um proof dessa chave (BK-I30, BK-I31). |
| BK-W11 | Um login com passkey que termina em um dispositivo não registrado para aquele usuário só alcança o escopo de enrollment (BK-I21) e depois o enrollment com step-up (BK-A15). |
| BK-W12 | Step-up para uma operação sensível: o gate responde `401` com `error="insufficient_user_authentication"` (RFC 9470) e um challenge vinculado ao `jkt` da sessão e a um hash dos campos da operação; a assertion deve vir com um proof da mesma chave, para a mesma operação, uma única vez, com verificação do usuário. |
| BK-W13 | A lista de operações que exigem step-up é configuração do gate por rota, nunca decidida pelo cliente. |
| BK-W14 | Quarentena: passkey cadastrada há menos que o prazo de quarentena (configuração da implantação), usada em aparelho não cadastrado para o usuário, dá nível reduzido até o prazo vencer ou o usuário confirmar em outro aparelho cadastrado ou canal. Com o aparelho cadastrado, ou com a passkey mais velha que o prazo, o nível é pleno. |
| BK-W20 | Registrar uma nova passkey exige uma sessão vinculada a um dispositivo registrado mais um step-up emitido e aceito para a operação "cadastrar passkey deste usuário a partir deste dispositivo" (step-up aprovado para qualquer outra operação não conta, ST-14), e notifica todos os outros dispositivos e canais do usuário. |
| BK-W21 | Flags de backup (`BE`, `BS`), AAGUID e idade da credencial são sinais de risco repassados ao motor de risco da implantação; a ausência de attestation não é recusa por si só e nunca é prova de dispositivo. |
| BK-W22 | Perder um dispositivo revoga o dispositivo, não a passkey; remover uma passkey não revoga dispositivos. |
| BK-W30 | API legada com step-up: o backend não muda. Ele declara quais rotas e quais campos do corpo formam a operação; o gate calcula o hash e aplica o step-up antes de encaminhar. |

## 3. DBSC na frente de um app web legado

O app web continua emitindo seu próprio cookie de sessão. O gate termina o DBSC na frente dele e liga os dois.

| ID | Regra |
|---|---|
| BK-D10 | O gate é configurado com a(s) rota(s) de login do app, o nome do seu cookie de sessão e os caminhos protegidos. |
| BK-D11 | Quando uma resposta de uma rota de login define o cookie de sessão, o gate adiciona o header de registro DBSC com um challenge e os algoritmos aceitos. |
| BK-D12 | No registro, o gate armazena `hash(cookie de sessão do app) ↔ id da sessão DBSC ↔ thumbprint da chave ↔ sub` na tabela de sessões do registry e define o cookie curto do DBSC (`__Host-`, `Secure`, `HttpOnly`, padrão de 10 min). |
| BK-D20 | A cada requisição a um caminho protegido em `enforce`, o gate exige um cookie curto válido de uma sessão vinculada ao cookie do app apresentado; caso contrário, responde com o challenge de refresh do DBSC, sem nunca encaminhar a requisição. |
| BK-D21 | O refresh é verificado contra a chave **registrada**, nunca contra uma chave enviada na requisição. |
| BK-D22 | O primeiro vínculo vale: registrar uma chave DBSC para um cookie da aplicação que já tem sessão DBSC ativa (não revogada, não vencida) é recusado com `ALREADY_BOUND`, de modo que uma segunda oferta de registro obtida com o cookie roubado nunca troca a chave da vítima (ST-16, ST-492). Depois de logout ou expiração, um login novo pode vincular de novo. A checagem e a gravação são uma inserção condicional do armazenamento de sessões, então a regra vale também para vários gates sobre o mesmo armazenamento. |
| BK-D30 | O cookie de sessão do app, sozinho, nunca autoriza um caminho protegido em `enforce`, e depois que uma sessão foi vinculada ele também nunca a autoriza em `monitor` (BK-X3). |
| BK-D31 | Quando o app limpa seu cookie (logout), o gate revoga a sessão DBSC vinculada; o app também pode chamar o endpoint de revogação do gate. |
| BK-D40 | Navegadores sem DBSC são detectados por comportamento (nenhum registro dentro de uma janela após o login, padrão de 10 s), não por `User-Agent`. Em `enforce`, recebem uma página de "navegador não suportado" ou `403 {"error":"unsupported_browser"}` e nenhuma sessão completa; em `monitor`, passam e são contados. |
| BK-D41 | O formato de transmissão do DBSC segue a versão do draft fixada na matriz de compatibilidade; os nomes de headers e campos estão **não verificados** em relação ao draft atual até que essa versão seja fixada. |
| BK-D42 | Algoritmos: ES256, e RS256 com RSA ≥ 2048 bits apenas neste módulo (navegadores e TPMs comumente usam RSA). Nunca `none` nem HMAC. |

```mermaid
sequenceDiagram
    participant B as Navegador
    participant G as possessio-gate
    participant W as App web legado
    B->>G: POST /login (credenciais)
    G->>W: encaminha
    W-->>G: 302 + Set-Cookie: app_session
    G-->>B: 302 + Set-Cookie: app_session + header de registro DBSC (challenge)
    B->>G: POST /.possessio/dbsc/register (JWT assinado pela nova chave do navegador)
    G->>G: verifica, armazena hash(app_session) ↔ sessão ↔ chave
    G-->>B: 200 + Set-Cookie: __Host-psc (10 min)
    B->>G: GET /account (app_session + __Host-psc)
    G->>W: encaminha + Possessio-Context
    Note over B,G: 10 min depois
    B->>G: GET /account (app_session, cookie curto expirado)
    G-->>B: 401 + challenge de refresh DBSC
    B->>G: POST /.possessio/dbsc/refresh (JWT, chave registrada)
    G-->>B: 200 + novo __Host-psc
```

## 4. Critérios de aceitação

1. Um login com passkey cujo code é resgatado com outra chave DPoP é recusado (BK-W10).
2. Uma assertion de step-up reutilizada para outra operação ou outra chave é recusada (BK-W12).
3. O cookie de sessão do app web legado copiado para outro computador deixa de funcionar quando o cookie curto expira e não pode ser renovado lá (BK-D20, BK-D21).
4. Em `monitor`, uma sessão nunca vinculada passa e é contada; uma sessão vinculada sem seu cookie curto recebe um challenge (BK-D30, BK-D40).
5. O logout no app revoga a sessão DBSC (BK-D31).
