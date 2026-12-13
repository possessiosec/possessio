# Sequências

[English](sequences.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-27 · documento de design; quais componentes têm código está em [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). Cada sequência nomeia as regras que ela exercita.

## S1. Adotando uma API existente: off → monitor → enforce

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operador
    participant CLI as possessio CLI
    participant Cfg as Config / flags
    participant G as gate
    participant T as Telemetria
    Op->>CLI: init --adopt https://api.example.com --layout l1
    CLI->>Cfg: rota /v1/** mode=monitor, owner, expiry=+14d
    Note over G: monitor: toda verificação roda, nada é recusado<br/>exceto tokens vinculados sem proof (BK-X3)
    G->>T: motivos de would-deny por rota e versão do app
    Op->>CLI: doctor --probe
    CLI-->>Op: backend inacessível exceto pelo proxy? XFCC removido? CRL ok?
    Op->>Cfg: quando a parcela de proof válido ≥ gate: /v1/accounts mode=enforce
    Cfg->>G: config assinada, cache ≤ 60 s (BK-X6)
    Note over Cfg,G: expiração do monitor atingida → enforce + alarme (BK-X4)
```

## S2. Requisição pelo gate até um backend legado (DPoP + dispositivo + mTLS)

```mermaid
sequenceDiagram
    autonumber
    participant A as App (SDK)
    participant E as Envoy (TLS, mTLS)
    participant G as gate
    participant R as Redis
    participant Reg as Registro (cache ≤ 60 s)
    participant B as Backend legado
    A->>E: GET /v1/accounts<br/>Authorization: DPoP <token>, DPoP: <proof>, certificado do cliente
    E->>E: handshake, verificação de CRL, remove XFCC/Possessio-* do cliente
    E->>G: ext_authz check (XFCC vindo do handshake)
    G->>G: política da rota → proof → token (JWKS) → hash do certificado
    G->>Reg: jkt + certificado ativos para o sub?
    Reg-->>G: dispositivo D1 ativo
    G->>R: SETNX jti (após todas as verificações)
    R-->>G: novo
    G-->>E: allow + Possessio-Context (JWS, exp 30 s)
    E->>B: GET /v1/accounts + Possessio-Context (headers simples apenas como exceção com prazo)
    B->>B: verifica a assertion (htm, htu, exp, jti) com a biblioteca verifier
    B-->>A: 200
```

## S3. Login com passkey vinculado à chave do dispositivo, primeiro enrollment

```mermaid
sequenceDiagram
    autonumber
    participant A as App (SDK)
    participant Br as Navegador do sistema
    participant K as Keycloak + possessio-keycloak
    participant G as gate
    participant En as possessio-enroll
    participant CA as CA (step-ca)
    A->>A: nova chave DPoP para a sessão
    A->>Br: /authorize?…&code_challenge&dpop_jkt=J
    Br->>K: cerimônia de passkey (WebAuthn pelo Keycloak)
    K->>K: guarda J na sessão de autenticação (BK-I30)
    K-->>A: code (via redirect)
    A->>K: /token + DPoP proof (chave J)
    K->>K: jkt do proof == J? (BK-I31)
    K->>G: device-binding: J está registrado para o sub? (BK-I20)
    G-->>K: dispositivo desconhecido
    K-->>A: token cnf.jkt=J, scope=enroll (BK-I21)
    A->>En: challenge (DPoP J)
    En-->>A: challenge C
    A->>A: chave de hardware para mTLS, CSR, attestation sobre C
    A->>En: CSR + attestation + DPoP J
    En->>En: verifica attestation, step-up se o usuário já teve dispositivo (BK-A15)
    En->>CA: assina o CSR (provisioner apenas para enroll)
    CA-->>En: certificado (somente device_id)
    En->>En: grava no registro: dispositivo, sub, jkt J, serial (BK-A30)
    En-->>A: certificado
    A->>K: refresh em /token com mTLS + DPoP → escopo completo
```

## S4. Step-up com passkey para uma operação

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant G as gate
    participant W as Verificador WebAuthn (IdP)
    participant B as Backend legado
    A->>G: POST /v1/transfers {amount, to} + DPoP
    G->>G: a rota exige step-up; h = SHA-256(campos canônicos)
    G-->>A: 401 insufficient_user_authentication + challenge(jkt, h)
    A->>A: o app mostra a operação, depois passkey (UV obrigatório)
    A->>G: POST /v1/transfers {amount, to} + assertion + DPoP (mesma chave)
    G->>W: verifica a assertion
    W-->>G: válida, credencial do sub, UV=1
    G->>G: challenge não usado, jkt igual, h recalculado igual (BK-W12)
    G->>B: POST /v1/transfers + Possessio-Context (amr inclui o passo de passkey)
    B-->>A: 201
```

## S5. Propagação da revogação de dispositivo

```mermaid
sequenceDiagram
    autonumber
    participant U as Usuário / equipe de fraude
    participant En as possessio-enroll
    participant Reg as Registro
    participant CA as CA
    participant K as Keycloak
    participant G as gate
    participant E as Edge
    U->>En: revogar dispositivo D1
    En->>Reg: state=revoked (auditado)
    En->>CA: revogar serial
    CA->>E: CRL (≤ 1 h, sem IDP)
    Reg->>K: webhook de dispositivo revogado
    K->>K: encerra sessões e refresh tokens vinculados ao jkt (BK-I41)
    Note over G: cache do registro ≤ 60 s → D1 recusado no vínculo DPoP<br/>antes de a CRL chegar ao edge (BK-A40)
```

## S6. DBSC na frente de um app web legado

Veja [web-and-passkey.md §3](web-and-passkey.pt-BR.md).

## S7. Rotação da intermediária de dispositivos

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operador
    participant CA as CA
    participant E as Edges e gates
    participant Inv as Inventário
    Inv-->>Op: a intermediária I1 expira em 60 dias
    Op->>CA: cria I2 (chave em HSM)
    Op->>E: confiar em {I1, I2}
    Note over E: aguardar o tempo de vida de um certificado (30 d)
    Op->>CA: emitir a partir de I2
    Note over E: certificados de I1 são renovados para I2 em 30 d
    Op->>E: remover I1 após a expiração do último certificado dela
```

## S8. `possessio doctor --probe`

```mermaid
sequenceDiagram
    autonumber
    participant D as doctor
    participant E as Edge / proxy
    participant B as Backend (direto)
    D->>E: GET / com XFCC + Possessio-Context forjados (marcados Possessio-Doctor)
    E-->>D: recusado ou removido (verificar endpoint de echo no lab)
    D->>E: Bearer <token de lab com cnf.jkt>
    E-->>D: 401 (anti-downgrade)
    D->>B: conectar diretamente
    B--xD: sem rota (esperado)
    D->>E: Host: unknown.example
    E-->>D: recusado
    D-->>D: relatório + código de saída
