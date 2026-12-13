# Shared Signals para o IdP do cliente (CAEP)

[English](shared-signals.md) · **Português (Brasil)**

> Decisão [S-0059](adr/S-0059-shared-signals.pt-BR.md) (proposta). Regras `BK-SSF01` a `BK-SSF07`, ameaças ST-830 a ST-836. Código: `go/ssf`, `go/cmd/possessio-enroll/ssf.go`.

## 1. Por quê

Quando o cadastro revoga um aparelho (celular perdido, suspeita, administrador), o gate recusa as chaves dele na hora. O IdP do cliente não fica sabendo: refresh tokens e sessões web que ele emitiu seguem valendo até vencer. O OpenID Shared Signals Framework (SSF 1.0) e o perfil de avaliação contínua de acesso (CAEP 1.0) são o jeito padrão de avisar, e os grandes IdPs já recebem esses eventos.

## 2. O que sai

| Evento do cadastro | Evento CAEP | Efeito esperado no IdP |
|---|---|---|
| Aparelho revogado | `session-revoked`, `initiating_entity: system` | Encerrar as sessões e os refresh tokens do usuário |
| Aparelho matriculado | `credential-change`, `change_type: create`, `credential_type: x509` | Registrar que o usuário ganhou uma credencial de aparelho; pode avisar o usuário |

Cada evento é um Security Event Token (RFC 8417): JWT `typ: secevent+jwt`, ES256 com a chave referenciada em `POSSESSIO_SSF_KEY`, `iss` a origem pública do serviço de matrícula, `aud` o receptor, `sub_id` no formato `iss_sub` (emissor do IdP e `sub` do token dele), sem `exp`. A entrega é por push (RFC 8935) a cada receptor configurado.

Nada do aparelho sai: nem id, nem chave, nem certificado, nem nome.

## 3. Configuração

`possessio-enroll` com `POSSESSIO_SSF_CONFIG` (arquivo) e `POSSESSIO_SSF_KEY` (referência de `go/keys`; `generate` só no laboratório):

```json
{"issuer":"https://enroll.example.com","subjectIssuer":"https://idp.example.com","queueSize":1000,
 "receivers":[{"url":"https://idp.example.com/ssf/push","audience":"https://idp.example.com",
               "authorizationFile":"/etc/possessio/ssf-idp.token"}]}
```

O listener público serve `/.well-known/ssf-configuration` (metadados do transmissor) e `/.well-known/ssf-jwks.json` (a chave pública). Receber sinais do IdP fica para depois.

## 4. Regras

| Regra | Texto |
|---|---|
| BK-SSF01 | Cada SET é assinado em ES256 por uma chave de `go/keys` (KMS, Vault, KMS virtual); `typ` é `secevent+jwt`, não há `exp`, `jti` é aleatório e `aud` nomeia um receptor. |
| BK-SSF02 | O sujeito é `iss_sub` com o emissor do IdP e o `sub` do usuário; o evento não leva dado do aparelho. |
| BK-SSF03 | Revogação vira `session-revoked`; aparelho novo vira `credential-change` (`create`). Evento sem sujeito não sai. |
| BK-SSF04 | A entrega roda em segundo plano numa fila limitada (padrão 1000, no máximo 100000); cheia, descarta o mais antigo e conta. A entrega nunca trava nem desfaz a escrita no cadastro. |
| BK-SSF05 | Push só para receptor `https`, sem seguir redirecionamento, com TLS híbrido pós-quântico oferecido primeiro; até 6 tentativas com espera crescente (teto de 1 min); `400` do receptor é definitivo. Falhas são contadas. |
| BK-SSF06 | Desligado sem `POSSESSIO_SSF_CONFIG`. Com ele, arquivo inválido, receptor sem `https`, chave ausente ou `generate` fora do laboratório impedem o serviço de subir. O valor do `Authorization` do receptor vem de arquivo, nunca do JSON. |
| BK-SSF07 | Metadados e chave pública só para leitura (`GET`, `HEAD`); a chave privada nunca sai de `go/keys`. |

## 5. Limites

- Push é melhor esforço: uma queda longa do IdP pode perder eventos além da fila. O gate continua recusando o aparelho revogado por conta própria.
- O IdP precisa ser configurado como receptor (stream criado do lado dele, confiança no `jwks_uri`).
- Entrega por consulta (RFC 8936) e recebimento de eventos não estão implementados.

## 6. Ameaças

| ID | TB | STRIDE | Ameaça | Mitigação | Regras | P×I | Risco |
|---|---|---|---|---|---|---|---|
| ST-830 | TB3 | S | Alguém forja `session-revoked` para derrubar usuários, ou `credential-change` para confundir o IdP | SETs assinados com chave gerenciada; chave pública só na origem do próprio serviço | BK-SSF01, BK-SSF07 | 2×3 | Médio |
| ST-831 | TB3 | I | O token do receptor ou a configuração vazam por log ou pelo JSON | Token lido de arquivo, nunca registrado; JSON estrito | BK-SSF06 | 2×3 | Médio |
| ST-832 | TB3 | I | Os eventos revelam quais aparelhos o usuário tem | Só o sujeito e o evento; nenhum dado do aparelho | BK-SSF02 | 2×2 | Baixo |
| ST-833 | TB3 | D | IdP lento ou fora do ar deixa o cadastro lento ou enche a memória | Fila em segundo plano com teto, mais antigo descartado e contado | BK-SSF04 | 3×2 | Médio |
| ST-834 | TB3 | D | Falhas passageiras do receptor perdem uma revogação | Novas tentativas com espera; o gate recusa o aparelho revogado de qualquer jeito | BK-SSF05 | 3×2 | Médio |
| ST-835 | TB3 | I, T | Um redirecionamento manda os SETs (com o token do receptor) para outro host | Redirecionamento nunca seguido; só `https` | BK-SSF05 | 2×3 | Médio |
| ST-836 | TB3 | S | Um SET antigo repetido faz o IdP agir de novo | `jti` aleatório e `iat` em cada SET para a checagem de reuso do receptor | BK-SSF01 | 2×2 | Baixo |
