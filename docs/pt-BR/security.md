# Segurança e modelo de ameaças

[English](../security.md) · **Português (Brasil)** · [Español](../es/security.md) · [简体中文](../zh-Hans/security.md)

Esta página descreve o que o Possessio protege, contra quem e onde as garantias acabam. Para reportar uma vulnerabilidade, siga o [SECURITY.pt-BR.md](../../SECURITY.pt-BR.md). Não abra issue pública.

> A 0.1.0 é pré-lançamento e ainda não passou por auditoria de segurança externa.

## Ativos

| Ativo | Onde fica |
|---|---|
| Chave privada DPoP | Secure Enclave, ou StrongBox/TEE; software quando não há hardware |
| Chave privada e certificado mTLS | Igual, mais o certificado na Keychain ou no armazenamento do app |
| Access e refresh tokens | Armazenamento do app (fora da biblioteca) |
| Proofs | Montados a cada requisição, nunca guardados |
| Cache de replay, segredo do nonce | No servidor |
| Cabeçalho do certificado repassado | Entre a borda e a origem |

## Fronteiras de confiança

```mermaid
flowchart LR
    subgraph Aparelho
        App --> Lib[Possessio]
        Lib --> HW[(Secure Enclave / Keystore)]
    end
    Lib -- "TLS (+ cert. de cliente)" --> Edge[Borda]
    Edge -- "cabeçalho do certificado" --> GW[Gateway / API]
    Edge -- "cabeçalho do certificado" --> IdP
    GW --> RC[(Cache de replay)]
```

1. **Fronteira do hardware**: as chaves privadas nunca a atravessam. A assinatura acontece lá dentro.
2. **Aparelho até a borda**: a internet pública. Tudo aqui é visível para o atacante.
3. **Borda até a origem**: o cabeçalho do certificado repassado só é confiável na medida em que ninguém mais consegue alcançar a origem ou definir esse cabeçalho.

## Adversários

| Adversário | Capacidades | Coberto |
|---|---|---|
| Ladrão de token | Obtém um token de logs, proxies, backups, de um servidor comprometido ou de outro app | Sim: o token não serve sem a chave |
| Atacante na rede | Observa ou altera o tráfego (por exemplo, com uma CA maliciosa que o usuário instalou) | Sim, para replay e roubo de token; use pinning do servidor para a confidencialidade |
| Ladrão de proof | Captura um proof em trânsito ou num log | Em grande parte: `jti`, `iat`, `htm`/`htu`, `ath` e nonce limitam o reuso à mesma requisição, em segundos, uma vez |
| Clonador de app | Copia os dados do app para outro aparelho | Sim: as chaves não são exportáveis e não entram em backup |
| Malware em aparelho sem root | Roda como outro app | Sim: Keychain e Keystore isolam as chaves por app |
| Atacante com root/jailbreak e o app rodando | Faz hooking do app e pede assinaturas à chave | **Não.** A chave não sai do hardware, mas pode ser usada enquanto o atacante controla o aparelho. Chaves em software podem ser extraídas |
| Atacante que alcança a origem direto | Contorna a borda | **Não**, a menos que a implantação impeça (veja [Requisitos de servidor §5](server-requirements.md#5-borda-e-terminação-tls)) |

## Ameaças e mitigações

| # | Ameaça | Mitigação | Onde |
|---|---|---|---|
| T1 | Reusar um access token roubado em outro aparelho | `cnf.jkt` e/ou `cnf.x5t#S256`; proof ou certificado obrigatórios | Cliente, IdP, validador |
| T2 | Apresentar um token vinculado como `Bearer` (downgrade) | `TokenBinding.check` recusa em todas as fases (`BK-S1`) | Validador |
| T3 | Reusar um proof capturado | `jti` único por `jkt` na janela; janela do `iat`; nonce opcional do servidor | Validador, cache de replay compartilhado |
| T4 | Usar um proof em outra URL ou método | `htm` e `htu` conferidos contra a URL pública | Validador, cabeçalhos da borda |
| T5 | Usar um proof com outro token | O `ath` precisa bater | Validador |
| T6 | Forjar um proof com outra chave | Assinatura verificada; `jkt` igual a `cnf.jkt` | Validador |
| T7 | Confusão de algoritmo (`none`, `HS256`, chave privada embutida) | Só os algoritmos da lista configurada (padrão ES384 e ES256); a curva é fixada pelo `alg`, `jwk` pública, nessa curva, sem `d`; `crit` recusado | Validador |
| T8 | Diferenças entre parsers (membros duplicados, dados sobrando) | Parser JSON estrito | Validador |
| T9 | Envenenar o cache de replay com proofs inválidos | O `jti` só é gravado depois de todas as outras checagens, e a assinatura vem antes de nonce e cache (provado em Lean: `bad_signature_rejected_early`) | Validador |
| T10 | Refresh token roubado | Refresh token vinculado à chave DPoP | IdP |
| T11 | Cabeçalho de certificado forjado | A borda apaga cópias vindas de fora; origem acessível só pela borda | Implantação |
| T12 | Certificado antigo continua valendo depois da renovação ou revogação | Chave nova por geração; `resetConnections`; validade curta; CRL/OCSP | Cliente, PKI, borda |
| T13 | Matrícula de aparelho falso ou emulador | Atestação verificada antes da emissão; desafio amarrado à sessão | Serviço de matrícula |
| T14 | Relógio errado no aparelho causando falhas ou proofs longos | `iat` pelo relógio corrigido do servidor; uma repetição na correção de relógio | Cliente, validador |
| T15 | Loops infinitos de repetição | No máximo uma repetição por chamada; nunca em `invalid_token` | Cliente |
| T16 | Redirect leva proof e token para outro host | Redirects desligados com DPoP | Cliente |
| T17 | Segredos em logs e erros | Erros só com o motivo; log com `jkt`, nunca com proofs ou tokens | Todos |
| T18 | Chaves restauradas em outro aparelho ou depois de reinstalar | Itens `ThisDeviceOnly`; chaves do Keystore fora de backup; `ReinstallGuard` | Cliente |
| T19 | Cache de replay fora do ar | A implantação decide recusar | Implantação |

## Regras de projeto que protegem você

- Só os algoritmos configurados (padrão ES384 e ES256, S-0064). A curva é fixada pelo `alg`; nada mais é negociado.
- Todo envio, inclusive repetição, leva proof novo.
- Proofs nunca são guardados nem reaproveitados.
- O anti-downgrade vale em todas as fases do rollout.
- Chaves por finalidade: uma chave DPoP por sessão de login, uma chave mTLS por geração de certificado.
- Sem autenticação do usuário a cada uso da chave: isso faria toda requisição depender de biometria sem proteger contra um atacante que já controla o aparelho desbloqueado.
- Sem dependências em runtime no `core`, no `server` e no pacote Swift.

## Verificação formal

O validador, o anti-downgrade, o frescor, a lógica de repetição do cliente e as codificações estão modelados em Lean 4, com 43 teoremas e nenhum `sorry`. Destaques:

- `validate_sound`: um proof aceito satisfaz todas as checagens.
- `no_replay`: depois de aceito, nenhum proof com o mesmo `(jkt, jti)` passa.
- `jkt_bound_requires_dpop`, `x5t_bound_requires_certificate`: anti-downgrade.
- `ttl_suffices`: apagar as entradas do cache depois de `maxAge + skew` não abre janela.
- `at_most_two_sends`, `invalid_token_not_retried`: limites de repetição do cliente.

A base de confiança importa tanto quanto as provas: a criptografia entra como hipótese, a ligação entre o modelo e o código Swift, Kotlin, Go e da integração JVM não é mecanizada (ela se apoia nos vetores compartilhados e nos testes), e o parser JSON, a normalização do `htu`, as pilhas TLS e o hardware seguro ficam fora do modelo. Leia o [`formal/README.pt-BR.md`](../../formal/README.pt-BR.md) antes de citar as provas num laudo.

## Fora do escopo

O Possessio **não** oferece:

- atestação de app ou aparelho (ele expõe o material; o servidor verifica);
- proteção contra engenharia reversa, hooking ou adulteração do app em execução;
- a PKI que emite os certificados dos aparelhos;
- a política de sessão, refresh e logout do servidor de autorização;
- confidencialidade do tráfego além do TLS (use pinning de certificado para isso).

## Aparelhos com root ou jailbreak

Uma chave em hardware não pode ser copiada para fora do aparelho, mas um atacante que controla o aparelho consegue pedir assinaturas a ela. Chaves em software, usadas quando não há hardware, podem ser extraídas. Registre `KeyProtection` na telemetria, cruze com o resultado da atestação e decida a política para aparelhos sem chave em hardware (permitir, restringir funções ou recusar).

## Checklist de endurecimento

- [ ] Anti-downgrade aplicado em todo lugar que aceita tokens vinculados.
- [ ] Cache de replay compartilhado e atômico; recusa em caso de falha.
- [ ] `maxAge` curto (60 s) com nonce obrigatório nas APIs sensíveis.
- [ ] Refresh tokens vinculados à chave DPoP.
- [ ] A borda remove cabeçalhos de certificado vindos de fora; a origem não é acessível direto.
- [ ] Certificados de aparelho com validade curta e revogáveis.
- [ ] Atestação verificada na matrícula.
- [ ] `KeyProtection` e motivos de recusa na telemetria.
- [ ] Pinning do certificado do servidor no app.
- [ ] Nenhum token ou proof em logs, relatórios de crash ou analytics.
