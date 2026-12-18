# Padrões abertos antes de mecanismos de um fabricante só

[English](open-standards.md) · **Português (Brasil)**

> Rascunho 0.1.0. ADR: [S-0062](adr/S-0062-open-standards.pt-BR.md). Regras `BK-OS01..OS06`, `BK-OS30`. Ameaças `ST-860..ST-866` (§5). Código: `go/server/clientcert9440.go`, `go/gate` (fonte do certificado), `go/adapter/core`, `java/cli` (`possessio edge render`). Modelo formal: `formal/PossessioFormal/Suite/Adapter.lean`, `AdapterCode.lean`. Onde as duas línguas divergirem, vale o inglês.

## 1. Por quê

Um mecanismo que só um fabricante implementa amarra quem adota a esse fabricante. A suíte já se apoia em padrões que vários fabricantes entregam (DPoP, tokens presos a certificado mTLS, WebAuthn, DBSC). Esta mudança aplica a mesma regra à forma como a borda entrega o certificado do cliente ao gate, e registra onde a suíte ainda depende de um fabricante:

1. **Como a borda entrega o certificado do cliente ao gate.** O padrão agora é a RFC 9440 (`Client-Cert`, `Client-Cert-Chain`). O `x-forwarded-client-cert` (XFCC) do Envoy, usado pelo Envoy, pelo Istio e pelo F5 Distributed Cloud, fica como adaptador opcional. O cabeçalho PEM simples fica para o nginx.
2. **Os outros padrões abertos desta rodada.** O perfil FAPI 2.0 e Open Finance Brasil do servidor de recursos e a exportação OCSF ao SIEM estão decididos na [S-0063](adr/S-0063-fapi-profile.pt-BR.md) ([fapi-profile.pt-BR.md](fapi-profile.pt-BR.md), [telemetry.pt-BR.md](telemetry.pt-BR.md)); este documento não os repete.

O WAF de nuvem sugerido é a Cloudflare, escolhida porque entrega a RFC 9440 nativamente. Os provedores continuam genéricos (§5).

## 2. Requisitos

### 2.1 Fonte do certificado (`edge.certificateSource`)

| ID | Regra |
|---|---|
| BK-OS01 | O gate lê o certificado do cliente de exatamente uma fonte: `rfc9440` (padrão), `xfcc` ou `header`. Sem `certificateSource`, um `xfccBy` configurado significa `xfcc`, um `certificateHeader` configurado significa `header`, e nenhum dos dois significa `rfc9440`. Um `certificateSource` que contradiz `xfccBy` ou `certificateHeader` é erro de configuração (`config.EDGE`). |
| BK-OS02 | Os cabeçalhos de toda fonte inativa são removidos antes de qualquer decisão, seja quem for o chamador. Os da fonte ativa são removidos quando o chamador não é a borda configurada. Cabeçalho de certificado só é aceito vindo da borda. |
| BK-OS03 | `Client-Cert` é uma Byte Sequence da RFC 8941 (`:base64:`, alfabeto padrão, com padding, sem parâmetros, sem espaços), numa linha, com tamanho conferido antes de decodificar. `Client-Cert-Chain` é uma lista de Byte Sequences sem a folha. Cadeia sem folha é malformada (RFC 9440 §2.3). Membro vazio, mais de uma linha de folha, DER maior que o limite configurado ou mais entradas que a profundidade configurada são recusados antes do parsing. |
| BK-OS04 | O certificado de qualquer fonte passa pelas mesmas checagens: cadeia até a CA de dispositivo (quando configurada), algoritmos, tamanho e só então a impressão `x5t#S256`. Certificado ausente numa rota que exige `mtls` é `cert.MISSING`; trocar a fonte nunca afrouxa uma rota. |
| BK-OS05 | Os adaptadores (Envoy `ext_authz`, nginx, Kong, callouts HTTP) só repassam ao gate os cabeçalhos da fonte ativa, e só da borda. Um gateway que recebe o certificado por fora o escreve no formato ativo: `Client-Cert` para `rfc9440`, XFCC para `xfcc`, PEM escapado para `header`. |
| BK-OS06 | A configuração do Envoy gerada por `possessio edge render` mantém o XFCC (`certificateSource: xfcc`), porque o Envoy ainda não tem RFC 9440 nativa, e remove `client-cert` e `client-cert-chain` enviados por clientes. O manual do F5 Distributed Cloud nomeia o XFCC como adaptador opcional. Uma troca de fonte em execução é registrada como exigindo reinício. |

### 2.2 WAF de nuvem

| ID | Regra |
|---|---|
| BK-OS30 | A Cloudflare é o WAF de nuvem sugerido como padrão em documentos, instalador e console. Todo provedor fica atrás da mesma interface genérica, e nada no gate depende de provedor. Com a Cloudflare na frente: remover qualquer `Client-Cert` e `Client-Cert-Chain` que chegue, depois preenchê-los com `cf.tls_client_auth.cert_rfc9440` e `cf.tls_client_auth.cert_chain_rfc9440` somente quando `cert_verified` for verdadeiro e `cert_revoked` falso; a origem só aceita a Cloudflare (authenticated origin pulls) e a lista como borda do gate. |

## 3. Que borda manda o quê

| Borda | RFC 9440 nativa | Fonte a configurar | Nota |
|---|---|---|---|
| Cloudflare (mTLS, API Shield) | Sim, campos de Transform Rules | `rfc9440` | Regra acima (BK-OS30) |
| Envoy, Istio | Não ([envoy#45354](https://github.com/envoyproxy/envoy/issues/45354)) | `xfcc` | `SANITIZE_SET` no primeiro proxy; `FORWARD_ONLY` só atrás de balanceador autenticado |
| F5 Distributed Cloud | XFCC no estilo Envoy | `xfcc` | Adaptador opcional, não obrigação |
| nginx | Não (`$ssl_client_escaped_cert`) | `header` | Ou regra Lua/njs que escreve `Client-Cert` |
| HAProxy, Traefik | Sem campo nativo; ambos escrevem cabeçalho a partir do certificado | `header` ou `rfc9440` por regra | Precisam remover o cabeçalho que chega antes |
| Qualquer gateway que chame o callout HTTP | Escreve o que o adaptador pedir | `certificateSource` do adaptador | Mesma inferência do gate |

## 4. Varredura de fabricante único

Cada ponto em que a suíte depende de um fabricante, com a troca aberta proposta. Só a primeira linha muda com esta ADR; FAPI 2.0 e OCSF vêm da S-0063.

| Onde | Hoje | Opção aberta, multi-fabricante | Situação |
|---|---|---|---|
| Certificado vindo da borda | XFCC (formato do Envoy) | RFC 9440 | **Feito**: padrão `rfc9440`, XFCC opcional |
| Formato do SIEM | JSON, CEF (ArcSight), LEEF (QRadar) | OCSF | S-0063 (`feat/ocsf-siem`) |
| Perfil do token | RS256, ES256 | Perfis FAPI 2.0 e Open Finance Brasil | S-0063 (`feat/fapi2-conformidade`) |
| WAF de nuvem | Provedores genéricos, Cloudflare primeiro (S-0052) | Cloudflare sugerida (RFC 9440 nativa); os demais continuam | A S-0052 já lista a Cloudflare primeiro; regra da RFC 9440 aqui (BK-OS30) |
| Cabeçalhos `Cf-Client-Cert-*` da Cloudflare | Não usados | Campos RFC 9440 | Regra: nunca usar os cabeçalhos proprietários |
| Armazenamento de replay e cotas | Imagem Redis | Valkey (licença BSD, mesmo protocolo RESP, Linux Foundation) | Proposto: trocar a imagem, sem mudar código |
| Sensor de runtime | Tetragon (código aberto, mantido sobretudo por um fabricante) | Falco como fonte alternativa; ambos alimentam o mesmo evento | Proposto |
| Runtime de contêiner | Docker nos documentos e no instalador | Imagens OCI e Podman como opção equivalente | Proposto |
| Provedor de identidade | Extensões do Keycloak | Qualquer OIDC para conferir tokens; Keycloak só para as extensões de passkey e vínculo de aparelho | Documentado: o gate só precisa de OIDC e JWKS |
| Desafio anti-robô | Desafio nativo; Turnstile e reCAPTCHA opcionais | Privacy Pass (RFC 9576-9578) como opção futura neutra quanto ao emissor | Proposto |
| Atestação do aparelho | App Attest, Play Integrity | Não há equivalente multi-fabricante em celulares; RATS e EAT não chegam a aparelhos de consumo | Mantido: inerente às plataformas |

## 5. Ameaças

| ID | STRIDE | Ameaça | Mitigação | Regras | Risco |
|---|---|---|---|---|---|
| ST-860 | S | Um cliente manda seu próprio `Client-Cert` por uma borda que não o remove, e o gate o toma como da borda | Cabeçalhos da fonte ativa só aceitos da borda configurada; o Envoy da suíte remove `client-cert` e `client-cert-chain`; regra da Cloudflare remove antes de preencher; a origem só aceita a borda | BK-OS02, BK-OS06, BK-OS30 | High |
| ST-861 | S, T | Duas fontes ativas ao mesmo tempo, uma delas forjada | Exatamente uma fonte; cabeçalhos da fonte inativa removidos para todo chamador; configuração conflitante recusada | BK-OS01, BK-OS02 | Medium |
| ST-862 | T | Diferença de parser: a borda e o gate leem certificados diferentes da mesma Byte Sequence (espaços, parâmetros, alfabeto URL, sem padding, várias linhas) | Parsing estrito da RFC 8941, uma linha, alfabeto padrão com padding, sem parâmetros; fuzz | BK-OS03 | Medium |
| ST-863 | D | `Client-Cert-Chain` grande ou profunda para esgotar o gate | Tamanho do texto antes de decodificar, limite de DER, número de membros limitado pela profundidade | BK-OS03 | Low |
| ST-864 | S | Cadeia enviada sem folha, ou com duas folhas, para confundir o vínculo | Cadeia sem folha é malformada; mais de uma linha de folha recusada | BK-OS03 | Low |
| ST-865 | S | O WAF de nuvem repassa certificado que não conferiu ou que está revogado | Preencher os cabeçalhos só com `cert_verified` e sem `cert_revoked`; o gate confere de novo a cadeia até a CA de dispositivo | BK-OS04, BK-OS30 | Medium |
| ST-866 | E | Trocar a fonte transforma rotas presas a certificado em rotas só de token | Certificado ausente em rota `mtls` é `cert.MISSING`; a troca falha fechada e exige reinício | BK-OS04, BK-OS06 | Low |

## 6. Modelo formal e testes

- Lean: `Suite/Adapter.lean` prova que um cabeçalho de certificado de outra fonte nunca chega ao gate (`other_source_never_reaches_gate`, `other_source_stripped`) e que um cabeçalho de certificado só chega ao gate vindo da borda e no conjunto ativo (`cert_header_only_from_edge`). `Suite/AdapterCode.lean` liga o adaptador Go ao modelo por observações gravadas (`cert_family_stripped_unless_kept`), com mutantes para "outra fonte mantida".
- Casos de contrato: 137 casos do gate (33 de certificado de aparelho RFC 9440), casos de configuração do gate da fonte (7).
- Go: `gate/clientcert9440_test.go` (política, remoção, configuração, fuzz), `adapter/core/core_test.go`, `adapter/envoy/extauthz_test.go`; arquivos dourados do `java/cli` para Envoy, nginx e F5 XC.
