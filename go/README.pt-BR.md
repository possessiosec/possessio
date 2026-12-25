# Lado servidor do Possessio (`go/`)

[English](README.md) · **Português (Brasil)**

O lado servidor da suíte ([S-0015](../spec/suite/adr/S-0015-implementation-languages.pt-BR.md)): o
`possessio-server` (validador de proof DPoP, vínculo do token e do aparelho, verificador de access token com JWKS,
assinador do `Possessio-Context`, XFCC), o `possessio-gate` e os módulos em volta dele. O que o gate ainda não faz está no fim
desta página.

| Caminho | O quê |
|---|---|
| `jsonstrict/` | Parser JSON estrito para entrada de segurança. `encoding/json` nunca é usado em entrada não confiável (S-0015 §9) |
| `reonboard/` | Re-onboarding com passkey e postura `paranoia` (S-0018, [reonboard.pt-BR.md](../spec/suite/reonboard.pt-BR.md) §12): postura, endpoints de onboarding e de passkey, vínculo de sessão, correlação, sinais, relay SMTP; `reonboard/webauthn` é o verificador WebAuthn próprio do projeto. Só biblioteca padrão e `jsonstrict`; `go test ./reonboard/...` roda os 46 casos de `spec/contract/reonboard-cases.json`. `reonboard/gatehost` o liga ao gate como o `gate.BrowserFlow` das rotas `require: reonboard`: registro e refresh do DBSC do navegador em `/.possessio/dbsc/*`, o cliente HTTP da aplicação legada para login e logout, a postura e a política de aparelho vindas do bundle (`gatehost.Apply`), o desvio para a zona de engano e o mapeamento do desafio para S5; os testes passam pelo `ext_authz` do Envoy de ponta a ponta |
| `server/` | `possessio-server` (validador, vínculos, token, JWKS, asserção, XFCC, regra do modo) |
| `flow/` | Sinal de caminho aprendido (S-0030): aprende do tráfego permitido os predecessores de cada ação e devolve um nível de risco quando uma ação chega sem eles. Sem dependência de terceiros; o gate o roda em `monitor` quando o `possessio-gate.json` tem um bloco `flow` (só registra, a decisão nunca muda) |
| `cmd/possessio-flow` | `learn` e `score` sobre um access log em JSON, fora do caminho do pedido |
| `server/clientcert.go` | Política do certificado do aparelho (S-0028, BK-EX10..EX16): tamanho antes do parse, limites de algoritmo e extensões, cadeia só até a CA de aparelhos em `POSSESSIO_GATE_DEVICE_CA_FILE`. Alvos de fuzz em `server/fuzz_test.go` e `gate/fuzz_test.go` (`tools/ci/fuzz.sh`) |
| `gate/` | Gate mínimo: a ordem de decisão do BK-E21, `possessio-gate.json` (rotas `dpop`, `dpop+device`, `dpop+device+mtls`, e `reonboard` para o navegador de uma aplicação legada pelo `Options.Browser`, `gate/browser.go`; modos), `ext_authz` v3 do Envoy por gRPC, cache de replay no Redis (cliente RESP próprio), leitura do cadastro no PostgreSQL com cache de 30 s |
| `guard/` | `possessio-guard` (S-0014): contratos por rota, recusa de entrada ambígua, patches virtuais assinados, verificador do pacote de política assinado e `GateExtension` para o gate. Bytes canônicos e digests fixados por vetores de referência. As ferramentas de autoria (learner, importador OpenAPI, promoter, ciclo de vida do patch, vínculo com a release) ficam no módulo de autoria do guard |
| `dbsc/` | `possessio-dbsc` (BK-D1..D9): registro, refresh, cookie curto vinculado, autorização, revogação e `GateModule` para rotas `require: dbsc` |
| `adapter/` | Adaptadores de gateway sobre um núcleo de tradução só (S-0023): `core` (traduz, descarta identidade forjada, nunca decide), `envoy` (`ext_authz` v3 gRPC, movido de `gate/`), `httpapi` (`/v1/check`, `/v1/authz`, `/v1/auth-request`), `internalapi` (o listener interno: `/v1/jwks`, `/v1/device-binding`). As respostas do gate no lugar do backend (`respond`) levam todos os `Set-Cookie` e o próprio content-type pelo Envoy gRPC e pelo `http_service` (que agora também passa o corpo do pedido); o `/v1/check` as lista em `response.cookies`; o `auth_request` do nginx não consegue levá-las e falha fechado com `unavailable.REONBOARD_ADAPTER`. Ver [`spec/suite/adapters.pt-BR.md`](../spec/suite/adapters.pt-BR.md) |
| `pki/` | `possessio-pki` (S-0025): `BuildCRL` (o `possessio-crl`, CRL sem IDP), `InspectCRL`, perfil do aparelho, CSR, `CheckedIssuer`, cliente e configuração do step-ca, sobreposição, inventário e janela de revogação. `tbsCertList` fixado byte a byte por vetores de referÃªncia; chaves por `crypto.Signer` (KMS), sem cgo. `pki/pkitest` é a PKI de teste |
| `enroll/` | `possessio-enroll` (S-0025): matrícula e único escritor do cadastro, em memória e em PostgreSQL, leitores com cache de 60 s, e a atestação da chave mTLS depois da matrícula (`pending_attestation`) |
| `attest/` | Atestação de plataforma no servidor (S-0050, BK-B14..B19): App Attest e Key Attestation, CBOR e DER estritos, raízes da Apple e do Google fixadas pelo SHA-256, desafios de uso único. `enroll.PlatformAttestation` a liga à matrícula. Só biblioteca padrão |
| `internal/der/` | Codificador e leitor DER estrito da PKI e da matrícula |
| `pcontext/` | Verificador do `Possessio-Context` para backends (BK-X11), e `CheckBinding` para os hashes de query e corpo (BK-RY12) |
| `relay/`, `cmd/possessio-relay` | `possessio-relay` ([relay.pt-BR.md](../spec/suite/relay.pt-BR.md)): segundo salto na frente de cada aplicação legada; só repassa pedido com marca do gate presa a ele e tira a marca; `observe` e `block` |
| `keys/` | Chave da asserção plugável (BK-H40): `Signer` em arquivo (só laboratório), AWS KMS (SigV4 próprio) ou Vault Transit, referenciado por `POSSESSIO_GATE_ASSERTION_KEY`; `ReadSecret` para segredos em arquivo montado (BK-H41). Só biblioteca padrão |
| `challenge/` | Desafio anti-robô do gate (S-0032, BK-CH*): prova de trabalho SHA-256 nativa assinada com HMAC e vinculada à chave DPoP ou ao endereço do par, passe curto, postura da configuração ou da camada de runtime do `possessio-l7`, Turnstile e reCAPTCHA v3 opcionais que voltam ao nativo, e a pontuação de risco (S-0033, BK-RS*: fingerprint TLS da borda, listas de endereços, ritmo por sujeito, nota opcional do navegador só registrada) que estende o desafio a um cliente e sobe a dificuldade; ligado em `gate/` e `cmd/possessio-gate`. Ver [`spec/suite/challenge.pt-BR.md`](../spec/suite/challenge.pt-BR.md) e [`spec/suite/bot-score.pt-BR.md`](../spec/suite/bot-score.pt-BR.md) |
| `cpsync/` | Sync do plano de controle (BK-R10..R17): verificador do bundle, pull com mTLS, armazenamento atômico, executor que aplica a política no gate em execução, registro de mudanças encadeado, telemetria upstream agregada, extensão de CRL; ligado no `cmd/possessio-gate` atrás de `POSSESSIO_SYNC_CONFIG` (desligado por padrão) |
| `audit/` | Trilha de auditoria à prova de adulteração (S-0019, BK-T40..T44): a cadeia de hash do log de decisão do gate, checkpoints Ed25519, segmentos e retenção |
| `telemetry/` | Um evento `possessio.telemetry/1`, lista de permissão e pseudônimos HMAC, barramento não bloqueante; `syslog/` (RFC 5424 em JSON, CEF, LEEF por TLS, TCP, UDP, com spool), `panel/` (API de destinos SIEM), `ingest/` (Tetragon, Coraza, coletor, log do gate), `source/` (gate, guard, deceive), `secretref/` |
| `cmd/possessio-telemetry` | O processo de telemetria: `run`, `verify-audit`, `gen-audit-key` ([docs/pt-BR/telemetry.md](../docs/pt-BR/telemetry.md)) |
| `cmd/contract-adapter` | Adaptador para o runner neutro (`bun tools/contract/run.ts -- go/build/contract-adapter`) |
| `cmd/possessio-gate` | O processo do gate, variáveis de ambiente em [`gate/README.pt-BR.md`](gate/README.pt-BR.md) §7; o perfil de produção (S-0011) exige mTLS no `ext_authz`, no Redis (`rediss://`, usuário da ACL) e no PostgreSQL (`verify-full`), segredos por `*_FILE` e chave no KMS. `possessio-gate healthcheck` para a imagem sem shell |
| `waf/`, `cmd/possessio-waf` | `possessio-waf` (S-0021): Coraza com OWASP CRS como servidor `ext_proc` do Envoy antes do gate, e o avaliador da prontidão (`monitor` para `enforce` depois de 3 dias). Build e testes com `-tags no_fs_access` |
| `l7/`, `cmd/possessio-l7`, `cmd/possessio-l7lab` | Limites contra DoS na camada 7 (S-0029): perfis `normal` e `paranoia` gerados nos blocos do YAML do Envoy, a checagem de deriva e a camada de runtime da postura; `possessio-l7lab` é o laboratório de carga (legado lento, stub de ext_authz, gerador de carga, relatório) |
| `egress/`, `cmd/possessio-egress` | `possessio-egress` (S-0038): guarda de saída por conta, servidor `ext_proc` do Envoy depois do gate que registra canário ou campo de dono de outra conta numa resposta coberta e, depois de promovido, o bloqueia e põe quem pediu em quarentena |
| `cmd/possessio-bench`, `cmd/possessio-microbench` | Ferramentas de medição do gate (só laboratório; geram as próprias chaves de teste) |

```bash
cd go
go test ./...
go build -o build/contract-adapter ./cmd/contract-adapter && (cd .. && bun tools/contract/run.ts -- go/build/contract-adapter)
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/possessio-gate ./cmd/possessio-gate
```

O gate passa os 131 casos de `spec/contract/gate-cases.json`, grava o log de decisão encadeado por hash e recebe
módulos de prova (`dbsc`, `step-up`) e extensões de decisão (guard) por `gate.Options` (`gate/spi.go`). No perfil
de produção (S-0011) o `cmd/possessio-gate` serve os listeners `ext_authz` e de decisão dos adaptadores em mTLS, com
chamadores pelo SAN verificado, e abre Redis e PostgreSQL em mTLS; a chave da asserção fica atrás de `keys/` (AWS KMS,
Vault Transit; PKCS#11 exige cgo e é recusado). Ainda não feito (ver [`gate/README.pt-BR.md`](gate/README.pt-BR.md)
§7): o nonce sem estado, o módulo step-up e ligar pacotes do guard e armazenamento do DBSC no `cmd/possessio-gate`. O
gate também serve o listener interno (`/v1/jwks` e `/v1/device-binding` do `possessio-keycloak`) e relê a configuração
em execução. As dependências de runtime ficam só em `gate/`:
gRPC, a API do Envoy e pgx; `jsonstrict/` e `server/` usam só a biblioteca padrão.

Escolhas estritas que vale conhecer: UTF-8 inválido dentro de uma parte JOSE é recusado, nunca trocado por U+FFFD;
chave RSA de JWKS com expoente acima de 2^31−1 é ignorada. As duas ainda precisam de caso de contrato próprio.
