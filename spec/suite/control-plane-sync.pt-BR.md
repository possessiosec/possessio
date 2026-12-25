# Sincronização com o control plane

[English](control-plane-sync.md) · **Português (Brasil)**

> 0.2.0 · 2026-11-28 · implementado (§7). Decisão: [S-0024](adr/S-0024-control-plane-sync-format.pt-BR.md). Protocolo neutro: serve ao control plane próprio de uma organização e a qualquer control plane gerenciado, de forma equivalente.

## 1. Por quê

Gates em vários sites precisam da mesma política, CRL, cadeia de CA e visão do registry. Enviar configuração para cada gate exige uma porta aberta e permite que quem envia altere a segurança sem que ninguém perceba. Por isso o gate **busca** (pull) um bundle assinado, verifica-o contra uma raiz fixada pelo próprio operador e continua funcionando com o último bundle válido quando o control plane está inacessível.

## 2. Requisitos (`BK-R`)

| ID | Regra |
|---|---|
| BK-R10 | O gate faz o pull; o control plane nunca se conecta ao gate. O pull é feito por HTTPS com mTLS, usando um certificado por gate emitido pela CA de infraestrutura da organização (BK-A26). A organização é derivada dessa identidade, nunca de um campo da requisição. |
| BK-R11 | Um bundle contém a política por rota, a CRL, a cadeia de CA de dispositivos, o delta do registry (quando o registry é replicado), o JWKS do IdP e metadados: id da organização, versão monotonicamente crescente, `issued`, `nextUpdate`. É assinado (JWS ES256 ou COSE) com uma chave controlada pela organização ou delegada ao seu control plane. |
| BK-R12 | O gate verifica a assinatura contra uma raiz fixada em sua configuração local, recusa uma versão menor que a que já possui (rollback) e recusa um bundle expirado (freeze). |
| BK-R13 | Sem um bundle válido mais novo, o gate mantém o último válido até o seu `nextUpdate`. Depois disso, as rotas em `enforce` falham fechadas (fail closed) e um alarme é emitido. A janela de tolerância tem um limite máximo local. |
| BK-R14 | Um piso local vale independentemente do que o bundle diga: o anti-downgrade (BK-X3) não pode ser desativado. Mudar uma rota para `monitor` ou `off`, ou afrouxar um proof exigido, requer uma segunda assinatura de uma chave mantida localmente pela organização (regra de duas partes). Tornar mais restritivo requer uma assinatura. |
| BK-R15 | Toda mudança de bundle aplicada é registrada localmente (versão, resumo do diff, signatário) e exportada para o SIEM. |
| BK-R16 | A telemetria enviada ao upstream é opt-in e agregada (contagens por rota e motivo), apenas com identificadores opacos. Nunca inclui tokens, proofs, cookies, certificados ou identificadores de usuário. |
| BK-R17 | O bundle nunca carrega código executável nem binários do gate. As versões do gate mudam somente pelo processo de lock e revisão da organização (BK-L42, BK-L43). |
| BK-R18 | `policy.posture` (opcional): `{"value":"normal"}` ou `{"value":"paranoia","owner":ID,"reviewBy":instante}` com `reviewBy` depois de `issued` e em até 30 dias (reonboard.pt-BR.md BK-O10..O15). Sair de `paranoia` é afrouxamento (BK-O11, BK-O11a). O gate escreve a postura verificada na camada de runtime do possessio-l7 (`challenge.postureRuntimeRoot`); falha na escrita é o alarme `cpsync.posture_failed`. `possessio sync sign --posture paranoia --posture-owner ID --posture-review DIAS` assina. Casos de contrato `posture-*` e `loosen-*-attack-*`. |

## 3. Critérios de aceitação

1. Um bundle assinado por uma chave que não encadeia até a raiz fixada é recusado (BK-R12).
2. Um bundle mais antigo reenviado (replay) é recusado (BK-R12).
3. Com o control plane fora do ar, o gate continua atendendo até o `nextUpdate`. Depois disso, as rotas em `enforce` recusam o acesso com um alarme (BK-R13).
4. Um bundle que move uma rota para `monitor` sem a segunda assinatura local é recusado (BK-R14).
5. A telemetria enviada ao upstream não contém token, proof, cookie nem identificador de usuário (BK-R16).

## 4. Formato do bundle (`v` 1)

Decisões tomadas na implementação (2026-11-28): JWS ES256 em vez de COSE, porque todos os componentes da suíte já verificam JWS ES256 e nenhum lê CBOR; o encadeamento até a raiz fixada é uma delegação assinada pela raiz (§4.3), não X.509, para que o verificador não precise montar caminho de certificados; o piso local fica na configuração do próprio gate, nunca no bundle (§6).

### 4.1 Envelope

O bundle é um JWS na serialização JSON geral (RFC 7515 §7.2.1), para que a assinatura do control plane e a segunda assinatura local cubram os mesmos bytes:

```json
{"payload":"<base64url do payload canônico>","signatures":[{"protected":"<base64url do cabeçalho>","signature":"<base64url de R||S>"}]}
```

- O envelope tem exatamente `payload` e `signatures`; cada assinatura tem exatamente `protected` e `signature` (sem `header` desprotegido). De 1 a 4 assinaturas. No máximo 1 MiB no total.
- Base64url sem preenchimento, alfabeto estrito. A assinatura tem 64 bytes (R e S de P-256, RFC 7518 §3.4). A entrada assinada é `protected || "." || payload`, como na RFC 7515.
- Cabeçalho protegido, exatamente estes membros: `alg` = `ES256`, `typ` = `possessio-cp+jws`, `role` = `control` ou `local`, `kid` = thumbprint RFC 7638 de `jwk`, `jwk` = a chave pública P-256 (só `kty`, `crv`, `x`, `y`) e, só com `role` `control`, um `dlg` opcional (§4.3). Duas assinaturas com o mesmo `kid` são recusadas.

### 4.2 Payload canônico

O payload é JSON UTF-8 na forma canônica da RFC 8785 (JCS), restrita ao que o bundle precisa: nomes de membro em ASCII, ordenados por código, sem espaços, strings escapadas como no `JSON.stringify` do ECMAScript (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, demais controles como `\u00xx` minúsculo, o resto literal), só inteiros, na faixa ±(2^53 − 1). Frações, expoentes e nomes repetidos são recusados. O verificador recodifica o payload lido e o recusa se os bytes forem diferentes (`bundle.NOT_CANONICAL`); o digest de um bundle é base64url(SHA-256(bytes do payload)).

| Membro | Tipo | Regra |
|---|---|---|
| `v` | inteiro | `1` |
| `org` | string | `[a-z0-9][a-z0-9-]{0,62}` |
| `version` | inteiro | ≥ 1, monotônica (BK-R12) |
| `issued`, `nextUpdate` | inteiro | segundos Unix, `issued` < `nextUpdate` |
| `policy` | objeto | `antiDowngrade` (precisa ser `true`) e `routes` (lista) |
| `crl` | objeto, opcional | `revoked`: lista de `x5t#S256` (base64url de 32 bytes) de certificados de cliente revogados |
| `deviceCa` | lista, opcional | base64 (alfabeto padrão) do DER de certificados de CA (basic constraints `CA:TRUE`), no máximo 16 |
| `jwks` | objeto, opcional | `keys`: JWKs públicas P-256 com `kty`, `crv`, `x`, `y`, `kid` e, opcionais, `alg` (`ES256`) e `use` (`sig`) |
| `registryDelta` | objeto, opcional | `since` (inteiro ≥ 0) e `revoked` (lista de ids de aparelho) |

Uma rota tem os membros de uma rota do `possessio-gate.json` e nada mais: `id`, `match`, `methods`, `origin`, `backend`, `require` (`dpop`, `dpop+device`, `dpop+device+mtls`, `dbsc`, `dbsc-or-dpop`), `stepUp`, `acr`, `mode` (`enforce`, `monitor`, `off`), `owner`, `setAt`, `expiresAt` (ISO 8601) e `changedBy`. `monitor` e `off` exigem `owner`, `setAt` e `expiresAt` até 30 dias depois de `setAt` (BK-X4). Ids de rota são únicos.

Qualquer membro fora desta lista, em qualquer nível, é recusado com `bundle.UNKNOWN_FIELD` (BK-R17): o bundle não tem lugar para código, scripts, imagens ou binários do gate, e uma string maior que 8 KiB (16 KiB em `deviceCa`) é recusada.

### 4.3 Encadeamento até a raiz fixada

Uma assinatura `control` é confiável quando o seu `kid` é uma raiz fixada, ou quando o seu `dlg` é um JWS compacto assinado por uma raiz fixada, com cabeçalho `{"alg":"ES256","kid":<thumbprint da raiz>,"typ":"possessio-cp-dlg+jwt"}` e payload canônico `{"exp":…,"jwk":{…},"nbf":…,"org":…}`, em que `jwk` é a chave da assinatura, `org` é a organização do gate e `nbf` ≤ agora < `exp`. Uma assinatura `local` é confiável quando o seu `kid` é um dos segundos signatários do piso; ela nunca leva `dlg`. Qualquer outra coisa é `bundle.UNTRUSTED`; chave confiável cuja assinatura não confere é `bundle.SIGNATURE`.

## 5. Verificação

`Verify(bundle, estado, piso, agora)` é pura e dá `apply`, `unchanged` ou `refuse` com um motivo. As checagens seguem esta ordem e a primeira falha é o motivo:

1. Envelope e cabeçalhos (`bundle.MALFORMED`).
2. Payload: base64url, UTF-8, JSON estrito (`bundle.MALFORMED`), forma canônica (`bundle.NOT_CANONICAL`).
3. Assinaturas: todas confiáveis e válidas (`bundle.UNTRUSTED`, `bundle.SIGNATURE`), ao menos uma `control` (`bundle.UNTRUSTED`).
4. Esquema (`bundle.UNKNOWN_FIELD`, `bundle.MALFORMED`).
5. Organização: `org` igual à organização tirada do certificado do gate (`bundle.ORG_MISMATCH`, BK-R10).
6. Tempo: `issued` no máximo `skewSeconds` no futuro (`bundle.NOT_YET_VALID`); o prazo é min(`nextUpdate`, `issued` + `maxGraceSeconds`), e agora ≥ prazo é `bundle.EXPIRED` (BK-R12, BK-R13).
7. Versão contra o estado: menor é `bundle.ROLLBACK`; igual com o mesmo digest é `unchanged`; igual com outro digest é `bundle.VERSION_CONFLICT`.
8. Piso: `antiDowngrade` diferente de `true` é `floor.ANTI_DOWNGRADE`, com qualquer número de assinaturas; afrouxamento (§5.1) sem assinatura `local` válida é `floor.SECOND_SIGNATURE`.

O estado é o último bundle aplicado (versão, digest, política e listas de confiança). Antes do primeiro bundle, é a configuração local do gate, como versão 0.

### 5.1 Afrouxamento

Uma mudança é afrouxamento, e exige a segunda assinatura, quando qualquer destas vale contra o estado:

- uma rota some, ou muda o seu `match`, `methods`, `origin` ou `backend`;
- o seu `require` não é pelo menos tão forte quanto antes, na ordem `dpop+device+mtls` > `dpop+device` > `dpop` > `dbsc-or-dpop` e `dbsc` > `dbsc-or-dpop` (`dpop` e `dbsc` não se comparam, então trocar um pelo outro é afrouxamento; `mtls` e `dpop-or-mtls` no lugar de `dbsc-or-dpop` também são, porque aceitam token preso ao certificado sem DPoP nem sessão; a ordem é a provada em `formal/PossessioFormal/Suite/RequireOrder.lean`: pelo menos tão forte quer dizer não aceitar nada que o valor anterior recusava);
- some uma entrada de `stepUp`, ou muda um `acr` que estava definido;
- o modo desce (`enforce` > `monitor` > `off`, ausente é `enforce`), ou continua `monitor` ou `off` com `expiresAt` mais tarde;
- uma rota nova é `monitor` ou `off`, ou se sobrepõe (mesmo caminho ou caminho aninhado, métodos em comum) a uma rota existente ou à rota padrão (`dpop`, `enforce`) sem ser pelo menos tão estrita em `require`, `stepUp` e `acr`, ou se sobrepõe a uma rota existente com outra `origin` ou outro `backend`;
- entra um certificado em `deviceCa` ou uma chave em `jwks` (confiança nova, BK-U12), ou some `crl`, `deviceCa` ou `jwks` que existia no estado, ou sai uma entrada de `crl.revoked` (o certificado recebe o acesso de volta).

O destino de uma rota é a sua `origin` e o seu `backend` efetivo; sem o campo `backend` o gate usa o `id` da rota, então a ausência do campo nunca é "mesmo destino". Uma rota nova cujo destino não é coberto por inteiro por uma rota existente com o mesmo destino (ou, fora de qualquer rota, não é a origem padrão com `backend` `default` escrito) é indeterminada: o estado do sync não consegue provar a equivalência. Mudar o vínculo publicado de uma chave já conhecida do `jwks` (identificador ou metadados) também é indeterminado. Também é indeterminada a primeira rota nova da origem padrão quando todas as rotas do estado são de outra origem: ela declara um host novo, e o gate deixa de aplicar as rotas antigas aos outros caminhos desse host e aos hosts que ninguém declara, que caem na rota padrão. Esses casos pedem a segunda assinatura local, como todo afrouxamento, em qualquer postura, `paranoia` inclusive (BK-O11a). Reordenar entradas do `jwks` sem outra mudança não conta.

O resto, inclusive uma versão nova com a mesma política, mantém a exigência de uma assinatura.

## 6. Piso local

O piso faz parte da configuração do gate, nunca do bundle: as raízes fixadas, os segundos signatários (nenhuma chave é as duas coisas), `maxGraceSeconds` (de 1 a 30 dias, padrão 7 dias) e `skewSeconds` (padrão 300). A organização vem do certificado de cliente do gate: exatamente uma Organization (O) no subject, que precisa seguir a regra de `org`.

## 7. Implementação

| Parte | Onde | O quê |
|---|---|---|
| Verificador | `go/cpsync` (`Verify`), `java/cli` (`dev.possessio.cli.sync.Verifier`) | §5 na mesma ordem e com os mesmos motivos; os dois passam `spec/contract/control-plane-sync-cases.json` (86 casos, `bun tools/contract/generate-sync.ts`) |
| Pull | `cpsync.HTTPFetcher` | `GET` por HTTPS com mTLS e o certificado do gate (BK-R10); o servidor é conferido contra a CA de infraestrutura fixada; sem redirecionamento, 1 MiB no máximo; a organização vem do único O do certificado |
| Armazenamento | `cpsync.Store` | `bundle.json` no diretório de estado (0700), gravado em arquivo temporário, com fsync e rename; recarregado e verificado de novo na partida |
| Executor | `cpsync.Runner` | Puxa, verifica, aplica, grava, registra. Aplica as rotas no gate em execução sem reiniciar (`gate.ApplyPolicy`, um ponteiro atômico); o parser do próprio gate ainda pode recusá-las (`bundle.POLICY_REJECTED`, política atual mantida). Depois do prazo, rotas em `enforce` recusam com 503 `unavailable.POLICY_STALE` e `cpsync.stale` sai uma vez; um bundle novo e válido desfaz. No reinício o bundle gravado passa de novo pela regra de hoje (integridade, assinaturas, versão, piso, segunda assinatura em todo afrouxamento). Recusado por qualquer motivo, ele não vale, e o gate também não volta calado ao arquivo local, mais frouxo: as revogações da CRL e a postura `paranoia` gravadas seguem (só apertam, e só se a assinatura de controle e a organização ainda conferem), as rotas em `enforce` recusam como em política vencida e `cpsync.stored_refused` sai como alarme, até o control plane mandar um bundle que passe A referência do reinício é a âncora (`anchor.json`, o último bundle aplicado com as duas assinaturas, conferido de novo contra o arquivo local): um bundle de uma assinatura aceito depois dela é conferido contra ela, não contra o arquivo local. Em espera, os bundles seguintes são conferidos contra essa referência mais o que o gravado aperta (versão, `paranoia`, revogações): voltar a versão ou tirar qualquer um deles é afrouxar e pede as duas assinaturas. `bundle.json` sumido quando a âncora ou o registro de mudanças mostram que havia um fica em espera do mesmo jeito (`store.MISSING`). Rotas do gravado recusado que só apertam em relação à referência passam a fazer parte dela. Em espera, o mesmo bundle servido de novo é conferido contra a referência: a âncora tira da espera, o gravado recusado por um motivo que passou (relógio) é aplicado, o afrouxamento de uma assinatura segue recusado. `bundle.json` é gravado antes de `anchor.json`. |
| CRL | `cpsync.CRLExtension` | Extensão do gate que recusa com 403 `mtls.REVOKED` uma requisição permitida cujo certificado de cliente está em `crl.revoked` (só restringe) |
| JWKS | `cmd/possessio-gate` | O JWKS do IdP do bundle aplicado substitui a fonte local enquanto existir |
| Registro de mudanças (BK-R15) | `cpsync.ChangeLog`, log de decisão | `changes.jsonl` no diretório de estado, uma linha encadeada por hash por mudança aplicada (versão, versão anterior, digest, resumo do diff, afrouxamentos, signatários); os eventos `cpsync.applied`, `cpsync.loaded`, `cpsync.refused`, `cpsync.stale` e `cpsync.recovered` entram no log JSON encadeado do gate, que o coletor do SIEM já lê |
| Telemetria (BK-R16) | `cpsync.Telemetry` | Desligada a menos que `telemetry.enabled`; só contagens por rota, decisão e motivo, e o que não é identificador opaco conta como `other`; enviada pelo mesmo mTLS |
| Gate | `cmd/possessio-gate` | `POSSESSIO_SYNC_CONFIG` aponta para um JSON (`enabled`, `url`, `certFile`, `keyFile`, `serverCaFile`, `stateDir`, `intervalSeconds`, `floor`, `telemetry`; os quatro caminhos são absolutos e já na forma limpa); sem ela, o gate roda só com `possessio-gate.json` |
| Compose (BK-CO39) | `deploy/hardening/compose/compose.sync.yaml`, `start.sh`, `service-setup.sh`, `units.sh` | Desligado por padrão. `POSSESSIO_SYNC_CONFIG=/etc/possessio/sync/sync.json` no `host.env` (a pasta da configuração mais `/sync/sync.json`; outro valor recusa a subida) faz o `start.sh` somar o `compose.sync.yaml`: o gate lê `/etc/possessio/sync` só leitura (`sync.json`, certificado, chave, CA do servidor, nomeados por esses caminhos) e grava o estado em `/var/lib/possessio-sync`, que precisa ser o `stateDir`; essa pasta é só do gate. A console recebe só uma cópia do `bundle.json`, só leitura, de `${POSSESSIO_DATA_DIR}/sync-bundle`, e o `-sync-bundle` pelo entrypoint (o da imagem mais a opção, que assim se soma ao comando da produção ou da matrícula). A unidade do host `possessio-sync-bundle.path` recopia como o usuário 65532 cada vez que o gate troca o pacote por rename (`dd` sem seguir link, no máximo 1 MiB); montar o próprio arquivo deixaria a console no pacote de quando subiu. Toda subida (a instalação e cada atualização passam por ela) roda `possessio-gate sync-trust` pela imagem do gate verificada, sem rede e só com a pasta do sync só leitura, e põe `trust.json` em `/etc/possessio/sync-trust` (0644, nunca com membro `d`); se falhar, a subida avisa, a pilha sobe e a tela diz `no_trust` |
| CLI | `possessio sync sign`, `delegate`, `verify`; `doctor` | `sign` monta o payload a partir do `possessio-gate.json` (ou `--policy`) e recusa o que o gate recusaria; `sign --bundle … --second-signer …` acrescenta a assinatura local ao mesmo payload; o `doctor` confere `sync.floor` (raiz fixada) e `sync.bundle` (aceito, idade, `nextUpdate` em menos de 24 h ou de um quarto da janela) pela seção `sync` do `possessio.yaml` |
| Updater | `java/updater` `BundleRollout` | Um bundle novo passa pelos passos do canário do S-0012 por `Ports.BundlePublisher` (a fração dos gates que o recebe); bundle que muda `deviceCa` ou `jwks` é recusado para rollout automático (BK-U12); uma regressão para o rollout, abre incidente e chama alguém para assinar a versão seguinte, porque os gates recusam versão menor |

Fora: aplicar o `registryDelta` no cadastro (ele é verificado e guardado), entregar `deviceCa` e CRL ao Envoy (SDS), o próprio servidor do control plane.
