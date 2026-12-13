# S-0015 · Linguagens de implementação: Go no servidor da suíte; JVM só na integração com plataformas JVM

[English](S-0015-implementation-languages.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-28, com as condições do §9; medição no §13; PKI, CRL e matrícula no §14.
- Contexto: o lado servidor da suíte decide sobre cada requisição (gate, validador, DBSC, guard, deceive), roda no
  host legado do cliente (`possessio-sensor`), emite e revoga certificados de aparelho (PKI e matrícula) e precisa se
  encaixar em plataformas JVM que o banco já tem (Keycloak, gateways JVM). Os critérios do mantenedor são segurança,
  desempenho, auditabilidade, integração com outros componentes de segurança e manutenibilidade, e o sensor precisa
  rodar em hosts antigos, como CentOS 6 e Ubuntu 12.04, com a meta de cobrir ao menos 70 % dos sistemas operacionais de
  servidor em uso.
- Decisão: **Go** em tudo o que está no caminho da requisição (gate, validador, DBSC, guard, deceive, servidor de
  passkey), no `possessio-sensor`, na PKI, na CRL e na matrícula. A **JVM** entra só onde a plataforma do cliente a
  exige: os providers do Keycloak (com o verificador de passkey que o autenticador usa) e a biblioteca de validação e o
  verificador `possessio-context` embarcáveis em backends e gateways JVM.

Os números de latência, memória e partida citados aqui vêm da medição do §13. Todo outro número é uma expectativa e
está marcado como tal.

## 1. O que o servidor da suíte precisa fazer

| Componente | Papel | Onde roda |
|---|---|---|
| `possessio-gate` | Serviço de decisão: `ext_authz` v3 por gRPC, API HTTP de check, Redis, PostgreSQL | Ao lado de cada serviço legado (perfil A) ou na borda |
| `possessio-server` | Validador DPoP, vínculos, nonce, XFCC, regra do modo | Dentro do gate; também embarcado em backends JVM |
| `possessio-dbsc`, `possessio-guard`, `possessio-deceive` | Sessão DBSC, contratos e patches virtuais, desvio para a zona de engano | Dentro do processo do gate (S-0009, S-0013, S-0014) |
| `possessio-passkey-server` | Verificador de step-up | Dentro do gate; também no autenticador do Keycloak |
| `possessio-pki`, `possessio-crl`, `possessio-enroll` | Perfil do certificado, CRL sem IDP, matrícula e cadastro | Serviço próprio, ao lado do gate |
| `possessio-sensor` | Logs, integridade de arquivos, contenção | No host legado do cliente |
| `possessio-keycloak` | Providers do IdP | Dentro do Keycloak |
| `possessio-context` | Verificador do `Possessio-Context` no backend | No backend do cliente |

A conformidade é neutra de linguagem: `spec/contract/validator-cases.json` e `spec/contract/gate-cases.json` rodam
contra qualquer implementação por um adaptador de linha em stdin/stdout (`tools/contract/run.ts`), e
`spec/vectors/vectors.json` é compartilhado pelos SDKs e pelo servidor.

## 2. Custos que pesam no caminho da requisição

- **Tamanho por sidecar.** O perfil A põe um gate ao lado de cada serviço legado; memória residente e tempo de partida
  contam por instância.
- **Instância fria é rotina.** O S-0012 troca gates continuamente com canário condicionado à latência.
- **Base de confiança.** Um binário estático sobre base `static`, sem shell e sem libc, com um conjunto pequeno e
  estável de chamadas de sistema, é o que permite as políticas de runtime mais estritas do S-0011 (BK-H11, BK-H31). Um
  runtime com JIT precisa de memória gravável e depois executável.
- **Dependências.** O processo tier-0 deve ter o mínimo de dependências de terceiros.

## 3. As linguagens contra os critérios

| Critério | Go | Rust | Python |
|---|---|---|---|
| Segurança de memória | Sim (uma corrida de dados pode quebrá-la; `-race` no CI) | Sim, inclusive corridas de dados; `unsafe` é pesquisável | Sim |
| Falha típica | Erro ignorado, nil dereference (panic), `encoding/json` permissivo | Panics; erros de lógica | Erros de tipo em execução; confusão de dependências |
| Latência no caminho quente | Cumpre a meta; pausas de GC abaixo de 1 ms; sem aquecimento | Melhor latência de cauda; sem GC | Não cumpre com confiança (interpretador, GIL) |
| Partida e memória | Milissegundos, dezenas de MB | Milissegundos, poucos MB | Centenas de ms, dezenas de MB |
| Criptografia e FIPS | Biblioteca padrão, auditada; módulo FIPS 140-3 nativo desde o Go 1.24, sem cgo (estado da validação **não verificado**); PKCS#11 exige cgo | `rustls` com `aws-lc-rs` (há build FIPS) ou `ring` | Bindings do OpenSSL |
| Cadeia de suprimentos | Banco de checksums e `go.sum` por padrão, vendoring, `govulncheck` com alcançabilidade; biblioteca padrão primeiro | `Cargo.lock`, `cargo-vet`, `cargo-deny`; árvores de centenas de crates para gRPC | PyPI; a mais fraca das três |
| Build reproduzível, SBOM, SLSA | Direto (`-trimpath`, informação de build embutida no binário) | Direto | Difícil para um runtime congelado |
| Auditabilidade | Linguagem pequena, uma formatação, pouca mágica; rápida de ler para um auditor externo | Mais difícil de ler para auditor que não escreve Rust | Tipagem dinâmica esconde contratos |
| `ext_authz` e `ext_proc` do Envoy | `go-control-plane` é a API Go do próprio Envoy | Crates da comunidade sobre `tonic` | Possível; não para o caminho quente |
| step-ca, Sigstore, SPIFFE, Kubernetes, OCI | As implementações de referência são Go | Parcial | Parcial |
| Padrões RE2 e CEL com custo estático (BK-G11) | `regexp` é RE2 por construção; `cel-go` é o CEL de referência, com estimador de custo em compilação | O crate `regex` é linear; os crates de CEL são novos | Bindings |
| Keycloak, gateways JVM | Impossível em processo | Impossível em processo | Impossível em processo |
| Mantenedores no Brasil (julgamento, sem pesquisa) | Comuns em fintechs e times de infraestrutura | Escassos e caros | Abundantes, mas não para este tipo de código |

Rust seria a escolha mais forte para o gate só por segurança e latência de cauda. Não é recomendado porque o custo do
gate é dominado por uma verificação de assinatura e uma consulta de cache, então o ganho sobre Go é pequeno (§13), e o
custo é real: poucos mantenedores, um caminho mais lento até a auditoria pelo time de um banco e uma árvore de
dependências uma ordem de grandeza maior para gRPC.

A última linha da tabela é o motivo da integração JVM: um provider do Keycloak e um filtro dentro de um gateway JVM só
existem dentro da JVM.

## 4. `possessio-sensor` e hosts legados

A especificação do guard já diz que hashes de arquivo e FIM precisam de um agente no host do backend (BK-G53, item de
pesquisa R3). Esse agente é o `possessio-sensor`, o único módulo que roda no servidor legado. Pelas release notes de
cada toolchain, **a confirmar em máquinas virtuais reais**:

| | CentOS 6 (kernel 2.6.32, glibc 2.12) | Ubuntu 12.04 (kernel 3.2, glibc 2.15) |
|---|---|---|
| Go, estático (`CGO_ENABLED=0`, sem libc) | Só até o **Go 1.23**; do Go 1.24 em diante exige kernel 3.2. O Go 1.23 saiu do suporte upstream em agosto de 2025 | **O Go atual funciona** (kernel mínimo 3.2) |
| Rust, estático com musl | Só até o Rust 1.63 (2022); versões posteriores exigem kernel 3.2 | O Rust atual funciona com o target musl; o target glibc não (precisa de 2.17) |
| Runtimes que exigem glibc 2.17 | Não rodam | Não rodam |
| Python | Python 2.6.6 do sistema com OpenSSL 1.0.1e: sem SNI, sem controle sobre TLS 1.2, sem TLS 1.3 | Python 2.7.3 do sistema: mesmos limites; ambos sem suporte |
| eBPF, Tetragon | Não disponíveis | Não disponíveis (o kernel 3.2 é anterior ao eBPF) |
| Filtro seccomp, contêineres | Não disponíveis (o filtro seccomp veio no 3.5) | Não disponíveis |
| O que substitui o Tetragon | `inotify` para eventos de mudança, regras de watch do `auditd` para saber quem mudou o quê, varredura periódica completa de hash como fonte da verdade | O mesmo, mais `fanotify` |

Consequências para o desenho:

1. **Só um binário estático é viável nesses hosts, e Go é o prático.** Ele carrega a própria pilha TLS 1.3, então o
   sensor não depende do OpenSSL 1.0.1 do host, e não precisa de runtime instalado.
2. **Sensor enxuto, análise em outro lugar.** O sensor acompanha logs, observa e calcula hash de arquivos e envia os
   dois por mTLS só de saída a um coletor num host suportado. A avaliação do conteúdo dos arquivos do servidor web
   (detecção de web shell, diferença contra o manifesto de release do BK-G50) roda no coletor.
3. **Um código-fonte, três camadas de build; nunca uma toolchain congelada para todos.** O Go 1.20 é a última versão que
   suporta ao mesmo tempo o kernel 2.6.32 e o Windows 7 / Server 2008 R2 / 2012, e saiu do suporte upstream em 2023.
   Fixar o sensor inteiro nele poria todos os hosts, inclusive a maioria suportada, numa biblioteca padrão sem
   correções.

   | Camada | Toolchain | Cobre | Suporte |
   |---|---|---|---|
   | `modern` | Go atual, atualizado a cada release | Linux com kernel 3.2 ou mais novo (Ubuntu 12.04 incluso), Windows 10 / Server 2016 ou mais novo | pleno |
   | `legacy-linux` | último Go para kernel 2.6.32 (1.23.x) | CentOS / RHEL 6 | melhor esforço |
   | `legacy-windows` | último Go para Windows 7 / Server 2008 R2 / 2012 (1.20.x) | essas versões do Windows | melhor esforço |

   O código declara `go 1.20` no `go.mod` e usa só a biblioteca padrão, então o mesmo código compila nas três camadas
   (sem `slices`, `maps`, `log/slog`, range sobre inteiros nem outras adições posteriores fora de arquivos com build
   tag). Um binário legado se limita a coletar, calcular hash e enviar; faz só mTLS de saída para um coletor fixado por
   chave.
4. **Alternativa sem agente para o 2.6.32:** o coletor puxa arquivos e logs por SSH e o host encaminha `auditd` e
   `rsyslog` de forma nativa. O FIM vira varredura periódica em vez de eventos, e o OpenSSH 5.3 exige algoritmos legados
   habilitados do lado do coletor.
5. **Quanto vale o sensor.** Esses sistemas não recebem mais correções de segurança. Root no host consegue cegar ou
   forjar o sensor, e nenhum endurecimento de contêiner do S-0011 se aplica ali. Os relatórios dele são sinais de
   detecção e insumo de propostas; o silêncio de um sensor nunca é evidência de host íntegro, e nenhuma decisão do gate
   afrouxa por causa dele.
6. **O proxy e o gate não vão para esses hosts.** Não se espera que os builds oficiais do Envoy rodem ali (**não
   verificado**). Hosts legados são atendidos pelo perfil B ou por um gate num host suportado à frente; o gate ainda
   poderia rodar no Ubuntu 12.04 se preciso.

## 5. Decisão por componente

| Componente | Linguagem | Por quê |
|---|---|---|
| `possessio-gate` (`ext_authz`, `ext_proc`, check HTTP) | **Go** | Tamanho por sidecar, sem aquecimento sob atualização contínua, imagem estática para o S-0011, API Go do próprio Envoy (§13) |
| `possessio-server` (validador) | **Go** no gate | Roda no processo do gate; os 58 casos do validador e os vetores compartilhados são o teste de aceitação |
| `possessio-dbsc` | **Go** | Terminado no gate (S-0009); roda no processo do gate |
| `possessio-guard` | **Go** | Roda no núcleo de decisão do gate (S-0014); RE2 e CEL com limite de custo em compilação são nativos em Go |
| `possessio-deceive` | **Go** | A decisão de desvio roda no gate; o tarpit segura muitas conexões lentas, o que é barato com goroutines |
| `possessio-passkey-server` | **Go** no gate | O módulo de step-up usa a versão Go em processo |
| `possessio-sensor` e o coletor dele | **Go**, estático, só biblioteca padrão, três camadas de build | A única opção que roda nos hosts legados (§4) |
| `possessio-pki`, `possessio-crl`, `possessio-enroll` | **Go** (§14) | Um único runtime no servidor da suíte fora do Keycloak; o cadastro é lido pelo gate; a chave da intermediária assina por `crypto.Signer` sobre a API do KMS ou do HSM de rede |
| Integração JVM: `possessio-keycloak`, o verificador de passkey do autenticador, a biblioteca de validação e o `possessio-context` embarcáveis | **JVM** (obrigatório) | SPI do Keycloak e gateways e backends JVM só aceitam código que roda na JVM (§3, última linha) |

A regra por trás da tabela: o que roda no caminho da requisição, no host do cliente ou conversa sobretudo com o
ecossistema cloud-native é Go; o que precisa viver dentro de uma plataforma JVM do banco entra como integração JVM, com
os mesmos casos de contrato e vetores.

As ferramentas do operador que não ficam no caminho da requisição (a CLI `possessio`, o updater e as ferramentas de
autoria do guard) seguem a especificação própria de cada uma (`cli.md`, `continuous-update.md`, `guard.md`) e são
distribuídas como artefato assinado por plataforma.

## 6. Custo permanente

O validador DPoP e o verificador de passkey existem duas vezes: no gate e na integração JVM. É o mesmo dever que o
projeto já tem entre os SDKs Swift e Kotlin, e a suíte de contrato o sustenta. Guard, deceive e DBSC existem uma vez só.

## 7. Riscos e controles

| Risco | Controle |
|---|---|
| O validador do gate e o da integração JVM divergem (diferença entre parsers é o bypass clássico) | Casos de contrato e vetores precisam passar de forma idêntica nos dois; fuzzing diferencial no CI, mesma entrada, mesmo resultado e mesmo motivo |
| `encoding/json` aceita chaves duplicadas, casa nomes de campo sem distinguir maiúsculas e tolera UTF-8 inválido | Parser estrito próprio (`go/jsonstrict`); `encoding/json` proibido por lint em entradas de segurança |
| Panic ou erro ignorado vira falha aberta | Recuperação na fronteira da decisão devolve negação; `errcheck`, `staticcheck`, switches exaustivos nos tipos de decisão; `-race` no CI |
| Entram dependências num processo que não tinha nenhuma | Lista permitida: gRPC, protobuf, tipos da API do Envoy, `cel-go`, `pgx`; em vendor; contadas e revisadas a cada atualização; `govulncheck` bloqueante |
| PKCS#11 exige cgo | O gate, a CRL e o provisioner do step-ca assinam por API de KMS (`crypto.Signer`), sem cgo; um HSM só PKCS#11 precisa de um proxy de KMS na frente (§14) |
| Toolchains congeladas nas camadas legadas do sensor | Limites e divulgação do §4, item 3; a camada `modern` é o padrão e a única com suporte pleno |

## 8. Variantes descartadas

- **Rust no gate e no sensor.** Melhor segurança e latência de cauda; a mais lenta para montar time e auditar; árvore de
  dependências maior; suporte ao CentOS 6 não melhor que o do Go.
- **Rust só no processo do gate, Go no resto.** Põe as garantias mais fortes em tempo de compilação onde a entrada não
  confiável é interpretada, mas "só o gate" é o DBSC, o guard e o deceive juntos (cerca de 13 000 linhas, não 3000),
  acrescenta uma terceira linguagem de servidor num time pequeno, exige CEL com limite de custo em compilação (se algum
  crate tem **não foi verificado**) e uma árvore de centenas de crates para gRPC, Redis, PostgreSQL e KMS. Port e
  revisão esperados mais lentos (**estimativa**).

## 9. Condições

1. **Medição.** O gate passa em todos os casos de contrato (validador e gate) e vetores pelo runner neutro e é medido no
   laboratório (`deploy/lab/bench`): latência acrescentada em p50, p99 e p99.9, tempo da partida até a primeira decisão
   correta, memória (§13).
2. **Casos neutros primeiro.** Os testes do guard (GT-01 a GT-25), do deceive e do DBSC existem como casos JSON, como o
   validador e a passkey.
3. **Hosts legados.** O binário `modern` do sensor é executado numa máquina virtual Ubuntu 12.04 e no CentOS 6, e cada
   camada legada no seu alvo. A meta de 70 % é conferida contra uma fonte datada de market share escolhida na
   especificação do sensor; nenhum número desses foi verificado aqui.
4. Os controles do §7 estão no CI.

## 10. Alternativas rejeitadas

- Python em qualquer componente distribuído (§3).
- Fixar o sensor inteiro no Go 1.20 para um binário cobrir todos os hosts (§4, item 3).
- Um componente em C ou C++, inclusive um sensor em C para o kernel 2.6.32: código sem segurança de memória nos hosts
  menos capazes de contê-lo (mesmo raciocínio do S-0010).
- Um runtime instalado no host legado só para o sensor: um nível de linguagem a mais, num runtime sem correções.
- Manter guard, deceive e DBSC em duas linguagens.

## 11. Consequências

- O pipeline de release tem uma toolchain Go fixada por digest (S-0011), e o código do servidor fica em `go/`.
- A integração JVM fica em `java/` e roda os mesmos casos de contrato e vetores.
- O `possessio-sensor` tem especificação e ameaças próprias (confiança nos relatórios do sensor, atualização em hosts
  sem ferramenta de assinatura, privilégio necessário para o `auditd`, as toolchains congeladas das camadas legadas).
- Os enunciados em Lean não mudam.

## 12. Não verificado

- Todo número de latência, memória e partida fora do §13; os números do §13 vêm de uma VM x86-64 na nuvem com 4 vCPU,
  não do hardware do banco.
- O fuzzing diferencial entre o validador do gate e o da integração JVM (§7).
- O estado da validação FIPS 140-3 do módulo nativo do Go.
- O market share de sistemas operacionais de servidor e, portanto, quais camadas a meta de 70 % exige.
- O kernel e a versão de Windows mínimos das releases de Go vigentes na implementação, e a última release de Go para
  cada alvo legado; o comportamento do Go atual no kernel do RHEL 6; `fanotify` no RHEL 6.
- Envoy nos hosts legados.

## 13. Medição (2026-11-28)

Laboratório (`deploy/lab/bench`): uma VM x86-64 na nuvem, 4 vCPU, Docker; Envoy 1.36.2 (`--concurrency 2`), Redis 7.4,
PostgreSQL 17, o backend de eco. 20 000 requisições medidas por linha depois de aquecer, uma conexão sequencial salvo
indicação. O caminho *permitido* é a decisão inteira da rota `dpop+device`: proof ES256 com `ath`, access token ES256,
anti-downgrade, busca no cadastro, `SET NX` no Redis, INSERT síncrono da observação no PostgreSQL, asserção ES256.
Latências em ms.

| | Go | Rust (implementação mínima, só para medir) |
|---|---|---|
| Gate sozinho (gRPC), permitido, p50 / p99 / p99.9 | 1,01 / 1,70 / 3,59 | 1,04 / 1,76 / 3,64 |
| Gate sozinho (gRPC), recusa sem token, p50 / p99 | 0,15 / 0,33 | 0,11 / 0,24 |
| Acrescentado pelo `ext_authz` via Envoy, permitido (8080 − 8082 por percentil), p50 / p99 / p99.9 | 1,43 / 2,13 / 3,04 | 1,41 / 2,25 / 2,52 |
| 16 conexões via Envoy, permitido: req/s, p99 | 1762, 17,8 | 1586, 25,8 |
| Do start do contêiner à primeira permissão correta, mediana de 5 | 247 | 222 |
| RSS depois da partida / depois das rodadas (MiB) | 18 / 24 | 5 / 7 |

Só CPU, sem rede (`possessio-microbench`), por decisão permitida: Go 0,18 ms; só a verificação ES256, 0,07 ms.

Leitura:

1. **O Go cumpre a meta do perfil A**: 1,70 a 1,92 ms em p99 no gate sozinho, em duas rodadas, num caminho com duas idas à rede (Redis e
   o INSERT no PostgreSQL). A folga é pequena, e a maior parte de 1 ms é E/S, não CPU: tirar o INSERT da observação do
   caminho da requisição é a próxima alavanca.
2. **Memória e partida** ficam em dezenas de MiB e frações de segundo, o que cabe no perfil A com um gate por serviço.
3. **Rust** empata com o Go no caminho permitido, onde a E/S domina, e ganha em memória, CPU e latência de recusa. Os
   números não mostram uma latência de que o caminho da requisição precise e que o Go não entregue, então não
   justificam sozinhos o custo do §8.

## 14. PKI, CRL e matrícula (2026-11-28)

Decisão do mantenedor: `possessio-pki`, `possessio-crl` e `possessio-enroll` são Go (`go/pki`, `go/enroll`).

1. Vetores de referência em `go/{pki,enroll}/testdata/reference-vectors.json` fixam as entradas e as saídas: o
   `tbsCertList` da CRL, o fragmento do `ca.json`, a JWK, o PEM do CSR, a auditoria canônica e encadeada e o
   `device_id` saem iguais byte a byte. A assinatura ECDSA é aleatória, então a conferência da CRL é no `tbsCertList`.
2. Só biblioteca padrão, sem cgo, além do `pgx` que o gate já usa para o cadastro. A resposta do step-ca é lida pelo
   `jsonstrict`; nenhuma entrada de segurança passa por `encoding/json`.
3. A CRL publicada sai do `possessio-crl` e nunca tem Issuing Distribution Point (BK-A23): o step-ca sempre o põe,
   crítico, e o BoringSSL recusa. Há teste que confere a ausência, e o teste contra o step-ca real confere que a CRL dele
   tem IDP e a nossa não.
4. Escolhas estritas: o subject do certificado é comparado byte a byte, e o CSR é lido em DER estrito (comprimento não
   mínimo é recusado).
5. Assinatura por `crypto.Signer` (decisão do mantenedor, 2026-11-29): a chave da intermediária e a do provisioner
   ficam num KMS ou HSM de rede atrás de um `crypto.Signer` genérico (`go/keys`: arquivo só no laboratório, AWS KMS e
   Vault Transit); um HSM que só fala PKCS#11 recebe um proxy de KMS na frente. Sem cgo e sem PKCS#11 em processo.
6. No iOS a App Attest só se vincula à chave mTLS depois de o certificado estar instalado. A matrícula tem um estado
   `pending_attestation` com prazo curto (padrão 5 min, teto de 10, decisão do mantenedor de 2026-11-29): o certificado
   sai, o aparelho fica inativo no gate, e só vira `active` com uma atestação válida contra o `clientDataHash` que o
   servidor recalcula (BK-B8, BK-B15) com o SPKI da chave mTLS; sem ela, a varredura revoga o aparelho e o certificado.
7. `cRLNumber` que só cresce (decisão C do mantenedor, 2026-11-29, ST-193): o `BuildCRL` continua sem estado; o
   `pki.CRLPublisher` guarda o último número por intermediária num `CRLNumberStore` (arquivo atômico ou o PostgreSQL do
   cadastro), reserva o próximo antes de assinar e recusa menor ou igual; `InspectCRLAgainst` e `pki.CRLMonitor` acusam
   a regressão na borda (BAT-PKI-19).
