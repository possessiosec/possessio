# Hardening de implantação

[English](hardening.md) · **Português (Brasil)**

> Rascunho 0.2.0 · 2026-11-29 · implementação de referência em [`deploy/hardening/`](../../deploy/hardening/README.pt-BR.md) (status no §5). Decisão: [S-0011](adr/S-0011-deployment-hardening.pt-BR.md).

## 1. Por quê

O gate, o serviço de enrollment e a PKI agora são tier-0: quem executa código dentro deles pode emitir context assertions, alterar o estado de dispositivos ou emitir certificados. As bibliotecas podem estar corretas e a implantação ainda assim falhar por causa de uma tag de imagem mutável, de um contêiner rodando como root ou de uma exploração em uma dependência que ninguém percebe em tempo de execução. O laboratório usa tags móveis hoje. A suíte não pode ser entregue assim.

## 2. Requisitos (`BK-H`)

### Imagens

| ID | Regra |
|---|---|
| BK-H10 | Toda imagem da suíte é construída sobre bases Chainguard ou Wolfi (distroless é aceitável), sem shell nem gerenciador de pacotes na imagem de runtime. |
| BK-H11 | Os contêineres rodam com usuário não root, sistema de arquivos raiz somente leitura, todas as capabilities do Linux removidas (apenas `NET_BIND_SERVICE` quando uma porta abaixo de 1024 for inevitável), `no-new-privileges`, seccomp `RuntimeDefault` ou mais restritivo, e um perfil AppArmor ou SELinux. |
| BK-H12 | Os arquivos Compose e os charts Helm gerados aplicam BK-H11 por padrão. `doctor` reporta qualquer contêiner da suíte que rode sem isso (BK-L20). |

### Cadeia de suprimentos

| ID | Regra |
|---|---|
| BK-H20 | Toda imagem e todo binário são assinados com Sigstore cosign keyless (a identidade de CI do projeto), com um SBOM (SPDX ou CycloneDX) e proveniência SLSA Build Level 3 anexados como attestations. |
| BK-H21 | Toda implantação referencia imagens por digest, nunca por tag. `init` resolve os digests e `doctor` rejeita uma referência apenas por tag. |
| BK-H22 | O cluster ou o host verifica assinaturas e proveniência antes de executar uma imagem (admissão por Kyverno ou Sigstore policy-controller no Kubernetes, `cosign verify` no script de inicialização do Compose). A assinatura precisa estar no log de transparência e ter a hora provada, pela entrada do log ou por um carimbo de tempo assinado; sem nenhum dos dois é recusada. Imagens sem assinatura ou não verificáveis não iniciam no perfil de produção. |
| BK-H23 | As imagens de terceiros que a suíte implanta (Envoy, Keycloak, step-ca, Redis, PostgreSQL) são fixadas por digest a partir de seus publicadores oficiais, analisadas com SCA bloqueante e atualizadas pelo mesmo pipeline. |
| BK-H24 | Todo Envoy fixado (produção, Kubernetes, laboratórios, ferramentas de validação) está no piso da sua linha com as correções de falhas críticas públicas (1.36.12 para a falha do libbrotlidec CVE-2026-111497), nunca numa tag `-latest`, e nenhuma configuração liga filtro decompressor HTTP (ST-743). |

### Host e runtime

| ID | Regra |
|---|---|
| BK-H30 | Os hosts usam um SO imutável otimizado para contêineres (Bottlerocket, Flatcar ou Talos). RHEL ou Ubuntu endurecido ao CIS Nível 2 é a alternativa suportada. |
| BK-H31 | Recomenda-se detecção em runtime com Tetragon (Falco é aceito onde a organização já o executa). A suíte distribui regras para seus próprios processos: execução inesperada de processos, escritas fora dos volumes permitidos e conexões de saída que não sejam Redis, PostgreSQL, KMS, JWKS e o backend. |
| BK-H32 | O gate, o serviço de enrollment e a CA rodam em nós ou pools de nós separados do workload legado, quando a plataforma permitir. Network policy limita cada um aos peers definidos em [architecture.md §6](architecture.pt-BR.md). |
| BK-H33 | Na máquina da borda e do gate a base protegida é **obrigatória** (S-0053): Shirudo com as upatches da suíte (completa) ou Tetragon com as políticas da suíte (provisória). Regras em [protected-base.pt-BR.md](protected-base.pt-BR.md) (`BK-PB*`). Fora dela o runtime shielding continua opcional. |

### Segredos e tráfego interno

| ID | Regra |
|---|---|
| BK-H40 | As chaves da CA, a chave de assertion do gate, a chave de assertion do edge e as chaves HMAC de nonce ficam em um HSM ou KMS e são usadas lá. Nunca são exportadas. |
| BK-H41 | Os demais segredos (banco de dados, Redis, credenciais de cliente do IdP, chaves de webhook) vêm do External Secrets ou do Vault, com vida curta e rotação. Nunca em variáveis de ambiente, camadas de imagem, arquivos Compose ou Git. |
| BK-H50 | Todo salto interno usa mTLS (identidades SPIFFE/SPIRE, ou certificados da CA de infraestrutura de BK-A26). |
| BK-H51 | A network policy nega por padrão. Cada serviço recebe ingress apenas de seus chamadores e egress apenas para os peers de que precisa (Redis, PostgreSQL, KMS, JWKS, backend). |

## 3. Shirudo, em resumo

Conferido na documentação do próprio projeto (README, FAQ e requisitos de sistema em docs.shirudo.dev): código
aberto (BSD-2-Clause), da OpenAI com a Cisco, descrito como uma reescrita do Tetragon; sem agente e sem porta aberta,
só comandos avulsos e timers do systemd; as "upatches" são programas BPF assinados (ML-DSA-87) carregados sobre um
chaveiro BPF selado no boot e atestado com o TPM. Exige kernel com a ABI de carregador BPF assinado e os patches do
projeto, TPM 2.0 (TPM de software em VM), UKI com Secure Boot e systemd 256 ou mais novo; nenhum kernel de
distribuição atende ainda, e o projeto diz que não é para produção. Recusa carga BPF não assinada, então Cilium, Falco
ou um Tetragon avulso não rodam junto.

Como a suíte o usa: o S-0053 torna a base protegida obrigatória na máquina da borda e do gate, com o Shirudo como base
completa e o Tetragon como provisória até o Shirudo rodar em kernel de distribuição
([protected-base.pt-BR.md](protected-base.pt-BR.md)).

## 4. Critérios de aceitação

1. `doctor` falha em um contêiner da suíte rodando como root ou com sistema de arquivos raiz gravável (BK-H11, BK-H12).
2. Uma stack de produção se recusa a iniciar uma imagem referenciada por tag ou sem assinatura válida (BK-H21, BK-H22).
3. Todo release tem assinatura, SBOM e proveniência que são verificados com `cosign verify-attestation` (BK-H20).
4. Um shell iniciado dentro do contêiner do gate gera um alerta de runtime com as regras distribuídas (BK-H31).

## 5. Status da implementação (2026-11-29)

**Implementado** = código ou configuração com testes neste repositório; **parcial** = parte da regra é imposta e o
resto depende da plataforma ou falta; **doc** = configuração de referência ou lista de verificação, sem teste.
Testes: `deploy/hardening/test/run.sh` (offline, com stubs), e `POSSESSIO_HARDENING_DOCKER=1` para as provas em Docker.

| ID | Status | Onde | O que ainda falta |
|---|---|---|---|
| BK-H10 | implementado | `deploy/hardening/images/` (gate em `chainguard/static`, Keycloak e CLI em `chainguard/jre`), `images.lock` | A imagem do gate é construída e provada nos testes (sem `sh`, usuário 65532, raiz só leitura); a do Keycloak foi construída e iniciada à mão (sem `sh`, 65532, só leitura, provider carregado), fora dos testes automáticos; imagens de serviço JVM e da CLI não construídas; enroll, pki e updater ainda são bibliotecas sem processo |
| BK-H11 | implementado | `compose/compose.production.yaml`, `k8s/base/`, `apparmor/possessio-default`, `check-runtime.sh` | Perfil AppArmor não carregado em host real nos testes; o Bottlerocket usa SELinux |
| BK-H12 | implementado | `check-runtime.sh`; `possessio doctor` (`container.*` pelo compose, `running.*` pelo `docker inspect` com `--inspect` ou `--probe`) | Pods do Kubernetes conferidos pelos manifestos, não pela API em execução |
| BK-H20 | parcial | `sign.sh` (cosign keyless, SBOM CycloneDX e SPDX com syft, provenance SLSA v1 com `cosign attest`) | Provado só com stubs (sem identidade OIDC offline); SLSA Build L3 depende do builder hospedado e isolado do CI |
| BK-H21 | implementado | `check-digests.sh`, `pin-digests.sh`, `images.lock`; Kyverno `possessio-require-digest`; `doctor` (`images.digest`, `running.image-digest`) | — |
| BK-H22 | implementado | `verify.sh` + `trust-policy.txt`, `compose/start.sh` (nada sobe sem verificação); Kyverno `possessio-verify-images` | Políticas do Kyverno não aplicadas a um cluster nos testes; verify provado com stubs |
| BK-H23 | parcial | Imagens de terceiros por digest no `images.lock`; `pin-digests.sh --check` detecta tag que andou | Envoy, Keycloak, step-ca, SPIRE e Vault ficam como `digest-pinned` (os publicadores não assinam com cosign); o SCA bloqueante é da lane da CI |
| BK-H24 | implementado | `deploy/hardening/test/envoy-pin.test.sh`: Envoy 1.36.13 no `images.lock`, Compose, Kubernetes, laboratórios e `tools/edge/validate.sh`; sem filtro decompressor | — |
| BK-H30 | doc | `host/bottlerocket.toml`, `host/flatcar.bu`, `host/cis-level2.pt-BR.md` | Não executado; Talos não coberto |
| BK-H31 | implementado | `tetragon/` (32 `TracingPolicy` por modo, `possessio-<componente>-<motivo>`, monitor e enforce), valores do export | Não carregadas num Tetragon real nos testes; regras de Falco não entregues |
| BK-H32 | parcial | `nodeSelector`/`tolerations` `possessio/pool: tier0`, taints do Bottlerocket, NetworkPolicy por par | Criar o pool de nós é da plataforma |
| BK-H33 | implementado | `doctor` relata o Shirudo (`runtime.shirudo`); `install.sh` exige a base protegida (S-0053) | Ver o estado de cada BK-PB em protected-base.pt-BR.md §6 |
| BK-H40 | implementado | `go/keys`: `Signer` em arquivo (só laboratório), AWS KMS (SigV4) e Vault Transit; `server.AssertionKey.Signer`; políticas do KMS e do Vault em `secrets/` | Testado com KMS e Vault falsos; PKCS#11 recusado (exige cgo); chaves da CA no KMS são configuração do step-ca (doc) |
| BK-H41 | implementado | `keys.ReadSecret`, variáveis `*_FILE` (senha na URL recusada em produção), `secrets/externalsecret.yaml`, `secrets/vault-agent.hcl` | External Secrets e Vault Agent não rodam nos testes |
| BK-H50 | implementado | Gate: Redis `rediss://` com usuário da ACL e certificado de cliente, PostgreSQL `verify-full` com certificado de cliente, `ext_authz` em mTLS com a borda reconhecida pelo SPIFFE ID; recusa texto claro em produção. `mtls/` (Redis, PostgreSQL, Envoy, `lab-ca.sh`), `spire/` | Provado em Docker contra Redis 8 e PostgreSQL; enroll↔pki é só configuração (`spire/step-ca-enroll.md`) |
| BK-H51 | implementado | `k8s/base/networkpolicies.yaml` (nega tudo, DNS, ingress e egress por par do §6), `networkpolicies-data.yaml` | CIDRs de exemplo; não aplicadas a um cluster nos testes |

Critérios de aceitação (§4): o 1 é coberto pelo `ContainerDoctorTest` e por um contêiner real (`doctor --inspect`);
o 2 pelo `start.test.sh` (tag e imagem sem assinatura recusadas, nada sobe) e pelas políticas do Kyverno; o 3 depende
do forge (identidade keyless) e foi provado só com stubs; o 4 pela `possessio-gate-exec` (monitor), sem um Tetragon real.
