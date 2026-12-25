# Adoption suite da Possessio (rascunho de design)

[English](README.md) · **Português (Brasil)**

> Status: **rascunho 0.2.0** (escrito em 2026-11-27 como design; linha de estado revista em 2026-11-30). A maior parte dos componentes já tem código; o que é entregue e o que está só especificado aparece, por componente, em [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). O estado de cada decisão está em [adr/](adr/README.pt-BR.md); a ordem de entrega original está em [roadmap.md](roadmap.pt-BR.md). As versões em espanhol e chinês simplificado estão pendentes; o inglês prevalece.

Hoje a Possessio é um conjunto de bibliotecas: clientes que mantêm chaves DPoP e mTLS em hardware e um validador no servidor. Adotá-las ainda exige alterar manualmente o provedor de identidade, o gateway, a PKI e o backend. A adoption suite transforma isso em produto: ela **sobe** as peças que faltam e, acima de tudo, **adapta sistemas existentes que não têm passkey, DPoP, DBSC nem mTLS**, sem reescrevê-los e sem quebrar clientes que já estão em campo.

A suite não adiciona criptografia nova. Ela empacota componentes consolidados (Envoy, nginx, Kong, Keycloak, step-ca, EJBCA) em torno da implementação única da Possessio para proof, binding e validação.

## Do que é feita

| Componente | Papel | Spec | IDs |
|---|---|---|---|
| `possessio-gate` | Ponto de decisão de política na frente de uma API legada ou aplicação web. Valida DPoP, binding de mTLS e DBSC, e entrega ao backend uma asserção de contexto assinada e de curta duração | [edge.md](edge.pt-BR.md) | `BK-E*`, `BK-X*` |
| Adaptadores de gateway | Pontos de enforcement finos sobre um núcleo de tradução só, que chamam o gate: Envoy `ext_authz` (gRPC e HTTP), nginx `auth_request`, plugin Lua do Kong, callouts HTTP (Sensedia); o terminador TLS da borda gerado por `possessio edge render` (Envoy, nginx, Kong, F5 XC); outros gateways comerciais depois (Apigee, Azure API Management) | [edge.md](edge.pt-BR.md), [adapters.md](adapters.pt-BR.md) | `BK-E3*` |
| `possessio-keycloak` | Extensões do Keycloak: autenticador de passkey vinculado à chave DPoP, client policy de device binding, consulta de certificado a partir de uma asserção assinada na borda, eventos de revogação | [idp.md](idp.pt-BR.md) | `BK-I*` |
| `possessio-enroll` e o registro de dispositivos | Único escritor do registro de dispositivos: attestation, CSR, emissão, renovação, revogação, auditoria | [pki.md](pki.pt-BR.md) | `BK-A*` |
| `possessio-pki` | Empacotamento de step-ca (padrão) ou EJBCA: duas CAs de dispositivo em sobreposição, CRL sem IDP, OCSP opcional, inventário e alarmes de expiração, HSM/KMS | [pki.md](pki.pt-BR.md) | `BK-A*` |
| CLI `possessio` | `possessio init` (compose ou Helm, configuração, aplicação de exemplo) e `possessio doctor` (diagnóstico) | [cli.md](cli.pt-BR.md) | `BK-L*` |
| Hardening de deployment | Imagens mínimas e rootless, assinadas com SBOM e provenance, por digest; regras de host e de runtime; shielding de runtime opcional | [hardening.md](hardening.pt-BR.md) | `BK-H*` |
| Entrega em contêiner | Imagens da suíte para amd64 e arm64; um instalador que atualiza, reinicia e endurece a máquina da proteção, decide o LSM pelo que o runtime aplica e recusa host que não confina a borda | [container-delivery.pt-BR.md](container-delivery.pt-BR.md) | `BK-CD*` |
| Base protegida | A máquina da borda e do gate só roda sobre base protegida: Shirudo com as upatches da suíte (completa) ou Tetragon (provisória), contendo exec e conexões de saída de uma borda explorada | [protected-base.pt-BR.md](protected-base.pt-BR.md) | `BK-PB*` |
| Shirudo no servidor legado | O servidor web legado aprende o perfil do worker em observação, depois recusa exec, escrita na raiz web, SCTP e AF_ALG, carga de módulo e conexões de saída fora dele, e tranca a porta da aplicação para a borda | [shirudo-legacy.pt-BR.md](shirudo-legacy.pt-BR.md) | `BK-SL*` |
| Sincronização do control plane | Bundles assinados obtidos pelo gate (política, CRL, cadeia de CA, delta do registro), fallback para o último válido, piso local com regra de duas partes para afrouxar | [control-plane-sync.md](control-plane-sync.pt-BR.md) | `BK-R*` |
| Atualização contínua | Candidata verificada semanal, stack verde, canary com gates de métricas, observação, rollback automático, N, N-1 e N-2 mantidas | [continuous-update.md](continuous-update.pt-BR.md) | `BK-U*` |
| Deception (opcional) | Desvia ataques de alta confiança para uma simulação isolada e adaptativa: dados sintéticos, loops, tarpit, desperdício de tokens para agentes de IA; nunca contra-ataca | [deceive.md](deceive.pt-BR.md) | `BK-V*` |
| `possessio-guard` | Contratos positivos por rota, recusa de entrada ambígua, patches virtuais que só restringem e vencem, vínculo com a release, aprendizado só como proposta; tokens de fluxo e orçamentos por identidade depois | [guard.md](guard.pt-BR.md) | `BK-G*`, `BK-F*` |
| `possessio-waf` | WAF de assinatura (Coraza com OWASP CRS, Go nativo) chamado pelo Envoy por `ext_proc` antes do gate em todas as rotas; falha fechada, log sem valores, `monitor` promovido a `enforce` pela prontidão depois de 3 dias | [waf.pt-BR.md](waf.pt-BR.md) | `BK-WAF*` |
| Modelo positivo do `possessio-waf` | Modelo positivo por rota dentro do `possessio-waf`: aprende, do tráfego permitido pelo gate, o que cada rota de cada site aceita e recusa o que nunca viu; desligado sem chave, aprende e depois só observa até a própria prontidão o promover | [positive-model.pt-BR.md](positive-model.pt-BR.md) | `BK-PM*` |
| `possessio-egress` | Guarda de saída por conta: um servidor `ext_proc` depois do gate confere cada resposta coberta contra a identidade verificada (canários plantados pelo operador, campos de dono JSON), registra o dado de outra conta e, depois de promovida, o bloqueia e põe quem pediu em quarentena. Opcional, desligada por padrão | [output-content.pt-BR.md](output-content.pt-BR.md) | `BK-QC*` |
| `possessio-csp` | Proteção do lado do navegador: um servidor `ext_proc` entre o WAF e o gate acrescenta às páginas legadas uma Content Security Policy aprovada, responde aos relatórios dos navegadores, propõe uma candidata aprendida das páginas e recusa o script cujo resumo não é o aprovado | [csp.pt-BR.md](csp.pt-BR.md) | `BK-CP*` |
| Exploração da borda | Segunda verificação do certificado do aparelho no gate (tamanho antes do parse, cadeia só até a CA de aparelhos, algoritmos), TLS da borda restrito, seccomp e AppArmor para Envoy e WAF numa rede própria, fuzzing dos parsers; prazos de correção e patch virtual assinado | [edge-exploit-hardening.pt-BR.md](edge-exploit-hardening.pt-BR.md), [edge-vulnerability-response.pt-BR.md](edge-vulnerability-response.pt-BR.md) | `BK-EX*` |
| Vigia de avisos do Envoy | Leitura agendada dos avisos de segurança e das notas de release do Envoy contra o Envoy fixado; prazo por severidade, alarme quando vence, troca de pin escrita como patch para revisão e nunca aplicada | [envoy-advisory-watch.pt-BR.md](envoy-advisory-watch.pt-BR.md) | `BK-EX61..EX66` |
| Vigia de componentes | A mesma leitura para tudo o que a suíte fixa, mais versões novas uma vez por semana; cada troca provada sozinha com as imagens de verdade antes de ser proposta | [component-watch.pt-BR.md](component-watch.pt-BR.md) | `BK-EX67..EX72` |
| `possessio-relay` (segundo salto) | Um processo Go pequeno na frente de cada aplicação legada: só repassa o pedido cujo `Possessio-Context` o gate assinou e prendeu a método, caminho, query, corpo, janela de 30 s e `jti` de uso único, e o tira; `observe` e `block` (block só depois de observação registrada, só em rota `enforce`) | [relay.pt-BR.md](relay.pt-BR.md) | `BK-RY10..RY40` |
| Limites contra DoS na camada 7 | Baldes de fichas no Envoy por endereço, certificado do aparelho, classe da rota e aparelho validado, recusas baratas primeiro, tetos nos clusters do legado e do WAF, overload manager; sem cache; um perfil `paranoia` que só aperta; DDoS volumétrico fica com a borda | [l7-dos.pt-BR.md](l7-dos.pt-BR.md) | `BK-L7-*` |
| `possessio-sensor` (opcional) | O único componente no host legado: coleta de logs, integridade de arquivos e inventário do código web, só leitura e sem privilégio, enviados como envelopes assinados por mTLS de saída a um coletor; Linux a partir do kernel 2.6.32 e Windows Server a partir do 2008 R2 | [sensor.pt-BR.md](sensor.pt-BR.md) | `BK-N*` |
| `possessio-fence` (opcional) | Componente separado e privilegiado no host legado que aplica, a partir de comandos assinados buscados no painel, uma regra de firewall que deixa só o gate alcançar a porta da aplicação; simulação, confirmação, rollback automático | [fence.pt-BR.md](fence.pt-BR.md) | `BK-N11*`, `BK-N12*` |
| Telemetria e auditoria | Um evento versionado para toda fonte, lista de permissão e pseudônimos, barramento não bloqueante, trilha encadeada por hash com checkpoints assinados, exportação syslog para o SIEM (TLS por padrão; JSON, CEF, LEEF, OCSF) configurada no painel; ingestores do Coraza, do Tetragon e do coletor | [telemetry.pt-BR.md](telemetry.pt-BR.md) | `BK-T*` |
| `possessio-history` | História do aparelho depois de um alerta: linha do tempo de 24 horas com metadados pseudonimizados de cada pedido (decisão, sinal de caminho, regras do WAF, desvio, latência, faixas de tamanho; nunca corpo) por aparelho e sessão, encadeada por hash e com checkpoints; pacote de evidência assinado congelado no alerta com retenção própria; cofre cifrado da sessão do atacante no engano, lido só com concessão com prazo | [device-history.pt-BR.md](device-history.pt-BR.md) | `BK-DH*`, `BK-EV*` |
| `possessio-gate` + `go/bsig` | Assinatura transparente do navegador para legados web: o gate instala um Service Worker que assina cada pedido com uma chave WebCrypto não exportável (RFC 9421 com Content-Digest da RFC 9530); o gate confere, vincula o cookie de sessão à chave e recusa o cookie vindo de outro navegador ou sem assinatura, sem ação do usuário | [browser-sign.pt-BR.md](browser-sign.pt-BR.md) | `BK-BS*` |
| Re-onboarding com passkey (opcional) | Para aplicação web legada sem MFA: matrícula antecipada de passkey e a postura `paranoia` ("estou sob ataque"), que sobe todos os bloqueios, exige DBSC e passkey antes do login legado, prende o cookie da aplicação à sessão da passkey e correlaciona passkeys com contas legadas | [reonboard.pt-BR.md](reonboard.pt-BR.md) | `BK-O*` |
| `possessio-tracer` (opcional) | Componente separado e privilegiado em hosts Linux legados para o perfil de hardening aprendido: coleta por eBPF, fanotify e ptrace, e aplicação dos rascunhos por comando assinado da console (monitor automático, enforce liberado na console, aperto antecipado no servidor) | [sensor-profile.pt-BR.md](sensor-profile.pt-BR.md) | `BK-N13x`..`BK-N19x` |
| Modo de aprendizado do `possessio-tracer` | AppArmor em complain e auditd para uma aplicação, alerta forte para shell aberto pelo runtime, perfil positivo montado pela console e aplicado pelo administrador no servidor; equivalente em SELinux especificado | [sensor-learn.pt-BR.md](sensor-learn.pt-BR.md) | `BK-AP01`..`BK-AP40` |
| `possessio-passkey`, `possessio-dbsc` | Cola de passkey com a posse do dispositivo e DBSC no servidor, especificados como módulos em [`../passkey-and-dbsc.md`](../passkey-and-dbsc.pt-BR.md) (`BK-W1..W9`, `BK-D1..D9`); esta pasta especifica apenas como a suite os implanta na frente de sistemas legados | [web-and-passkey.md](web-and-passkey.pt-BR.md) | `BK-W*`, `BK-D*` |

Como as peças se encaixam: [architecture.md](architecture.pt-BR.md) (C4 níveis 1 a 3, perfis de deployment, fronteiras de confiança). Os fluxos: [sequences.md](sequences.pt-BR.md). As ameaças: [threat-model.md](threat-model.pt-BR.md). As decisões: [adr/](adr/).

## Princípios de design

1. **Uma só implementação.** Toda decisão de segurança (proof, binding, asserção, modo) é tomada por código do `possessio-server` que passa no contrato em [`../contract/`](../contract/README.pt-BR.md). Os adaptadores traduzem e nunca decidem. Um gateway que não consegue hospedar a biblioteca chama o gate.
2. **Fail closed por padrão.** `enforce` é o modo padrão. `monitor` é explícito, por rota, e expira.
3. **Anti-downgrade em todo lugar.** Um token ou sessão com binding nunca é aceito sem o seu proof, em qualquer modo, fase ou host (BK-S1 estendido por BK-X3).
4. **O backend não muda.** O backend legado recebe a mesma requisição mais uma asserção de contexto verificável. Verificá-la é recomendado; confiar nela sem verificação exige mTLS no salto.
5. **Empacotar, não reinventar.** A PKI é step-ca ou EJBCA; os proxies são Envoy, nginx e Kong; o WebAuthn fica com o IdP ou com uma biblioteca dedicada.
6. **Nada quebra para clientes antigos.** A adoção segue `off → monitor → enforce` por rota, com gates medidos e um interruptor de desligamento documentado.
7. **Segurança nunca fica atrás de um paywall.** Todo o código é aberto; o serviço pago (feed, atualizações, console gerenciada, SLA) é ativado por uma licença que nunca muda uma decisão ([ADR S-0049](adr/S-0049-agpl-and-activation.pt-BR.md), [licensing.pt-BR.md](licensing.pt-BR.md)).

## Famílias de ID

Famílias novas, para nunca colidirem com as da biblioteca (`BK-K`, `BK-J`, `BK-P`, `BK-C`, `BK-M`, `BK-S`):

| Prefixo | Escopo |
|---|---|
| `BK-X` | Regras transversais a todo ponto de enforcement: modos, anti-downgrade, asserção de contexto, fail closed |
| `BK-E` | `possessio-gate` e adaptadores de gateway |
| `BK-I` | Integração com o provedor de identidade |
| `BK-A` | Enrollment, registro e PKI |
| `BK-L` | CLI (`init`, `doctor`) |
| `BK-H` | Hardening de deployment |
| `BK-R` | Sincronização do control plane |
| `BK-U` | Atualização contínua |
| `BK-V` | Módulo de deception |
| `BK-T` | Telemetria, trilha de auditoria e exportação para o SIEM |
| `BK-G` | Contratos e patches virtuais (`possessio-guard`) |
| `BK-F` | Tokens de fluxo e orçamentos por identidade (`possessio-guard`, M11) |
| `BK-O` | Re-onboarding com passkey e postura `paranoia` |
| `BK-L7` | Limites contra negação de serviço na camada 7 (S-0029); `BK-L7-nn`, não as regras da CLI `BK-Lnn` |
| `BK-W`, `BK-D` | Módulos de passkey e DBSC (apenas regras de deployment nesta pasta) |
| `BK-CF` | Catálogo e testes de conformidade com as normas ([conformance.pt-BR.md](conformance.pt-BR.md)) |
| `BK-FP` | Perfil de servidor de recursos de nível financeiro: FAPI 2.0 e Open Finance Brasil ([fapi-profile.pt-BR.md](fapi-profile.pt-BR.md)) |
| `BK-RV`, `BK-PD`, `BK-SC` | Sinais do provedor de identidade (OpenID SSF, CAEP, RISC), problem details (RFC 9457) e VEX no release ([ssf-signals.pt-BR.md](ssf-signals.pt-BR.md)) |
| `BK-CK` | Cookies do legado endurecidos na borda, RFC 6265bis ([cookie-flags.pt-BR.md](cookie-flags.pt-BR.md)) |
| `BK-BKP` | Backup cifrado e restauração de configuração, banco, Vault, trilha e logs ([config-backup.pt-BR.md](config-backup.pt-BR.md)) |
| `BK-OS` | Padrões abertos: fonte do certificado da borda (RFC 9440), WAF de nuvem ([open-standards.pt-BR.md](open-standards.pt-BR.md)) |
| `ST-nn` | Ameaças da suite ([threat-model.md](threat-model.pt-BR.md)) |
| `S-nnnn` | ADRs da suite ([adr/](adr/)) |

## Fora do escopo deste rascunho

- Implementar WebAuthn, CTAP, CBOR ou attestation de TPM.
- Autorização dentro do backend (quem pode fazer o quê). A suite prova posse e identidade; o backend continua decidindo.
- Um serviço hospedado. A suite é self-hosted.

## Questões em aberto

1. Quantos backends existentes conseguem adicionar a biblioteca de verificação. Os que não conseguem precisam da exceção temporária de header em texto simples do BK-X14; a descoberta mede isso (BK-L27).
2. Qual adaptador de gateway comercial vem primeiro. O design mantém todos finos; a ordem é uma decisão de negócio.
3. Se o step-ca consegue publicar uma CRL sem IDP de forma nativa. Até a confirmação, a suite usa o signer de CRL do BK-A23 (**não verificado**).
4. Quais IdPs além do Keycloak conseguem carregar uma passkey vinculada a `dpop_jkt` ([idp.md §4](idp.pt-BR.md)).
