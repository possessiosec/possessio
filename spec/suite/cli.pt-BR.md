# CLI: `possessio init` e `possessio doctor`

[English](cli.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-27 · primeira implementação em [`java/cli`](../../java/cli/README.pt-BR.md) (`init --profile lab`, `doctor` passivo, `sync`, `edge render`); o restante é só especificação, ver [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). Decisão: [S-0007](adr/S-0007-cli-safe-defaults.pt-BR.md).

## 1. Por quê

A maioria das adoções de mTLS e DPoP que falham tem causa em erros de configuração, não em criptografia: uma CRL que o edge rejeita em silêncio, um header encaminhado que ninguém remove, `htu` montado a partir de um host interno, um proxy que falha aberto em caso de timeout. A CLI torna a configuração correta a mais fácil (`init`) e torna os erros visíveis (`doctor`).

## 2. `possessio init` (`BK-L1x`)

| ID | Regra |
|---|---|
| BK-L10 | `possessio init --profile lab` gera um arquivo Docker Compose com o gate, Redis, PostgreSQL, Keycloak com `possessio-keycloak`, step-ca com duas intermediárias, Envoy no layout L1, uma API legada de exemplo e um app web de exemplo, além de uma configuração de app mobile de exemplo. |
| BK-L11 | `--profile production` gera valores Helm ou arquivos Compose que referenciam secrets externos e um HSM/KMS, nunca chaves geradas. Recusa prosseguir sem uma referência de KMS para a CA e para a chave de assertion. |
| BK-L12 | Chaves e certificados de lab são gerados localmente, marcados como `LAB` no subject, válidos por no máximo 30 dias, e recusados pelo gate quando iniciado com `--profile production`. |
| BK-L13 | Toda rota gerada começa em `enforce`; `init --adopt <url>` gera uma rota em `monitor` com um pedido de owner e uma expiração de 14 dias (BK-X4). |
| BK-L14 | Os arquivos gerados não contêm secrets em texto puro; referenciam um secret store ou um `.env` local excluído do Git, e o `init` adiciona a exclusão. |
| BK-L15 | `--layout l1|l2|l3` seleciona o layout do load balancer; L2 e L3 geram o mTLS de hop entre o balancer e o proxy. |

### Wizard

`possessio init` sem flags executa um wizard interativo. Ele pergunta primeiro o que já existe, mostra em segundo lugar a arquitetura recomendada e só então gera a integração.

| ID | Regra |
|---|---|
| BK-L16 | O wizard pergunta, em ordem: há uma CDN ou WAF de nuvem na frente (Cloudflare, CloudFront, outra, nenhuma)? Um load balancer (nginx, HAProxy, L4 de nuvem, L7 de nuvem, F5 ou similar, nenhum) e onde ele termina o TLS? Um API gateway (Kong, comercial, nenhum)? Um IdP (Keycloak, hospedado, nenhum)? Uma CA para dispositivos? Quais hosts e rotas proteger, e se há um app web com sessões por cookie no escopo. Toda resposta tem a opção "não sei", que faz o `doctor` investigá-la depois. |
| BK-L17 | Antes de gerar qualquer coisa, o wizard mostra a **arquitetura recomendada** para as respostas (diagrama no terminal e em um `ARCHITECTURE.md` gerado) e a **diferença** em relação ao que será construído sobre a stack existente: cada desvio da referência, seu risco (IDs de ameaça) e a regra que o compensa. O operador confirma explicitamente. |
| BK-L18 | Sem proxy existente, o wizard implanta o Envoy como proxy (referência, BK-E49). Com nginx, Kong ou gateway já existente, gera o adapter para ele e mantém o componente existente, a menos que o operador escolha colocar o Envoy atrás dele. |
| BK-L19 | Com uma CDN de terceiros na frente, o wizard recomenda o layout L4a (host de mTLS de dispositivo sem proxy) e gera L4b ou L4c somente por escolha explícita, com os avisos de BK-E48. |
| BK-L33 | Para toda rota em `monitor` ou `off`, o wizard pergunta o owner e a expiração (padrão 14 dias, máximo 30) e grava ambos na configuração (S-0003). |

### Descoberta

O que o wizard consegue descobrir sozinho, para que o operador confirme em vez de adivinhar. A descoberta é somente leitura e roda apenas contra hosts que o operador listou; os passos ativos reutilizam as regras do `doctor --probe` (BK-L22, BK-L23).

| ID | Regra |
|---|---|
| BK-L27 | **Verificação do backend.** Para cada backend, o wizard envia uma requisição por um gate de lab com uma assertion válida, uma com assinatura adulterada e uma reproduzida (replay). Se o backend recusa as inválidas, ele verifica. Se não recusa, o wizard oferece a biblioteca verificadora para a stack detectada e, só depois, a exceção de header em texto puro de BK-X14, com o risco (ST-02) exibido e confirmação explícita. |
| BK-L28 | **Edge e TLS.** A partir do DNS e de um handshake TLS com cada host público, detecta uma CDN de terceiros (emissor do certificado, headers `server` e `via`, faixas de IP conhecidas), se o TLS termina antes da origem, se um certificado de cliente é solicitado e os nomes de CA que o edge anuncia. Uma divergência com as respostas do operador é exibida antes de gerar (BK-L26). |
| BK-L29 | **Gateway e latência.** Identifica o API gateway ou proxy no caminho (headers de resposta, endpoints de admin fornecidos pelo operador) e mede a latência de ida e volta da zona do gateway até um gate de teste. A integração padrão é o gate chamado por HTTP ou gRPC (perfil B); o perfil C embutido só é oferecido quando o p99 medido excede o orçamento de latência da rota. |
| BK-L30 | **PKI existente.** Com endpoints ou credenciais fornecidos pelo operador, detecta uma CA corporativa (Microsoft AD CS, EJBCA, uma CA privada de nuvem) e HSM ou KMS (módulo PKCS#11, KMS de nuvem) e oferece o adapter correspondente em vez de um step-ca empacotado. A detecção nunca lê nem exporta uma chave privada. |
| BK-L31 | **IdP.** A partir do discovery document do issuer, lê `dpop_signing_alg_values_supported`, `tls_client_certificate_bound_access_tokens` e os métodos de autenticação do token endpoint, e informa se o IdP consegue fazer o binding de DPoP, precisa do `possessio-keycloak` ou precisa de binding apenas no gate. |
| BK-L32 | A saída da descoberta é salva com as respostas em `possessio.yaml` (com timestamps), nunca com secrets, e o `doctor` a executa de novo para detectar drift. |
| BK-L26 | As respostas do wizard são salvas em `possessio.yaml`; `init --from possessio.yaml` as reaplica de forma não interativa para CI. O `doctor` compara a stack real com as respostas declaradas e reporta divergências (por exemplo, balancer L4 declarado que na verdade termina o TLS). |

### `possessio edge render` (terminador TLS da borda)

| ID | Regra |
|---|---|
| BK-L46 | `possessio edge render --target envoy\|nginx\|kong\|f5xc` gera o terminador da borda a partir das rotas e da seção `edge` do `possessio.yaml`: mTLS com a CA de aparelhos e a CRL, certificado do cliente exigido no handshake nos hosts em que toda rota é `dpop+device+mtls` e por rota onde a borda permite, remoção dos cabeçalhos de identidade forjados, XFCC ou cabeçalho de certificado confiável escrito só pela borda, e a ligação ao adaptador do gate por mTLS ([adapters.md](adapters.pt-BR.md)). |
| BK-L47 | A configuração gerada falha fechada: erro ou tempo esgotado até o gate é 503, nunca permissão; a saída do Envoy passa nas verificações de adaptador do `doctor` (BK-L21). |
| BK-L48 | O `render` recusa um `pki.crl` local com Issuing Distribution Point (a CRL publicada vem do `possessio-crl`) e um nome de cabeçalho de certificado reservado para identidade (`possessio-*`, `x-possessio-*`, `x-forwarded-client-cert`). |
| BK-L49 | Onde uma borda não consegue expressar algo (objetos do F5 XC a subir, suporte a CRL, certificado por rota no Kong), o `render` escreve isso na saída em vez de pular em silêncio. |

## 3. `possessio doctor` (`BK-L2x`)

| ID | Regra |
|---|---|
| BK-L20 | O `doctor` lê a configuração e verifica, sem alterar nada: CRL presente, assinada, sem IDP, `nextUpdate` no futuro; intermediárias em sobreposição; a cadeia do cliente inclui a intermediária; validade de certificados e chaves em relação ao inventário (BK-A41); drift de NTP em todo componente alcançável. |
| BK-L21 | Verifica o comportamento de falha de cada adapter (por exemplo, `ext_authz` do Envoy com `failure_mode_allow: false`, timeouts que negam) e sinaliza qualquer configuração que falhe aberta. |
| BK-L22 | Probes ativos rodam apenas contra hosts listados na configuração e somente com `--probe`: uma requisição com `x-forwarded-client-cert` forjado, `Possessio-Context` e `X-Possessio-User` vindos de fora (devem ser removidos ou recusados); um `Bearer` com token `cnf.jkt` de uma chave de lab (deve ser recusado); uma requisição ao backend contornando o proxy (não deve conectar); um `Host` não público (deve ser recusado). |
| BK-L23 | Os probes usam apenas chaves de lab, nunca credenciais de produção, e marcam cada requisição com um header `Possessio-Doctor` e um request id, para que os operadores as reconheçam nos logs. |
| BK-L24 | Relatório de modos: toda rota com seu modo, owner e dias até a expiração; rotas em `monitor` com sua taxa de would-deny a partir da telemetria. |
| BK-L25 | A saída é legível por humanos e em JSON (`--json`), com código de saída diferente de zero em qualquer verificação que falhe, para CI. Nenhuma saída contém tokens, proofs, cookies ou chaves privadas. |

## 4. Versões e atualizações

O wizard instala as versões estáveis mais recentes, mas a produção nunca roda "latest": roda exatamente o que foi verificado e registrado.

| ID | Regra |
|---|---|
| BK-L40 | O `init` resolve a última versão estável de cada componente (imagens da suíte, Envoy, Keycloak, step-ca, Redis, PostgreSQL) a partir de um canal de release assinado: o índice assinado da suíte e as imagens assinadas de cada publicador. Pré-releases somente com `--channel preview`, nunca no perfil de produção. |
| BK-L41 | Antes de usar uma versão, verifica a assinatura (cosign), a proveniência SLSA e o SBOM, e executa o scan de SCA; uma CVE crítica conhecida sem versão corrigida a bloqueia e o wizard propõe a versão verificada anterior. |
| BK-L42 | O resultado é fixado por digest em `possessio.lock` (componente, versão, digest, identidade do signatário, digest do SBOM, momento da verificação), versionado junto com a configuração. Os manifestos gerados referenciam apenas digests do lock; a produção nunca usa uma tag móvel (BK-H21). |
| BK-L43 | `possessio upgrade` e `doctor` reportam novas versões e CVEs que afetam o lock e geram a mudança (novo lock e manifestos) para revisão como um branch, patch ou pull request. Nada é aplicado no local: uma mudança só chega ao tráfego pelo rollout controlado de [continuous-update.md](continuous-update.pt-BR.md) (stack green, canary, gates de métricas, rollback automático), com o freio humano opcional por ambiente (desligado por padrão, BK-U33). |
| BK-L44 | O índice de releases é um metadado assinado, com expiração e versões monotonicamente crescentes (estilo TUF), de modo que um índice obsoleto ou revertido seja detectado; a CLI recusa uma versão mais antiga que a do lock, a menos que `--allow-downgrade` seja informado com um motivo, que é registrado. |
| BK-L45 | Modo offline e air-gapped: `init` e `upgrade` aceitam um mirror interno (registry OCI e mirror do índice) e um bundle produzido por `possessio mirror` em uma máquina conectada; assinaturas e proveniência são verificadas da mesma forma, com as raízes de confiança enviadas no bundle e conferidas com o lock. |

## 5. Critérios de aceitação

1. `init --profile lab` seguido de `docker compose up` entrega uma stack funcional em que o app de exemplo chama a API legada de exemplo pelo gate (BK-L10).
2. `init --profile production` sem uma referência de KMS para com erro (BK-L11).
3. O gate em produção recusa um certificado `LAB` (BK-L12).
4. O `doctor` reporta como erros uma CRL com IDP, um adapter com `failure_mode_allow: true` e uma falha na remoção de headers (BK-L20..L22).
5. `doctor --probe` não toca em nenhum host fora da configuração (BK-L22).
6. Uma stack de produção gerada referencia apenas digests de `possessio.lock` (BK-L42).
7. `upgrade` com uma nova versão produz uma mudança revisável e não toca na stack em execução (BK-L43).
8. Um índice de releases revertido é recusado (BK-L44).
9. `init` funciona a partir de um mirror, sem acesso à internet (BK-L45).
10. `edge render` para Envoy e nginx gera arquivos que `envoy --mode validate` e `nginx -t` aceitam, e recusa CRL com IDP (BK-L46, BK-L48).
