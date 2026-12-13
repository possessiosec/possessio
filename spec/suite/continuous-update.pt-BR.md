# Atualização contínua on premises

[English](continuous-update.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-27 · núcleo de decisão implementado em `java/updater` (os executores atrás das portas, não); ver [docs/pt-BR/roadmap.md](../../docs/pt-BR/roadmap.md). Decisão: [S-0012](adr/S-0012-continuous-update.pt-BR.md). Altera o BK-L43 de [cli.md](cli.pt-BR.md).
>
> No servidor, a guarda de atualização (canário que cabe na máquina, volta automática pela saúde da aplicação protegida, do gate e da borda, versões ruins nunca reinstaladas) está em [operations.pt-BR.md §5](operations.pt-BR.md#5-atualização-com-guarda-de-saúde-e-volta-automática) (S-0047).

## 1. Por quê

Um gate self-hosted que nunca é atualizado se torna a pior versão de si mesmo. Pedir que cada operador atualize manualmente significa que a maioria não vai fazê-lo. A suíte se atualiza em ciclo, mas do jeito que um operador cuidadoso faria: verifica, executa a nova versão ao lado da antiga, move o tráfego aos poucos, observa e volta automaticamente se algo novo quebrar. Por padrão, a produção também é atualizada automaticamente, desde o primeiro ciclo; um freio humano pode ser ligado no wizard (BK-U33).

## 2. O ciclo

```mermaid
flowchart LR
    A["1 · Busca semanal<br/>canal assinado"] --> B{"2 · Verificação<br/>assinatura, SLSA,<br/>SBOM, CVE"}
    B -- "falha" --> X["Descartar,<br/>aguardar próximo ciclo"]
    B -- "ok" --> C["3 · Novo lock<br/>stack green ao lado do blue"]
    C --> D{"4 · Contrato, doctor,<br/>smoke com device sintético"}
    D -- "falha" --> X
    D -- "ok" --> E["5 · Canary<br/>1 → 5 → 25 → 50 → 100 %"]
    E -- "métricas piores<br/>que a baseline" --> R["Rollback automático<br/>+ incidente"]
    E -- "ok" --> F["6 · Promoção<br/>stack antigo parado, mantido"]
    F --> G{"7 · Observação<br/>24 a 72 h"}
    G -- "novo erro" --> R
    G -- "ok" --> H["8 · Manter N, N-1, N-2<br/>versões boas"]
    R --> H2["Volta à última boa<br/>(nunca abaixo de N-2,<br/>nunca com CVE crítica)"]
```

## 3. Requisitos (`BK-U`)

### Busca e verificação

| ID | Regra |
|---|---|
| BK-U10 | Um orquestrador de atualização (`possessio-updater`, executando no cluster da organização) consulta o canal assinado em um agendamento (padrão semanal) e resolve as últimas versões estáveis (BK-L40). |
| BK-U11 | Ele verifica assinatura, proveniência SLSA, SBOM e CVEs (BK-L41) e grava um lock candidato. Qualquer falha descarta o candidato e aguarda o próximo ciclo; nada muda no stack em execução. |
| BK-U12 | Mudanças em chaves, pins, CAs e trust roots nunca fazem parte de um ciclo automático; seguem o próprio runbook de rotação (BK-A21, BK-A42). Um candidato que alteraria algum desses itens é recusado para rollout automático. |

### Stack green e verificações antes do tráfego

| ID | Regra |
|---|---|
| BK-U20 | O candidato executa como um stack "green" paralelo ao "blue" atual, compartilhando apenas o estado compartilhado (Redis, registry) e nunca o material das chaves de assinatura (as chaves ficam no KMS/HSM; ambos os stacks as usam por meio do mesmo KMS). |
| BK-U21 | Antes de qualquer tráfego: suíte de contrato, `doctor` (incluindo `--probe` contra o stack green) e um smoke test com um device sintético de laboratório que faz enrollment, obtém um token e chama uma rota protegida. Falha descarta o candidato. |
| BK-U22 | Mudanças de schema do estado compartilhado seguem expand/contract: uma versão só pode adicionar o que a N-1 ignora; remoções ocorrem dois ciclos depois. Um candidato cuja migração não seja compatível com N e N-1 é recusado para rollout automático. |

### Canary e promoção

| ID | Regra |
|---|---|
| BK-U30 | O tráfego avança em etapas de 1, 5, 25, 50 e 100 %, com tempo mínimo por etapa (padrão 30 min, 2 h a partir de 25 %), por meio de Argo Rollouts, Flagger ou clusters ponderados do Envoy. |
| BK-U31 | Cada etapa é controlada por gate com métricas do green comparadas às do blue na mesma janela: taxas de 4xx e 5xx, recusas por motivo (DPoP, mTLS, binding, DBSC), latência p99, sucesso de enrollment. Uma diferença acima do limite aciona rollback automático. |
| BK-U32 | As métricas usadas pelo gate vêm do próprio gate e do proxy, assinadas ou coletadas pelo caminho de telemetria autenticado; o controlador de rollout não aceita métricas do workload sob teste como única fonte. |
| BK-U33 | Freio humano por ambiente, definido no wizard. **Padrão: totalmente automático em todos os ambientes, inclusive produção, desde o primeiro ciclo** (decisão do mantenedor, 2026-11-27). O wizard pode ativar um freio: uma etapa em que a promoção aguarda aprovação (por exemplo, 25 %) e, opcionalmente, um número de ciclos sem incidentes após o qual o freio é liberado sozinho. O wizard mostra o risco residual do padrão (ST-51, ST-52) antes de salvar. Etapas de canary, gates de métricas, observação, rollback e freezes valem em qualquer configuração. |
| BK-U34 | Freezes de calendário (por exemplo, fim de mês, períodos de pico) impedem novos ciclos; um ciclo em andamento no início de um freeze volta ao blue ou permanece na etapa atual, conforme a configuração. |

### Promoção, observação e rollback

| ID | Regra |
|---|---|
| BK-U40 | Na promoção, o stack anterior é parado, não excluído. Segue-se uma janela de observação (padrão 48 h, de 24 a 72 h), durante a qual uma nova classe de erro ou uma regressão de métrica aciona rollback automático. |
| BK-U41 | O orquestrador mantém as três últimas versões boas (N, N-1, N-2) com seus locks, imagens e manifests. O rollback tem como alvo apenas essas versões. |
| BK-U42 | O rollback nunca se torna um ataque de downgrade: uma versão sai da lista de boas assim que uma CVE crítica a afeta, e o rollback nunca vai para uma versão abaixo de N-2 nem para uma que não esteja mais na lista. Se nenhuma versão qualificar, o stack permanece como está e aciona um humano. |
| BK-U43 | Todo rollback abre um incidente com o candidato, a etapa, a métrica que falhou e as evidências; falhas repetidas da mesma versão a marcam como ruim para a organização. |
| BK-U44 | Toda decisão do orquestrador (busca, verificação, etapa, promoção, rollback) é auditada e exportada para o SIEM. |

### O próprio orquestrador

| ID | Regra |
|---|---|
| BK-U50 | O orquestrador é um serviço tier-0 sob BK-H*: imagem assinada por digest, privilégio mínimo (pode alterar apenas os namespaces ou units da suíte), credenciais próprias de curta duração, sem acesso às chaves de CA. |
| BK-U51 | Ele nunca recebe código ou configuração enviados de fora; busca apenas no canal assinado ou no mirror interno (BK-L45). |

## 4. Critérios de aceite

1. Um candidato com assinatura inválida, proveniência ausente ou CVE crítica é descartado e o stack em execução permanece intacto (BK-U11).
2. Um candidato cuja taxa de 5xx em 5 % excede o limite sofre rollback automático e abre um incidente (BK-U31, BK-U43).
3. Por padrão, a produção promove até 100 % sem aprovação; com o freio ativado no wizard, aguarda na etapa escolhida (BK-U33).
4. O rollback para uma versão com CVE crítica recém-publicada é recusado (BK-U42).
5. Um candidato com migração fora do padrão expand/contract é recusado para rollout automático (BK-U22).
6. Um candidato que altera uma CA ou um pin é recusado para rollout automático (BK-U12).
