# possessio-deceive

[English](README.md) · **Português (Brasil)**

> Situação: **implementado como biblioteca, desligado por padrão** (marco M9). Spec: [`spec/suite/deceive.md`](../../spec/suite/deceive.md),
> decisões [S-0013](../../spec/suite/adr/S-0013-deceive.md).
> Só biblioteca padrão do Go (o pacote não importa nada de fora; o `go/go.mod` compartilhado é `go 1.26`), sem `encoding/json` em entrada do atacante.

Desvia requisições que o gate já sabe que são ataque para uma imitação isolada que ocupa o atacante, o atrasa e faz
agentes de IA gastarem tokens. Tudo acontece do nosso lado: nada é enviado, executado ou alterado nos sistemas de
quem ataca (sem hack back).

Os 155 casos neutros de [`spec/contract/deceive-cases.json`](../../spec/contract/deceive-cases.json) são o teste de
aceitação. O gerador é um SplitMix64 com semente, então as respostas falsas saem byte a byte iguais para a mesma
chave, esquema e sessão, e os vetores de referência ficam estáveis.

## Lado do gate (`possessiosec.com/possessio/go/deceive`)

| Tipo | Regra | O que faz |
|---|---|---|
| `Classifier`, `Thresholds` | BK-V10 | Replay de `jti`, token vinculado a outro aparelho, certificado revogado ou desconhecido com token e uso de canary desviam na hora; assinatura inválida só depois de 3 em 10 min; varredura só depois de 20 caminhos inexistentes distintos. Token expirado, relógio fora e outras recusas, nunca. |
| `OutcomeFromGate`, `ParseOutcome` | BK-V10 | Traduz os motivos tipados do gate de forma conservadora; o que não conhece nunca desvia. |
| `RouteModes`, `Activation` | BK-V11, BK-V17 | Por rota `Off` (padrão), `Monitor`, `Enforce`. Sair de `Off` exige aceite do dono, do jurídico e do SOC uma vez. `Recheck` promove quando pronto e rebaixa com alarme quando não; falso positivo, mudança de esquema e release nova também rebaixam. Toda mudança vai para o `AuditSink`. |
| `Evaluate`, `Criteria`, `KS` | BK-V16 | Janela de 14 dias (mínimo 7), 90 % dos endpoints e 95 % dos campos aprendidos, KS ≤ 0,1 em latência e tamanho, zero falso positivo, ≥ 50 eventos que teriam desviado. |
| `Diversion`, `Verdict`, `ExceptionList` | BK-V13..V15, BK-V41 | `Decide` por requisição: `Normal`, `Divert` (id opaco de sessão) ou `FastRefuse` com a zona cheia. Pânico dentro do `Decide` devolve `Normal`, nunca derruba o caminho da requisição. |
| `schema.ParseJSON`, `schema.NewLearner`, `schema.LoadOpenAPI` | BK-V20 | Parser JSON estrito (recusa chave duplicada, UTF-8 inválido, surrogate solto, zero à esquerda, profundidade > 64 e lixo no fim). Aprende nomes, tipos, formatos, tamanhos, códigos categóricos e paginação; nenhum valor é guardado. |

## Zona de deception (`possessiosec.com/possessio/go/deceive/zone`)

| Tipo | Regra | O que faz |
|---|---|---|
| `SyntheticData`, `ReservedRanges` | BK-V21, BK-V22 | Valores com formato válido só a partir do esquema, com semente por sessão, entidade e campo: a mesma sessão vê o mesmo cliente na página e pelo id. |
| `CanaryMint` | BK-V23 | Segredos viram canaries HMAC reconhecidos só com a chave de deception; a zona que emitiu atribui à sessão. |
| `StagePolicy`, `StageThresholds` | BK-V30 | Hook → hold → slow → burn → release, só para a frente; latência com variação, corpo gotejado, 429/503 com `Retry-After`. |
| `ZoneText`, `CostBreaker`, `TextSource` | BK-V31 | Modelos baratos primeiro; gerador opcional só para agente detectado, com orçamento por sessão, por origem e por dia. |
| `IsSafe`, `AgentDetector` | BK-V32, BK-V33 | Nada de URL absoluta, conteúdo ativo ou instrução para executar, baixar ou instalar. O RE2 trata letras fora do ASCII de modo estrito: na dúvida recusa a mais, nunca a menos. |
| `CapacityLimiter`, `SessionStore`, `Drip` | BK-V12, BK-V13 | Teto de conexões presas no total e por origem, sessões efêmeras em memória. |
| `Metrics`, `Indicator`, `NewJSONLinesSink` | BK-V40, BK-V42 | Texto Prometheus por rota e classe de origem, sem dado pessoal; indicadores em JSON por linha. O nosso custo é o tempo de parede por requisição (o Go não tem CPU por goroutine), um teto. |
| `Zone`, `Start` | | Serviço HTTP de referência atrás do gate. Só escuta; o `TestIsolation` lê o código de produção e falha com `os/exec`, `syscall`, `unsafe`, cliente HTTP ou dialer. |

## Testes

```sh
cd go && go vet ./... && go test -race ./...
```

## O que a biblioteca não faz

Isolamento de rede (sem rota para produção, saída só para o coletor de telemetria, um sandbox por sessão) é
propriedade da implantação, para os manifestos do M9 e o `possessio doctor`. O adaptador do gate
(`DecisionExtension`) entra com o gate. JA4 e detecção de agente por tempo vêm do gate; a zona só registra.
