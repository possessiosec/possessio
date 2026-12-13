# A/B: S-0029 antes do merge (40159ea) e `main` (b2236af), 2026-11-29

**Português (Brasil)** · tabelas geradas por `bun stats.ts DIR pre main` (mediana, depois mín–máx de 3 rodadas).

Motivo: uma rodada contra a `main` 2865bab sugeria regressões (rota cara de 4,5 → 0,7 req/s legítimas em `normal`,
11 % de falha legítima com muitas origens em `paranoia`, p99 de uma origem de 45 → 413 ms em `paranoia`). Aqui os dois
lados rodam o mesmo laboratório (`compare.sh`), intercalados pre, main, pre, main… em série, com os tetos de CPU e
memória de sempre. O Mac estava muito carregado por outros trabalhos (load average de 40 a 167 em 8 núcleos), então os
números absolutos são piores que os da rodada original; só a comparação entre os lados, feita no mesmo período, vale.

**Conclusão: não há regressão.** Toda métrica da `main` cai dentro da dispersão do 40159ea medido junto:
- rota cara, `normal`: 0,7 req/s legítimas nos dois lados em 30 s (1,5 nos dois em 15 s). O 4,5 da primeira rodada foi
  uma rodada favorável, não o comportamento do 40159ea;
- muitas origens, `paranoia`: falha legítima de 6,2 % (5,2–33,6) antes e 1,7 % (0,7–54,5) na main em 30 s;
- uma origem, `paranoia`: p99 de 528 ms (236–906) antes e 544 ms (104–1009) na main em 30 s; os 45 ms da primeira
  rodada vieram de uma máquina mais calma.

Código que mudou entre os lados e passa pelo caminho do laboratório: a checagem do limite de corpo do WAF
(`go/waf/inspect.go`) e o gerador de carga com alvos fixos (`possessio-l7lab`); nada em `envoy-l7.yaml`, `lib.sh` ou nos
parâmetros do legado. A chave do aparelho do gate (`RateKey`) foi para `go/adapter/envoy` e continua emitindo
`possessio-device` no allow (teste em `go/adapter/envoy/ratekey_test.go`); o laboratório usa o próprio stub de
ext_authz, então nunca dependeu dela. As tabelas estão no [README.md](README.md).
