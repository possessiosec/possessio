# possessio-waf (Coraza na frente do gate)

[English](README.md) · **Português (Brasil)**

WAF de assinatura do Possessio: [Coraza](https://coraza.io) 3.8.1 com o OWASP CRS 4.25 em Go nativo, chamado pelo
Envoy por `ext_proc` **antes** do `ext_authz` do gate, em todas as rotas. Decisão em
[S-0021](../../spec/suite/adr/S-0021-waf.pt-BR.md), regras em [waf.pt-BR.md](../../spec/suite/waf.pt-BR.md).

```sh
docker build -f deploy/waf/Dockerfile -t possessio-waf .
deploy/waf/smoke.sh                         # Envoy + possessio-waf de verdade, 15 casos
(cd go && go test -tags no_fs_access ./waf)
```

| Arquivo | Para quê |
|---|---|
| `Dockerfile` | Imagem `scratch` só com o binário, usuário não root, sistema de arquivos só leitura |
| `possessio-waf.json` | Modo inicial: `{"mode":"monitor"}`. O servidor relê a cada 10 s; só este arquivo escolhe o modo |
| `smoke.sh` | Teste ponta a ponta: ataques bloqueados em enforce, só registrados em monitor, cabeçalhos de prova fora do CRS, corpo grande recusado, log sem valores, WAF parado = recusa |

O filtro no Envoy está em [`deploy/envoy/envoy.yaml`](../envoy/envoy.yaml) (produção, mTLS interno até
`waf.internal.example.com:9192`, health check em `/readyz` na 9004), [`deploy/lab/envoy-lab.yaml`](../lab/envoy-lab.yaml)
e [`deploy/lab/bench/envoy-bench.yaml`](../lab/bench/envoy-bench.yaml). O que não pode mudar (o teste
`go/waf/envoy_test.go` confere): filtro antes do `ext_authz`, `failure_mode_allow: false`, `allow_mode_override: false`,
`mutation_rules.disallow_all`, corpo `BUFFERED` e `preserve_external_request_id: false`.

Promoção para enforce, pelo plano de controle:

```sh
possessio-waf evaluate -state estado.json -waf-log waf.log -access-log access.log
# sai 10 = promover: escreva {"mode":"enforce"} em possessio-waf.json; 11 = regras novas, recomeçar a contagem
```

`estado.json` é `{"mode":"monitor","monitor_since":"2026-11-29T00:00:00Z","rule_set":"coraza-3.8.1+crs-4.25.0+possessio-6"}`
(com `hold_until` depois de um rebaixamento manual). O critério está no BK-WAF32: 72 h, 10 000 requisições permitidas
pelo gate de 50 origens, no máximo 0,1 % que o WAF teria bloqueado. Nunca há rebaixamento automático.

Patches virtuais para as falhas críticas de 2026 que o CRS deixa passar:
[`vpatch/catalog-2026.json`](vpatch/catalog-2026.json) (BK-EX60). Escolha as entradas da pilha atrás da borda,
preencha `issuedAt`, `expiresAt` e `canary`, assine como `possessio-vpatch/1` e deixe o updater começá-las em monitor
(spec/suite/edge-vulnerability-response.pt-BR.md §7).
