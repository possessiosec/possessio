# Laboratório de carga dos limites da camada 7 (S-0029)

[English](README.md) · **Português (Brasil)**

Um teste de carga pequeno e controlado da [spec/suite/l7-dos.pt-BR.md](../../../spec/suite/l7-dos.pt-BR.md). Tudo roda
em contêineres descartáveis `pb-lab-l7-*` com teto de CPU e memória, removidos ao sair por um trap:

| Contêiner | O quê | Teto |
|---|---|---|
| `pb-lab-l7-envoy` | Envoy 1.36.13 com [envoy-l7.yaml](envoy-l7.yaml): o layout de referência com os blocos `possessio-l7` gerados | 1 CPU, 256 MiB |
| `pb-lab-l7-waf` | o `possessio-waf` real (Coraza + CRS) em `enforce` | 1 CPU, 256 MiB |
| `pb-lab-l7-authz` | `possessio-l7lab authz`, no lugar do gate: permite e devolve a chave do aparelho que o gate teria validado | 0,25 CPU, 32 MiB |
| `pb-lab-l7-legacy` | `possessio-l7lab legacy`: 8 workers, 1 ms de CPU por requisição, `/slow` segura um worker por 400 ms | 0,5 CPU, 64 MiB |
| gerador de carga | `possessio-l7lab load` / `slowloris`, um contêiner por cenário | 1 CPU, 256 MiB |

```bash
deploy/lab/l7/validate.sh                       # envoy --mode validate das três configurações
DOCKER_HOST=unix:///caminho/docker.sock deploy/lab/l7/run.sh [resultados.jsonl]
L7_SHORT=1 L7_ONLY='ceiling' deploy/lab/l7/run.sh   # rodadas mais curtas, só alguns cenários
```

O Envoy do laboratório confia em um salto de `X-Forwarded-For` porque o gerador de carga faz o papel da borda
confiável; é HTTP sem TLS, então o balde por certificado é coberto pelos testes Go e pelo `envoy --mode validate`, não
aqui. A postura é trocada com `possessio-l7 runtime` no volume de runtime com o Envoy rodando.

## Resultados de 2026-11-29 (VM Colima, 3 vCPU, 4 GiB)

Linhas brutas: [results/run-2026-11-29.jsonl](results/run-2026-11-29.jsonl) e `.stats`. Todo 429, 503 e 504 levou
`Retry-After` (`missing_retry_after` = 0 em todos os cenários).

| Cenário | `normal` | `paranoia` | Esperado pelo perfil |
|---|---|---|---|
| Um endereço inunda `/api/x` (20 workers, 15 s) | 113 ok/s, 264 402 × 429 | 34 ok/s, 323 686 × 429 | 100 + 200/15 = 113 · 30 + 60/15 = 34 |
| Um endereço em `/auth/login` (classe `sensitive`, 10 s) | 5,9 ok/s | 1,2 ok/s | 5 + 10/10 = 6 · 1 + 3/10 = 1,3 |
| Um endereço num caminho desconhecido (10 s) | 3,9 ok/s | 1,9 ok/s | 2 + 20/10 = 4 · 1 + 10/10 = 2 |
| Um aparelho validado a partir de 2000 endereços (10 s) | 23,9 ok/s | 11,5 ok/s | 20 + 40/10 = 24 · 10 + 20/10 = 12 |
| `possessio-l7-cert` forjado de 2000 endereços | 538 ok/s, nunca limitado por ele | 544 ok/s | o cabeçalho é ignorado (ST-292) |
| 100 req/s em `/slow` (o backend atende 20/s), 28 s | 1024 ativas + ≤256 pendentes, depois 228 × 503 | 512 + ≤64, depois 1368 × 503 | teto do breaker por postura |
| `TRACE` / corpo de 100 000 bytes | 405 × 6324 / 413 × 2917 | | antes do WAF e do gate |
| 200 conexões slowloris | todas fechadas pelo Envoy, mediana 6 s | | `request_headers_timeout` 5 s |
| De volta ao `normal` sem reinício (10 s) | 120 ok/s | | 100 + 200/10 = 120 |

No cenário do teto, as requisições que esperaram mais que o `stream_idle_timeout` (15 s) receberam 504 com
`Retry-After` (956 em `normal`, 403 em `paranoia`). Medido no caminho (BK-L7-31): toda requisição esperando o backend
mantém aberto o seu stream de `ext_proc` com o WAF (streams do WAF 1143 = 1024 ativas + 119 pendentes no backend), por
isso o breaker do cluster do WAF é gerado com o dobro do teto do backend; com o padrão do Envoy (1024) o WAF disparou
primeiro e recusou todo mundo.


## O que os limites do proxy dão sozinhos (`compare.sh`, modo `limits`)

O `compare.sh` também roda um segundo Envoy, com a mesma imagem, a mesma configuração e o mesmo perfil `normal`, em que o
WAF, o gate e o balde por aparelho ficam desligados. Sobram os baldes por endereço e por certificado, as recusas baratas,
os prazos e os tetos de conexão, que qualquer operador pode ligar sem o Possessio. Compare com o `normal` para ver o que o
resto acrescenta. `L7_MODES="limits normal"` roda só esses dois.

## O pedido que mais custa ao gate (`costly-<taxa>`)

Por padrão, um substituto responde no lugar do gate, porque os outros cenários medem o proxy. Com `L7_REAL_GATE=1`, o
`possessio-gate` de verdade (um processador) entra no lugar dele, e `costly-<taxa>` manda, sem credencial e de 4000
endereços, o corpo que mais custa à busca de tokens entre as formas testadas. `L7_NO_WAF=1` tira o WAF do caminho e sobe o
buffer de conexão para 64 KiB, o pior caso para o gate. `L7_GATE_SRC` compila o gate de outra cópia de `go/`, para
comparar duas versões.

```sh
L7_REAL_GATE=1 L7_NO_WAF=1 L7_COSTLY_BYTES=64000 L7_MODES=normal \
  L7_ATTACKS="none costly-10 costly-100 costly-400" deploy/lab/l7/compare.sh
```

## Com e sem Possessio (2026-11-29, `compare.sh`)

O mesmo legado lento (8 workers, no máximo 256 conexões abertas, `/slow` segura um worker por 400 ms), atacado direto
(`direct`) e pela Possessio (`normal`, `paranoia`), com 20 req/s de tráfego legítimo de 10 endereços durante cada
ataque de 30 s. Linhas brutas em [results/compare-2026-11-29.jsonl](results/compare-2026-11-29.jsonl).

| Attack | Mode | Legit ok/s (of 20) | Legit p50 / p95 / p99 ms | Legit failed | Attack answers | CPU % legacy / Envoy / WAF |
|---|---|---|---|---|---|---|
| none | direct | 20.0 | 2 / 3 / 6 | 0 % | - | 0 / 7 / 0 |
| flood-one | direct | 20.0 | 118 / 247 / 346 | 0 % | 200: 11927 | 57 / 1 / 0 |
| flood-many | direct | 19.8 | 268 / 565 / 845 | 1 % | 200: 10860 | 51 / 0 / 0 |
| expensive | direct | 0.6 | 1988 / 8418 / 8429 | 61 % | 200: 584, errors: 556 | 3 / 0 / 0 |
| slowloris | direct | 20.0 | 1 / 2 / 3 | 0 % | closed by server: 0, still open: 600, refused: 0 | 3 / 0 / 0 |
| none | normal | 20.0 | 4 / 22 / 90 | 0 % | - | 0 / 0 / 0 |
| flood-one | normal | 18.8 | 28 / 487 / 1005 | 6 % | 200: 3005, 429: 323354, 503: 4, 504: 169 | 14 / 104 / 17 |
| flood-many | normal | 19.9 | 200 / 448 / 588 | 1 % | 200: 13843, 504: 13 | 51 / 16 / 32 |
| expensive | normal | 4.5 | 9 / 6872 / 8886 | 18 % | 200: 558, 503: 278, 504: 924 | 0 / 8 / 8 |
| slowloris | normal | 20.0 | 3 / 8 / 16 | 0 % | closed by server: 600, still open: 0, refused: 0 | 2 / 2 / 8 |
| none | paranoia | 20.0 | 4 / 10 / 116 | 0 % | - | 0 / 1 / 0 |
| flood-one | paranoia | 20.0 | 7 / 15 / 45 | 0 % | 200: 958, 429: 944286 | 5 / 99 / 4 |
| flood-many | paranoia | 19.9 | 174 / 269 / 285 | 1 % | 200: 16551 | 50 / 18 / 31 |
| expensive | paranoia | 0.7 | 1618 / 8016 / 9626 | 67 % | 200: 562, 503: 1534, 504: 333 | 0 / 5 / 8 |
| slowloris | paranoia | 20.0 | 3 / 9 / 13 | 0 % | closed by server: 600, still open: 0, refused: 0 | 3 / 4 / 7 |

O que mostra, sem enfeite:

- **Inundação de uma origem:** direto, o legado gasta 57 % de CPU e o p99 legítimo vai a 346 ms. Pela Possessio a
  inundação recebe 429 (323 354 em `normal`, 944 286 em `paranoia`) e o legado fica em 14 % / 5 %; em `paranoia` o
  p99 legítimo é 45 ms. Em `normal` o p99 legítimo foi 1005 ms com 6 % de falhas: o Envoy (1 CPU) saturou
  respondendo 429, e algumas chamadas ao WAF estouraram o tempo (504). Um 429 é barato, não de graça: os limites da
  própria borda (BK-L7-02 e) impedem uma origem de chegar ao Envoy nesse ritmo.
- **Inundação de muitas origens** (4000, cada uma abaixo do balde): a Possessio não ajuda, por desenho; cada
  requisição parece legítima pela chave. É trabalho da borda (BK-L7-01), e o piso do listener só protege o WAF e o gate.
- **Rota cara:** direto, o tráfego legítimo fica com 0,6 req/s e 61 % de falhas. Pela Possessio em `normal`, 4,5 req/s,
  p50 de 9 ms e 18 % de falhas: o breaker responde 503 na hora em vez de uma fila longa. Em `paranoia` o teto menor
  (512 + 64) é dividido com as requisições legítimas do mesmo cluster, que ficam com 67 % de falhas: é a ST-296. Um
  cluster (e um teto) separado por rota cara mantém o resto do backend utilizável.
- **Slowloris (600 conexões):** o Envoy fechou as 600 em cerca de 6 s nas duas posturas; direto, as 600 ficaram
  abertas. Os clientes legítimos daqui já tinham as conexões keep-alive de antes do ataque, então direto não sofreram;
  um cliente novo teria esperado atrás das 256 conexões presas.

## Dono da camada de runtime (BK-L7-22)

O `lib.sh` faz o que um instalador faz: a raiz do volume de runtime pertence ao escritor (uid 65532), grupo 1729,
modo 2750 (setgid). O `possessio-l7 runtime` roda como 65532:1729 e escreve pastas 0750 e arquivos 0640; o Envoy roda
com o próprio usuário (uid 101) e o grupo suplementar 1729 e lê a camada pelo grupo (conferido no `/runtime` do admin:
`possessio.l7.paranoia` 0 e depois 100 e os breakers baixados, `runtime.load_error` 0).
