# Laboratório de medição do gate

[English](README.md) · **Português (Brasil)**

O perfil A de `deploy/lab` com uma mudança: o Envoy tem um segundo listener, `8082`, igual ao `8080` mas sem
`ext_authz`, e a latência que o gate acrescenta se lê pela diferença. O gate (`gate-go`, de `go/`) divide o namespace
de rede do Envoy.

```bash
(cd go && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/possessio-gate ./cmd/possessio-gate \
        && CGO_ENABLED=0 go build -o "$BENCH_DIR/possessio-bench" ./cmd/possessio-bench)
"$BENCH_DIR/possessio-bench" setup -dir "$BENCH_DIR"  # chaves de teste, possessio-gate.json com o JWKS, SQL do aparelho
docker compose -p lab -f deploy/lab/bench/compose.yaml up -d envoy redis postgres backend
deploy/lab/bench/measure.sh gate-go
```

O `measure.sh` imprime cinco partidas (do start do contêiner até a primeira *permissão* correta, com proof e token
verificados), RSS depois da partida, e então 20 000 requisições medidas, depois de aquecer, em cada cenário: recusa
sem token pelo Envoy, requisição permitida com proof novo pelo Envoy, a mesma no `8082` (linha de base), o gate
sozinho por gRPC (recusa e permissão) e o caminho permitido com 16 conexões concorrentes; no fim, segundos de CPU
gastos e RSS.

O caminho de *permissão* é a decisão inteira do perfil A na rota `dpop+device`: proof ES256 com `ath`, access token
ES256, anti-downgrade, busca no cadastro (em cache), `SET NX` no Redis, a observação de vínculo entregue a uma fila limitada que grava no PostgreSQL fora do caminho do
pedido (a observação é descartada quando a fila está cheia) e o `Possessio-Context` ES256. A recusa é `token.MISSING`/`proof.MISSING` (401).

O microbenchmark só de CPU (sem rede) está em `go/cmd/possessio-microbench`, sobre o `possessio-bench fixture`. O
`measure-waf.sh` mede o `possessio-waf` na frente do gate.
