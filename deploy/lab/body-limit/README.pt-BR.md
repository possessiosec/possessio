# Limite de corpo por aplicação num Envoy real (BK-UL01, BK-UL06)

Confere que duas aplicações com limites diferentes dão 200 no limite e 413 em limite+1, em HTTP/1.1 (com `content-length` e chunked) e em HTTP/2, com o `possessio-waf` real na frente. Ver [l7-dos.pt-BR.md §10](../../../spec/suite/l7-dos.pt-BR.md).

1. Escreva um `apps.env` com duas aplicações, uma delas com `POSSESSIO_APP_2_BODY_LIMIT=262144`, e gere a configuração: `sh deploy/container/apps.sh render apps.env gate.json envoy.yaml`.
2. Monte a configuração de teste a partir dos hosts virtuais gerados: `sh gera-envoy.sh envoy.yaml envoy-teste.yaml`. Os hosts virtuais, o buffer do ouvinte, a janela do HTTP/2 e o número de streams saem do arquivo gerado sem mudança. Os filtros apontam para o WAF e para o `ulsrv`, um ext_authz e backend de teste que dizem quantos bytes de corpo receberam.
3. Compile o `ulsrv` e o `possessio-waf` para linux. Rode o Envoy, o WAF (`serve -listen 127.0.0.1:19192`) e o `ulsrv` no mesmo namespace de rede, com o Envoy publicado em `127.0.0.1:10000`.
4. Rode `./fronteira.sh` (multipart com `content-length`) e `./fronteira-sem-cl.sh` (sem `content-length` e sem `content-type`).

O `ulsrv` responde 204 e diz os bytes que viu nos cabeçalhos da resposta (`x-len`, `x-authz-seen`, `x-authz-partial`), então no limite os scripts mostram 204. A rodada registrada no l7-dos.pt-BR.md §10 usou um `ulsrv` anterior, que escrevia as mesmas contagens num corpo com 200.
