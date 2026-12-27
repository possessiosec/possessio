# Aplicações por borda: o teto de 128 (`BK-CD92`)

[English](apps-ceiling.md) · **Português (Brasil)**

Regra: [BK-CD92](container-delivery.pt-BR.md) (aplicações), [BK-BAN33, BK-BAN39](edge-ban.pt-BR.md) (ban por nome).
Código: `go/applimit/`, `deploy/container/lib/apps-max.sh`. Testes: `go/applimit/applimit_test.go`,
`deploy/container/test/apps-ceiling.test.sh`, `go/console/apps_ceiling_test.go`, `go/gate/apps_ceiling_test.go`,
`go/ban/scoped_groups_test.go`. Medição: [deploy/lab/apps-ceiling](../../deploy/lab/apps-ceiling/README.pt-BR.md).

## 1. Por que 128

O limite antigo de 9 estava só nas expressões que leem o `apps.env` (um dígito) e na console. Nenhuma porta, nome de
cluster do Envoy ou nome de arquivo sai do índice: o cluster é `app_<nome>`, cada relay é um contêiner próprio na porta
8080, o gate não tem teto de rotas e a licença só avisa acima do que permite (BK-LC10). 128 cobre uma borda na frente
de um parque legado real e mantém limitados os custos por aplicação abaixo:

| Custo por aplicação | Onde | Com 128 |
| --- | --- | --- |
| Cerca de 4,6 KB de `envoy.yaml` (host virtual, cluster, rota) | `apps.sh render` | cerca de 640 KB |
| Um contêiner de relay com limite de 64 MiB, quando o relay está ligado | `compose.relay.yaml` | até 8 GiB de limites |
| Uma rota no `possessio-gate.json` | `ParseConfig` do gate | ver o benchmark na medição |
| Um nome no ban por nome, quando o ban é por host | regras personalizadas da Cloudflare | 2 regras por endereço em vez de 1 |

## 2. Limites que quebravam acima de 9, e o que ficou no lugar

| Limite | Antes | Agora |
| --- | --- | --- |
| Expressão das chaves `POSSESSIO_APP_n_*` | `[1-9]` no `apps.sh`, `wizard.sh`, `guard.sh`, `keep_gate`, `trap suggest` | 1 a 3 dígitos, sem zero à esquerda, índice conferido com o teto |
| Ordem | `sort.Strings` (`APP_10` antes de `APP_2`) | numérica, a do arquivo em todo lugar |
| Hosts virtuais entregues ao awk | uma variável de ambiente: o Linux para em 128 KiB (`MAX_ARG_STRLEN`), umas 35 aplicações | um arquivo ao lado da saída |
| Leitura do `apps.env` pela console | 64 KiB | 256 KiB |
| Corpo da prévia de aplicações na console | 16 KiB | 128 KiB |
| Lista de nomes do ban (`POSSESSIO_BAN_CF_HOSTS`) | 32 nomes, uma regra | 128 nomes, repartidos em grupos de regras (BK-BAN39) |

## 3. Ameaças

| ID | Ameaça | Mitigação | Regras | Risco |
| --- | --- | --- | --- | --- |
| ST-1255 | Uma lista de nomes longa demais para uma regra da Cloudflare transforma o ban por nome em ban da zona, ou o ban some sem aviso | nomes repartidos em grupos que cabem cada um em 2048 caracteres, divisão justa das 10 regras, queda para a zona só sem lugar e com aviso, recusa quando um endereço pediria mais de 10 regras | BK-BAN33, BK-BAN34, BK-BAN39 | Baixo |

`POSSESSIO_APPS` 129, índice acima de 128 ou com zero à esquerda é recusado antes de qualquer arquivo ser escrito: um
erro de digitação nunca deixa uma borda escrita pela metade.
