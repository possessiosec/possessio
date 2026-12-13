# CLI possessio

[English](README.md) · **Português (Brasil)**

> Status: **em desenvolvimento** (marco M1 e parte do M4). Spec: [`spec/suite/cli.pt-BR.md`](../../spec/suite/cli.pt-BR.md), decisão [S-0007](../../spec/suite/adr/S-0007-cli-safe-defaults.pt-BR.md).

Sem dependência de runtime além do `possessio-server`. Compile com `./gradlew :possessio-cli:installDist` e rode `java/cli/build/install/possessio/bin/possessio`.

## `possessio init`

| Comando | O que faz | Regras |
|---|---|---|
| `init` | Wizard: pergunta o que existe, mostra a arquitetura recomendada e a diferença com os riscos, só gera depois de um sim explícito, grava `ARCHITECTURE.md` | BK-L16..L19 |
| `init --profile lab [--host h] [--layout l1\|l2\|l3]` | Stack Compose (gate, Redis, PostgreSQL, Keycloak, step-ca, Envoy, API e app web de exemplo), `possessio-gate.json`, Envoy que falha fechado e remove cabeçalhos de identidade, configuração do app com dois pins SPKI, PKI de lab | BK-L10, BK-L12..L15 |
| `init --profile production --kms-ca <uri> --kms-assertion <uri>` | Só segredos externos e referências de KMS/HSM; recusa sem as duas URIs de KMS ou sem `possessio.lock`; imagens só por digest do lock; nunca o canal preview | BK-L11, BK-L40, BK-L42 |
| `init --adopt <url> --owner <time> [--expires-days n]` | Acrescenta uma rota em `monitor` com responsável e expiração (padrão 14, máximo 30 dias) | BK-L13, BK-L33, BK-X4 |
| `init --from possessio.yaml` | Repete as respostas gravadas sem perguntas (CI) | BK-L26 |

Material de lab: todo subject leva `LAB`, validade de no máximo 30 dias, CA de aparelhos (raiz e duas intermediárias sobrepostas) separada da CA de infraestrutura, CRLs vazias sem Issuing Distribution Point. Chaves privadas vão para `secrets/` e senhas para `.env`, os dois no `.gitignore`, com permissão 600.

## `possessio doctor`

Só leitura. Saída humana ou `--json`, código 1 em qualquer verificação que falhou, 2 em erro de uso ou de configuração. Toda mensagem passa por um redator (tokens, proofs, cookies, chaves privadas). As verificações e regras estão na tabela da versão em inglês.

Endurecimento dos contêineres (BK-H11, BK-H12, critério 1 do hardening §4): `container.*` confere o compose declarado e `running.*` os contêineres em execução, por `--inspect <saída do docker inspect>` ou, com `--probe`, pelo próprio `docker inspect`. Contêiner da suíte como root, com raiz gravável, capabilities além de `NET_BIND_SERVICE`, sem no-new-privileges, com seccomp unconfined ou, em produção, por tag falha; terceiro é aviso. `runtime.tetragon`, `runtime.falco` e `runtime.shirudo` relatam os agentes de runtime pelo host (`--host-root`, padrão `/`) ou pelos contêineres; o Shirudo só como detectado ou ausente (BK-H33).

`doctor --probe` (BK-L22, BK-L23) envia `x-forwarded-client-cert`, `Possessio-Context` e `X-Possessio-*` forjados, um token DPoP e um Bearer vinculados a uma chave de lab gerada na hora, um connect TCP em cada backend declarado e um `Host` não público. Não envia nada se algum alvo estiver fora de `probe.hosts` e dos hosts das rotas, e marca cada requisição com `Possessio-Doctor` e `X-Request-Id`.

## `possessio edge render`

`edge render --target envoy|nginx|kong|f5xc [--ext-authz grpc|http] [--layout l1|l2|l3] [--out pasta | --stdout]`
escreve o terminador TLS da borda a partir das rotas e da seção `edge` do `possessio.yaml` (BK-L46..L49): mTLS
com a CA de aparelhos e a CRL (recusa CRL com IDP), certificado exigido por host ou por rota, cabeçalhos de
identidade forjados removidos, XFCC ou cabeçalho de certificado confiável, ligação mTLS ao adaptador do gate,
falha fechada. Golden em `src/test/resources/edge/golden`; `tools/edge/validate.sh` roda `envoy --mode validate`
e `nginx -t`. Especificação: [`spec/suite/adapters.pt-BR.md`](../../spec/suite/adapters.pt-BR.md).

## Ainda não

Descoberta (BK-L27..L32), geração do layout L4, canal de releases assinado com verificação cosign, SLSA e SBOM, `upgrade` e `mirror` (BK-L40, BK-L41, BK-L43..L45), taxa de would-deny das rotas em `monitor` vinda da telemetria e verificações para adaptadores que não são Envoy.
