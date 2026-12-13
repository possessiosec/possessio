# CI e fila de merge

[English](../ci.md) · **Português (Brasil)**

Toda mudança chega à `main` do mesmo jeito: uma branch, as lanes que ela toca, um portão de segurança, um relatório, um merge `--no-ff`. As regras estão no [S-0020](../../spec/suite/adr/S-0020-ci-merge-gate.pt-BR.md); esta página é o passo a passo.

```
branch ──commit──► pre-commit (segredos, termos privados, cabeçalhos, regras Go)   segundos
   │               commit-msg (Conventional Commits, autor, Signed-off-by)
   │
   ├─ ci.sh run ──► lanes afetadas na sua árvore de trabalho                       minutos
   │
   └─ ci.sh merge-check ─► branch mesclada na main atual numa worktree descartável
                           a CI da main julga (e a da branch também, se ela muda a CI)
                           estrito: lane afetada que não roda falha
                           relatório indexado pela árvore mesclada
        ci.sh merge ─────► merge --no-ff só com relatório verde desta main × branch × árvore
                           trailers CI-Report / CI-Lanes / CI-Tree, relatório em git notes --ref=ci
main ◄── o hook reference-transaction recusa todo o resto (commit direto, fast-forward, reset)
```

## Primeira vez numa máquina

Toolchains: Go (a CI fixa `GO_TOOLCHAIN` em `tools/ci/versions.env` e baixa sozinha), Bun, JDK 17 e 21 (as toolchains do Gradle), Rust, Xcode, Android SDK, Flutter e Lean. No Mac do mantenedor, carregue antes `~/.config/devmobile/env.zsh` para o Flutter e o Android SDK entrarem no path.

```bash
tools/ci/ci.sh doctor          # o que está instalado e quais lanes rodam aqui
tools/ci/ci.sh tools           # scanners fixados (gitleaks, gosec, govulncheck, osv-scanner, syft, cosign...) em ~/.cache/possessio-ci/bin
tools/ci/ci.sh hooks install   # .githooks + proteção da main
```

Opcional e nunca versionado: uma lista de termos privados (nomes de clientes e fornecedores, hosts), um regex por linha, em `.git/info/possessio-private-terms`. A lane `policy` e o hook `pre-commit` recusam qualquer um deles em qualquer lugar da árvore.

## No dia a dia

```bash
git switch -c feat/alguma-coisa
# ... teste primeiro, depois código ...
tools/ci/ci.sh run                 # só as lanes que a mudança toca
tools/ci/ci.sh merge-check feat/alguma-coisa   # verde: entra na main sozinha (MERGE_MODE=auto)
```

Várias branches prontas, em ordem, cada uma testada sobre a anterior:

```bash
tools/ci/ci.sh queue feat/a fix/b docs/c           # MERGE_MODE=auto: cada uma entra assim que fica verde
tools/ci/ci.sh status                              # relatórios recentes
```

Se a `main` andou depois do seu check, o `merge` recusa o relatório antigo: rode o `merge-check` de novo.

Para só verificar, sem mexer na `main`, use `merge-check BRANCH --check-only` (ou `MERGE_MODE=check`, que vale também para a `queue`). Um check contra outra base, `merge-check BRANCH --into integ/x`, nunca mescla. O `MERGE_MODE` passado na chamada vale sobre o `policy.env`.

## Recursos

As lanes rodam uma de cada vez. O Gradle roda sem daemon e o compilador Kotlin dentro dele; ao fim de cada lane a CI para qualquer daemon do Gradle ou do Kotlin e servidor de teste que tenha sobrado. Nada fica parado na máquina entre as execuções.

## Lanes

| Lane | Roda quando | Ferramentas principais |
|---|---|---|
| policy, secrets, sast, deps | sempre | `policy.ts`, gitleaks, gosec (+ semgrep, CodeQL no forge), osv-scanner |
| go | `go/`, casos de contrato, vetores | gofmt, vet, `test -race`, staticcheck, errcheck, govulncheck |
| jvm, android | `java/`, `kotlin/`, Gradle | `./gradlew test`, build e lint do Android |
| rust | `rust/` | `cargo test --locked` |
| contract | validadores e casos | runner neutro contra o gate e a integração JVM |
| vectors, formal | `spec/`, `tools/vectors/`, `formal/` | reprodutibilidade dos vetores, provas em Lean |
| web, rn, flutter, swift | cada SDK | `bun test`, `flutter test`, `swift test` + build iOS |

Mudança em `tools/ci/`, `.githooks/` ou `.github/` roda todas as lanes. O mapa está em `tools/ci/lanes.txt`.

## Achados de segurança

`FINDINGS_MODE=block` (em `tools/ci/policy.env`, escolha do mantenedor): todo achado de gravidade MEDIUM ou maior bloqueia, antigo ou novo. Só passam as entradas de `tools/ci/baseline.json` marcadas `kind: false-positive`; as demais são a lista de trabalho do que corrigir. Com `FINDINGS_MODE=baseline`, as entradas passam até vencer.

Para aceitar um achado: corrija se puder. Se não, numa branch só para isso, rode a lane e depois

```bash
tools/ci/ci.sh baseline update --reason "por que isto é aceitável até o vencimento"
```

revise o diff do `baseline.json` e mande essa branch pela fila primeiro. Aceitar risco nunca é efeito colateral de outra mudança.

## Quando uma lane não pode rodar

O `merge-check` é estrito. Sem a toolchain, a lane afetada falha. Para mesclar assim mesmo, declare, e a declaração vai para o relatório:

```bash
CI_ALLOW_SKIP="swift:sem macOS neste runner" tools/ci/ci.sh merge-check feat/x
```

Base de vulnerabilidades (osv.dev, vuln.go.dev) fora do ar é falha, não pulo.

## Emergências

`POSSESSIO_CI_BYPASS="motivo" git ...` deixa passar uma atualização da `main` pela proteção e registra em `.git/possessio-ci/bypass.log`. Para recuperação, nunca por conveniência.

## Liberação

`tools/ci/ci.sh release-local` constrói binários Go reproduzíveis, SBOM CycloneDX e SPDX, declaração de proveniência in-toto e assinatura cosign de cada arquivo, com chave local de laboratório. No forge, o `release.yml` faz o mesmo com assinatura keyless e proveniência SLSA: o canal assinado que o `possessio-updater` verifica (S-0012).

Antes de uma liberação, `tools/release/codeql.sh` roda à mão o CodeQL `go-security-extended` em `go/` e `go/sensor`, com os modelos de validação de `tools/release/codeql-models/`. Ele fica fora do `ci.sh`: o CodeQL é gratuito para análise manual de código com licença OSI, como este, e em CI só com o repositório no GitHub.com ou com GitHub Advanced Security pago.

## No forge

O `.github/workflows/ci.yml` chama os mesmos `ci.sh lanes` e `ci.sh lane`. Deixe `ci-gate` como único check obrigatório da `main` e ligue a merge queue. Antes, rode `tools/ci/ci.sh pin-actions` para fixar cada Action por SHA e passe `ACTIONS_PIN_MODE=block`. Guarde a lista de termos privados no secret `POSSESSIO_PRIVATE_TERMS`.
