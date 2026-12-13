# S-0020 · Um ponto de entrada de CI, fila de merge local e portão de segurança por branch

[English](S-0020-ci-merge-gate.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-29 com as variantes A, B e B do §6 · relaciona-se com S-0011, S-0012, S-0015 §7
- Contexto: o trabalho chega em muitas branches paralelas e foi mesclado num lote só em 2026-11-28. A CI do forge rodava Swift, JVM, Lean e o contrato só contra a JVM; não rodava `go test`, `-race`, `govulncheck`, cargo, web, React Native nem Flutter, não tinha SBOM, assinatura nem proveniência, e fixava as Actions por tag (revisão de 2026-11-28, R7). O S-0015 §9.4 exige os controles Go do §7 na CI antes do primeiro módulo Go mesclado, e a main já tem cerca de 18 mil linhas de Go. O repositório ainda não tem remote, então uma CI só no forge não protege nada hoje.

## Decisão

1. **Um ponto de entrada.** `tools/ci/ci.sh` é a única definição do que se confere. Hooks do git, fila de merge local e workflow do forge chamam as mesmas lanes com as mesmas ferramentas fixadas (`tools/ci/versions.env`). A lane que passa na máquina do mantenedor é a mesma que o forge roda.
2. **Lanes por caminho.** `tools/ci/lanes.txt` liga caminhos a lanes; uma mudança roda só o que toca, mais `policy`, `secrets`, `sast` e `deps`, sempre. Mudança na própria CI roda todas as lanes.

   | Lane | O que confere |
   |---|---|
   | policy | nenhum dado de cliente (padrões genéricos mais uma lista privada de termos guardada fora do repositório), cabeçalho SPDX, Conventional Commits, autor, DCO, Actions fixadas por SHA e sem injeção, regras Go do S-0015 §7 (sem `encoding/json` em entrada de segurança, sem `math/rand`, sem `InsecureSkipVerify` sem pin, sem supressão sem motivo, lista fechada de dependências), avisos de TDD, das três implementações e de tradução |
   | secrets | gitleaks nos commits da branch e na árvore inteira; histórico completo toda noite |
   | sast | gosec em cada módulo Go; semgrep com as regras do projeto quando instalado; CodeQL no forge |
   | deps | osv-scanner em todos os lockfiles (Go, Cargo, Gradle, Bun, pub), com falha fechada se a base de avisos não responder |
   | go | `gofmt`, `go mod verify`, `go vet`, `go test -race -shuffle`, staticcheck, errcheck, govulncheck, em `go`, `go/passkey` e `go/sensor` |
   | jvm, android | `./gradlew test`; build e lint do Android quando há SDK |
   | rust | `cargo test --locked`; clippy só avisa, porque o Rust é só o spike do S-0015 |
   | contract | runner neutro contra os adaptadores gate, JVM e Rust; ao menos dois precisam rodar |
   | vectors, formal | vetores reproduzíveis; `bun formal/check.ts` (sem `sorry`, só axiomas padrão) |
   | web, rn, flutter, swift | `bun test`; `flutter analyze` e `flutter test`; `swift test` e build iOS no macOS |

3. **Achados de segurança contra uma linha de base com prazo (variante A do §6.2).** A saída de cada ferramenta é normalizada por `tools/ci/findings.ts`, com impressão digital por ferramenta, regra, arquivo e texto da linha marcada, não o número. Achado de gravidade igual ou acima de `FINDINGS_MIN_SEVERITY` (MEDIUM) fora de `tools/ci/baseline.json` bloqueia. Cada entrada da linha de base tem motivo, dono e vencimento (30 dias); vencida, volta a bloquear. Entradas que não casam mais aparecem para remoção. Aceitar um achado novo é uma mudança própria pela fila, porque a fila julga com a linha de base da main.
4. **Fila de merge local (variante A do §6.1 e do §6.3).** `ci.sh merge-check <branch>` mescla a branch na main atual numa worktree separada, roda toda lane afetada em modo estrito (lane afetada que não roda falha, a menos que o pulo seja declarado, e a declaração vai para o relatório) e grava um relatório indexado pela árvore mesclada. Quem julga são as regras da main: se a branch muda a CI, a versão da branch também precisa passar. `ci.sh merge <branch>` só aceita relatório verde da mesma main, branch e árvore, mescla com `--no-ff`, acrescenta os trailers `CI-Report`, `CI-Lanes` e `CI-Tree` e guarda o relatório em `git notes --ref=ci`. `ci.sh queue a b c` processa as branches em ordem, cada uma contra a main que já contém a anterior.
5. **A main é protegida localmente.** `ci.sh hooks install` liga `core.hooksPath=.githooks`. O hook `reference-transaction` recusa qualquer atualização da `main` que não seja um merge commit cuja árvore tenha relatório verde contra a `main` anterior: commit direto, fast-forward e reset são recusados. O desvio de emergência (`POSSESSIO_CI_BYPASS="motivo"`) fica registrado em `.git/possessio-ci/bypass.log`. Os hooks rodam uma cópia da CI da main, então a branch em checkout não afrouxa as regras que a julgam. O `pre-commit` confere segredos, termos privados, cabeçalhos e regras Go do que está staged em segundos; o `commit-msg` confere a mensagem e acrescenta `Signed-off-by` quando falta.
6. **Liberação com proveniência.** O `release.yml` roda a CI completa, constrói artefatos reproduzíveis (`-trimpath`, sem build ID), gera SBOM CycloneDX e SPDX, assina cada artefato com cosign keyless na identidade do workflow e anexa proveniência de build SLSA. Esse é o canal assinado que o `possessio-updater` verifica antes de subir o stack verde (S-0012, BK-U10). O `ci.sh release-local` faz o mesmo no laboratório com chave local e declaração in-toto (SLSA Build L1), para testar o updater sem forge.
7. **Forge pronto, desligado até haver remote.** O `ci.yml` planeja as lanes com o mesmo `ci.sh lanes`, roda em matriz (Swift no macOS), acrescenta CodeQL e expõe um único check obrigatório, `ci-gate`, para proteção de branch e merge queue.

## 6. Variantes para o mantenedor

1. Onde a CI roda sem remote: **A, escolhida pelo mantenedor em 2026-11-29**: script + hooks + fila local, rodando no Mac do mantenedor; B Dagger em contêineres; C `act` rodando os workflows.
2. Achados que já existem: **B, escolhida pelo mantenedor em 2026-11-29**: bloquear tudo agora (`FINDINGS_MODE=block`); só passam entradas da linha de base marcadas `kind: false-positive` (erro da ferramenta, como fixtures de teste apontadas pelo gitleaks); as demais são a lista do que precisa ser corrigido antes de qualquer merge. A (linha de base com prazo) e C (só relatar) continuam disponíveis no `policy.env`.
3. Quem mescla depois do verde: **B, escolhida pelo mantenedor em 2026-11-29**: automático quando verde (`MERGE_MODE=auto`): o `merge-check` mescla na `main` sozinho assim que todos os portões passam, de qualquer checkout, e o hook confere o relatório de novo. A (`confirm`, o mantenedor roda `ci.sh merge`) e C (branch de integração) continuam possíveis.

## Consequências

- Nada chega à `main` sem branch e relatório; edições de changelog e roadmap viajam dentro da branch que descrevem.
- Threads que trabalham em paralelo deixam de mesclar à mão: cada uma termina com `ci.sh merge-check`, e o mantenedor mescla com `ci.sh merge` ou `ci.sh queue`.
- A primeira linha de base registra a dívida que estava na `main` em `9c3cb37`, com vencimento de 30 dias; é lista de trabalho, não aceite de risco.
- Lacunas: fuzzing diferencial gate × JVM (S-0015 §7) ainda não é lane; CodeQL em repositório privado exige GitHub Code Security; Swift, build iOS e Lean só rodam onde há toolchain (o Mac do mantenedor e o forge).

## Não verificado

- O workflow do forge nunca rodou: não há remote. O `actionlint` passa.
- As lanes `swift`, `android`, `flutter`, `formal`, `jvm` e `deps` (e o govulncheck) não rodaram no ambiente do autor desta mudança; precisam do Mac do mantenedor, que tem as toolchains e a rede.
