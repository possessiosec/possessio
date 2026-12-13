# Como contribuir

[English](CONTRIBUTING.md) · **Português (Brasil)** · [Español](CONTRIBUTING.es.md) · [简体中文](CONTRIBUTING.zh-Hans.md)

Obrigado por ajudar. A Possessio é código sensível à segurança, dividido entre três linguagens, então o processo é mais rígido que o normal. Em resumo: spec primeiro, teste primeiro, as três implementações juntas e nada específico de empresa.

## Princípios

1. **A especificação vem primeiro.** Mudança de comportamento começa em [`spec/README.pt-BR.md`](spec/README.pt-BR.md) e, quando couber, num vetor novo em `spec/vectors/`.
2. **Testes primeiro (TDD).** Escreva o teste, veja falhar, implemente. O histórico mostra o par `test:` / `feat:`.
3. **As implementações andam juntas.** Uma regra de formato (htu, ath, jkt, CSR) muda em Swift, Kotlin, no servidor (`go/`) e na integração JVM no mesmo PR, contra o mesmo vetor.
4. **Nada específico de empresa ou cliente** no código, exemplos, testes ou commits: hosts, nomes, identificadores, URNs e topologia ficam fora. Use `example.com` / `urn:example:`.
5. **Sem dependências em runtime** nos módulos `core`, `server` e no pacote Swift, salvo decisão registrada no CHANGELOG.
6. **Modelo formal em dia.** Se mudar uma regra coberta em `formal/`, atualize o modelo e as provas; `bun formal/check.ts` precisa passar.
7. **Documentação em vários idiomas.** O inglês é a fonte e prevalece. Mudou uma página em inglês, atualize a versão pt-BR (`*.pt-BR.md`, `docs/pt-BR/`) na mesma mudança. As versões em espanhol (`*.es.md`, `docs/es/`) e chinês simplificado (`*.zh-Hans.md`, `docs/zh-Hans/`) são atualizadas na mesma mudança quando possível; se não, registre a página pendente no CHANGELOG.

## Licença das contribuições (DCO)

O lado servidor é AGPL-3.0-only e os SDKs de cliente (`swift/`, `Package.swift`, `kotlin/`, `web/`, `bindings/`) são Apache 2.0, com copyright da Under Protection Consultoria em Informática LTDA ("Under Protection"); veja [LICENSING.pt-BR.md](LICENSING.pt-BR.md). Toda contribuição entra sob a licença do arquivo ou pasta que ela muda (entra como sai; na Apache 2.0, seção 5) e precisa do [Developer Certificate of Origin 1.1](https://developercertificate.org/): ao assinar o commit você declara que tem o direito de enviar aquele código sob essa licença.

```bash
git commit -s   # adiciona "Signed-off-by: Nome <email>"
```

Commits sem `Signed-off-by` não são aceitos. Código de terceiros só entra com licença compatível com a Apache 2.0 e com a AGPL-3.0 ao mesmo tempo (Apache 2.0, MIT, BSD, ISC e parecidas), registrada no `NOTICE` quando a licença exigir. Arquivos novos levam o cabeçalho (nos caminhos de SDK de cliente, `Apache-2.0` no lugar de `AGPL-3.0-only`):

```
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
```

com a sintaxe de comentário da linguagem (`//` em Swift, Kotlin, Go e na integração JVM, `--` em Lean).

## Estrutura do repositório

| Caminho | Conteúdo |
|---|---|
| `spec/` | Especificação, vetores compartilhados e o contrato do servidor (fonte da verdade) |
| `swift/` | Fontes e testes do pacote Swift `Possessio` (manifesto na raiz, `Package.swift`) |
| `kotlin/core`, `kotlin/okhttp`, `kotlin/android` | Módulos Kotlin |
| `go/` | Lado servidor: validador, gate e módulos da suíte ([`go/README.pt-BR.md`](go/README.pt-BR.md)) |
| `java/` | Integração JVM: biblioteca de validação, `possessio-context`, Keycloak, e a CLI, o updater e as ferramentas de autoria do guard |
| `formal/` | Modelos e provas em Lean 4 |
| `tools/vectors/`, `tools/contract/` | Geradores de vetores e do contrato (WebCrypto + OpenSSL, independentes das bibliotecas) |
| `docs/` | Documentação (traduções em `docs/pt-BR/`, `docs/es/`, `docs/zh-Hans/`); `docs/brand/` para a logo |

## Ambiente

- Xcode 26+ (Swift 6, modo de linguagem 6, concorrência estrita)
- Go (versão em `tools/ci/versions.env`) para o lado servidor
- JDK 17 para o cliente Android e a integração JVM
- Android SDK (opcional: sem ele o módulo Android fica fora do build)
- Bun (vetores, contrato e checagem formal)
- Lean 4 via `elan` (só para mexer em `formal/`)

```bash
swift test
./gradlew test
./gradlew :possessio-android:assembleRelease
./gradlew :possessio-android:connectedDebugAndroidTest   # emulador ou aparelho
bun formal/check.ts
```

## Vetores

`bun tools/vectors/generate.ts` regenera `spec/vectors/vectors.json` mantendo as chaves; `--rotate` gera chaves novas. Os vetores vêm de WebCrypto e OpenSSL, nunca das próprias bibliotecas. Nunca edite `vectors.json` à mão.

## Commits e versões

- [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), escopo `swift`, `jvm`, `server`, `android`, `spec`, `formal`.
- [Versionamento semântico](https://semver.org/). Registre toda mudança visível em `CHANGELOG.md`, seção *Unreleased*. Antes da 1.0, versões menores podem quebrar a API.
- Comportamento esperado na comunidade: [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Falhas de segurança

Não abra issue nem pull request público para vulnerabilidades. Siga o [SECURITY.pt-BR.md](SECURITY.pt-BR.md).

## Release

A CI tem um ponto de entrada só, `tools/ci/ci.sh` ([docs/pt-BR/ci.md](docs/pt-BR/ci.md), [S-0020](spec/suite/adr/S-0020-ci-merge-gate.pt-BR.md)): os hooks do git, a fila de merge local e `.github/workflows/` rodam as mesmas lanes. Rode `tools/ci/ci.sh hooks install` uma vez; termine toda branch com `tools/ci/ci.sh merge-check <branch>`. A `main` só recebe merge da fila. Os workflows do forge não fazem nada até o repositório ter remote.

**Maven Central** (plugin `com.vanniktech.maven.publish`):

1. Verifique o namespace do `GROUP` (em `gradle.properties`) no Central Portal. `dev.possessio` exige registrar o domínio `possessio.dev` (sem DNS em 2026-11-27; confirme no registrador). `io.github.possessio` não serve: a conta `Possessio` no GitHub é de outra pessoa. Alternativa: `io.github.<seu-usuário>`.
2. Preencha `POM_URL` e `POM_SCM_*` com o endereço real do repositório.
3. Credenciais e chave de assinatura ficam **fora do repositório**, em `~/.gradle/gradle.properties` ou variáveis de ambiente: `mavenCentralUsername`, `mavenCentralPassword`, `signingInMemoryKey`, `signingInMemoryKeyPassword` (ou `ORG_GRADLE_PROJECT_*`).
4. `VERSION_NAME` sem `-SNAPSHOT`, então `./gradlew publishToMavenCentral`.

**Swift Package Manager**: tag `vX.Y.Z` no mesmo commit do release Maven.

## Checklist do pull request

- [ ] Spec atualizada (e um vetor, se a regra for testável).
- [ ] Testes escritos antes, agora verdes: `swift test`, `./gradlew test`.
- [ ] Módulo Android compilando, se você tiver o SDK.
- [ ] `bun formal/check.ts` verde, se a mudança tocar uma regra modelada.
- [ ] Entrada no CHANGELOG em *Unreleased*.
- [ ] Documentação atualizada em inglês e em pt-BR (e em es e zh-Hans, ou registrada como pendente).
- [ ] Nenhum dado de empresa ou cliente no diff nem nas mensagens de commit.
- [ ] Cabeçalho de licença nos arquivos novos; commits assinados.
