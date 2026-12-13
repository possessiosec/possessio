# Instruções para agentes

- A fonte da verdade desta biblioteca é `spec/` (texto em `spec/README.md`, vetores em `spec/vectors/`). Requisito novo nasce lá antes do código.
- TDD: teste primeiro, veja falhar, implemente. Commits em pares `test(...)` / `feat(...)`.
- Swift, Kotlin, o servidor (`go/`) e a integração JVM implementam as mesmas regras de formato. Mudou uma, mude todas contra o mesmo vetor.
- Vetores só por `bun tools/vectors/generate.ts` (e `bun tools/vectors/passkey.ts` para `passkey.json`); nunca edite os JSON de vetores à mão nem gere vetores com as próprias bibliotecas.
- Nada de dado de empresa, cliente ou ambiente: hosts, nomes, identificadores, URNs, caminhos locais. Exemplos usam `example.com` e `urn:example:`.
- Sem dependências de runtime novas em `core`, `server` e no pacote Swift sem registrar a decisão no CHANGELOG.
- Mudou uma regra de `spec/` coberta em `formal/`? Atualize o modelo e as provas; `bun formal/check.ts` precisa passar.
- Antes de commitar: `tools/ci/ci.sh run` verde (roda as lanes que a mudança toca: Go com `-race`, Gradle, Swift, contrato, segurança). Detalhes em `docs/ci.md`.
- Trabalho sempre numa branch (`tipo/assunto`); nunca commit direto na `main`. A branch termina com `tools/ci/ci.sh merge-check <branch>`; com tudo verde ela entra na `main` sozinha (`MERGE_MODE=auto`, S-0020); qualquer outro caminho para a `main` o hook recusa.
- Achado de segurança novo se corrige; aceitar um achado é uma branch própria que mexe só em `tools/ci/baseline.json`.
- Não publique, não adicione remote e não faça push sem pedido explícito do mantenedor.
