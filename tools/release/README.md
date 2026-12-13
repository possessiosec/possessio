<!-- Copyright 2026 Under Protection -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# tools/release

Checagens manuais antes de uma release, fora da CI (`tools/ci/ci.sh`).

| Arquivo | O que faz |
|---|---|
| `codeql.sh` | CodeQL `go-security-extended` em `go/` e `go/sensor` (testes incluídos). Bancos em pasta temporária apagada ao sair, SARIF em `.ci/codeql/`. `CODEQL_HOME` aponta para o bundle do CLI. |
| `codeql-gate.ts` | Portão e relatório do SARIF, chamado pelo `codeql.sh`. |
| `codeql-accepted.json` | Aceites do modo padrão, no formato da `tools/ci/baseline.json`: um por linha de código, com motivo, `approved_by`, `approved_at` e `expires`. O id é a impressão digital do trecho (regra, arquivo e texto da linha). |
| `codeql-models/` | Modelos de validação (models-as-data, `barrierModel`) para funções que já validam o dado, como o `d.state` do `possessio-fence`. |

Os dois modos:

- **Padrão** (entrada remota: rede): bloqueia. O `codeql.sh` sai com 1 se houver achado fora de `codeql-accepted.json`, ou aceite vencido; aceite que não casa com nada é avisado para sair do arquivo.
- **Local** (`--threat-model local`: também arquivo, flag e ambiente): só relatório. Gera o SARIF e um resumo por regra e arquivo e não muda o código de saída. Configuração do operador aparece aqui como entrada não confiável, então o modo serve para revisar, não para barrar a release.

```bash
CODEQL_HOME=/caminho/do/bundle/codeql tools/release/codeql.sh
```

Licença do CodeQL: a análise manual é gratuita para código com licença OSI, como este; rodar em CI só é gratuito com o repositório no GitHub.com, ou com GitHub Advanced Security pago. Por isso o `codeql.sh` não entra no `ci.sh`.
