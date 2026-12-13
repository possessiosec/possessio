# Solução de problemas

[English](../troubleshooting.md) · **Português (Brasil)** · [Español](../es/troubleshooting.md) · [简体中文](../zh-Hans/troubleshooting.md)

Comece pelo motivo de recusa que o servidor registrou (`DPoPValidationException.reason()` ou `TokenBindingException.reason()`).

## Recusas de DPoP

| Motivo | Causa comum | Correção |
|---|---|---|
| `MISSING` | Nenhum cabeçalho `DPoP` chegou ao validador. Um proxy descartou, ou o app usou um cliente sem Possessio | Confira se todo salto repassa `DPoP`; use o cliente Possessio nas chamadas protegidas |
| `MULTIPLE` | Dois cabeçalhos `DPoP`, ou um com vírgula. Muitas vezes um proxy que juntou cabeçalhos, ou código do app que também define `DPoP` | Não defina `DPoP` por conta própria; confira a junção de cabeçalhos no proxy |
| `MALFORMED` | Cabeçalho truncado (limite de tamanho num proxy), base64url inválido, `jti` com tamanho errado | Aumente os limites de cabeçalho; procure recodificação por intermediários |
| `TYP`, `ALG`, `JWK` | Proof não produzido pelo Possessio, ou alterado | Confira o cliente; não há o que ajustar |
| `SIGNATURE` | Proof alterado, ou um signer fora do Possessio devolvendo DER em vez de R ‖ S | Use `ECDSASignature.raw(fromDER:)` / `EcdsaSignatures.derToJose` em signers próprios |
| `HTM` | Método trocado por um intermediário (por exemplo, method override) | Não reescreva métodos nas rotas com DPoP |
| `HTU` | O servidor comparou com a URL interna, o host ou a porta diferem, ou o caminho foi reescrito ou decodificado | Monte o valor esperado com `PublicHtu.from` a partir dos cabeçalhos da borda confiável; compare o valor esperado registrado com a claim de um proof de teste decodificado |
| `IAT` | Relógio do servidor errado, ou proof mais velho que `maxAge` (muitas vezes uma fila de repetição lenta) | NTP nos servidores; o cliente corrige o próprio relógio pelo `Date` |
| `NONCE` | Nonce exigido e ausente, vencido ou de outro nó com outro segredo | Mesmo segredo de nonce em todos os nós; mande `DPoP-Nonce` nas respostas |
| `JTI` | Um replay de verdade, ou uma camada de repetição fora do Possessio reenviando a mesma requisição | Não reenvie requisições DPoP em proxies ou service meshes; repetições precisam passar de novo pela biblioteca |
| `ATH` | O token em `Authorization` difere daquele para o qual o proof foi feito, ou o app mandou `Bearer` (Kotlin: o `ath` só sai de `Authorization: DPoP`) | Mande `Authorization: DPoP <token>` |
| `JKT_MISMATCH` | Token vinculado a uma chave anterior (o login novo criou chave nova, mas o token antigo continua em uso) | Apague os tokens ao criar uma chave DPoP nova |

## Recusas de vínculo

| Motivo | Causa comum | Correção |
|---|---|---|
| `DOWNGRADE` | Token vinculado ao DPoP enviado como `Bearer` | O cliente precisa usar o esquema `DPoP`; confira as feature flags |
| `MISSING_PROOF` | `cnf.jkt` presente, mas nenhum proof validado foi passado para `check` | Valide o proof antes de chamar `TokenBinding.check` |
| `MISSING_CERTIFICATE` | O token tem `cnf.x5t#S256`, mas a requisição chegou sem certificado repassado | Chame o hostname mTLS; confira se a borda repassa o cabeçalho até este salto |
| `CERTIFICATE_MISMATCH` | Token emitido sob a geração anterior do certificado | Renove o token depois da renovação e de `resetConnections` |

## Sintomas no cliente

| Sintoma | Causa | Correção |
|---|---|---|
| A primeira chamada depois do launch faz duas idas e voltas | O servidor exige nonce; a primeira chamada não tem | Esperado. Os nonces ficam guardados por origem durante a vida do cliente; reaproveite o cliente |
| Chamadas falham depois da renovação do certificado | Conexões no pool ou sessões TLS retomadas ainda usam o certificado antigo | Chame `resetConnections()` (Swift) ou `resetConnections(client)` (OkHttp) |
| Handshake falha em alguns Android com mTLS | O StrongBox recusa assinatura `DIGEST_NONE` durante o TLS | `createMtlsKey(..., preferStrongBox = false)` |
| `KeyLostException` depois de restauração ou atualização do sistema | Entrada do Keystore inutilizável | Apague os tokens e vá para o login; nunca repita em loop |
| `load()` lança erro no iOS depois de restauração | Blob do Secure Enclave de outro aparelho | Igual: trate como chave perdida |
| `secureEnclaveUnavailable` nos testes | O Simulador não tem Secure Enclave | Não passe `requireSecureEnclave: true` no Simulador; teste os caminhos de hardware em aparelhos |
| Redirects param de funcionar | Redirects ficam desligados com DPoP | Chame a URL final direto |

## Colisão de nomes

O Possessio mantém nomes curtos (`DPoP`, `PinSet`, `ServerClock`, `X509`…) e usa o módulo e o pacote como namespace, como recomendam as diretrizes de API de Swift e Kotlin. Nenhum tipo público em Swift se chama `Possessio`, então `Possessio.<Tipo>` sempre resolve para a biblioteca.

| Sintoma | Causa | Correção |
|---|---|---|
| `'X' is ambiguous for type lookup` em Swift | Seu app ou outro módulo tem um tipo com o mesmo nome | Qualifique (`Possessio.PinSet`) ou importe só o que usa (`import struct Possessio.PinSet`, `import enum Possessio.CertificateDateClassifier`) |
| `Possessio.<Tipo>` resolve para o seu código | O target (módulo) do app também se chama `Possessio` | Renomeie o target do app (por exemplo `PossessioDemo`); um módulo com o mesmo nome de uma biblioteca importada não tem como ser desambiguado |
| Colisão com o seu `Possessio`, `PinSet` ou `RetryAfter` em Kotlin | Mesmo nome simples em outro pacote | Importe com alias: `import dev.possessio.okhttp.Possessio as PossessioOkHttp` |
| `Module was compiled with an incompatible version of Kotlin` ou o AGP recusa os metadados | Kotlin/AGP antigos no app | O Possessio publica metadados Kotlin 2.2 (`languageVersion`/`apiVersion` 2.2, stdlib 2.2.0); use Kotlin 2.1+ / AGP 9.x. Não use `-Xskip-metadata-version-check` |
