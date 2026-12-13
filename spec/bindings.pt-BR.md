# React Native, Flutter e Web

[English](bindings.md) · **Português (Brasil)** · [Español](bindings.es.md) · [简体中文](bindings.zh-Hans.md)

> Rascunho 0.1.0 · 2026-11-28. Regras `BK-B1..B29`, ameaças `ST-98..ST-109`, `ST-210..ST-216`. O inglês prevalece.
> Base: as regras de [README.pt-BR.md](README.pt-BR.md) (`BK-K`, `BK-J`, `BK-P`, `BK-C`, `BK-M`), [passkey-and-dbsc.pt-BR.md](passkey-and-dbsc.pt-BR.md) (`BK-W`, `BK-D`), W3C WebCrypto, W3C WebAuthn nível 3, Apple App Attest, Android Key Attestation, rascunho DBSC do WICG.

React Native e Flutter ganham **camadas finas sobre os SDKs nativos** (Swift e Kotlin). A chave é criada, guardada e usada só no código nativo; JavaScript e Dart veem o resultado da requisição, nunca a chave e nunca o proof. A Web ganha **implementação própria em TypeScript** das regras do cliente, porque o navegador não tem SDK nativo para chamar.

## 1. O que cada plataforma garante de verdade

Conferido contra as APIs das plataformas, não presumido. "Nativo" é o SDK Swift ou Kotlin rodando por baixo.

| Função | iOS / Android nativo | React Native | Flutter | Web |
|---|---|---|---|---|
| Chave não exportável em hardware | Sim: Secure Enclave; StrongBox, depois TEE (`KeyProtection`) | **Sim**, a chave nativa; o JS vê só `jkt` e `protection` | **Sim**, igual ao React Native | **Não.** WebCrypto com `extractable: false` impede o JavaScript de ler a chave, mas o navegador a guarda no perfil, em geral em software. Informada como `protection: "browser"`. |
| Certificado de cliente no TLS (mTLS) | Sim (URLSession, OkHttp) | **Só pelo `Possessio.fetch`**, que roda URLSession/OkHttp no nativo. O `fetch` global, `XMLHttpRequest`, `<Image>`, `WebSocket` e WebView **não** apresentam o certificado | **Só pelo `Possessio.fetch`** (canal de plataforma até o cliente nativo). `HttpClient` do `dart:io`, `package:http`, `dio`, `Image.network` e `WebSocket` **não**: `SecurityContext.usePrivateKey` precisa dos bytes da chave privada, que uma chave não exportável nunca entrega | **Não.** Uma página não consegue provisionar certificado de cliente com chave do aparelho, e o navegador escolhe certificados do repositório do sistema por conta própria. A garantia vem do DBSC e do DPoP. |
| Proof DPoP | Sim | Sim, nativo, a cada envio, dentro do `Possessio.fetch` | Sim, igual ao React Native | **Sim**, em TypeScript com WebCrypto, mesmas regras e vetores |
| Atestação | App Attest; Key Attestation | **Sim**, nativa, ligada à chave da sessão (BK-B8) | **Sim**, igual ao React Native | **Não** há atestação de app ou de aparelho no navegador. A atestação do WebAuthn descreve o autenticador, não o aparelho nem a página, e costuma ser `none` em passkeys. |
| Passkey | AuthenticationServices; Credential Manager | **Sim**, chamada nativa, JSON na entrada e na saída | **Sim**, igual ao React Native | **Sim**, WebAuthn (`navigator.credentials`) |
| Sessão do navegador presa ao aparelho | n/a | n/a | n/a | **DBSC**, feito pelo próprio navegador e terminado no servidor (`BK-D`). Só onde o navegador tem DBSC; os demais caem no BK-D40. |

Pisos de plataforma: iOS 16 (o pacote Swift), App Attest iOS 14+, Android minSdk 23 (Key Attestation 24+, StrongBox 28+, passkeys pelo Credential Manager 28+). React Native com a nova arquitetura (camada de interop para o módulo Swift). Flutter 3.24+ só em iOS e Android; Flutter Web e desktop ficam fora (o Flutter Web herdaria a coluna Web). Expo só funciona com development build ou prebuild, nunca no Expo Go.

**Ainda não verificado:** o código nativo da ponte não foi compilado nem rodado em aparelho nesta rodada (sem SDK Android nem Xcode no ambiente de build). App Attest exige time pago do Apple Developer. StrongBox segue sem teste em aparelho físico. Até isso ser checado, as colunas React Native e Flutter são desenho, apoiado nos testes do SDK nativo e nos testes da ponte abaixo, não em execução em aparelho.

## 2. Camadas nativas (React Native e Flutter)

| ID | Regra |
|---|---|
| BK-B1 | Chave privada só existe no código nativo. A API JS/Dart não tem operação que devolva material de chave, assinatura sobre bytes escolhidos por quem chama, nem proof DPoP. |
| BK-B2 | Requisição protegida só passa pelo `fetch` da camada, que roda no SDK nativo (`PossessioClient` no iOS, `Possessio` + OkHttp no Android). Todas as regras `BK-C*` e `BK-M*` valem no nativo: proof novo por envio, nonce por origem, uma repetição, sem redirect, pinning, erros de TLS tipados. |
| BK-B3 | As origens permitidas ficam fixas na configuração nativa do `PossessioBridge` que o app entrega ao módulo na inicialização. A camada recusa requisição para qualquer outra origem com `originNotAllowed` antes de assinar qualquer coisa. JS/Dart não acrescentam origens. |
| BK-B4 | Sem o módulo nativo (Expo Go, link que falhou, plataforma sem suporte), toda chamada falha com `nativeModuleMissing`. A camada nunca cai para a pilha HTTP do framework nem para chave em JS/Dart. |
| BK-B5 | O que volta pela ponte para JS/Dart: status, cabeçalhos e corpo da resposta, `jkt`, `protection`, `x5t#S256`, datas do certificado, o CSR, a evidência de atestação e as respostas do WebAuthn. Nunca os cabeçalhos `DPoP` ou `Authorization` da requisição. |
| BK-B6 | Cabeçalho `DPoP` posto por quem chama é descartado; `Authorization` também, e o token vai no campo `accessToken` para o nativo montar `DPoP <token>` ou `Bearer <token>` (BK-C7) e calcular o `ath`. |
| BK-B7 | Corpos cruzam a ponte em base64, até 8 MiB em cada sentido por padrão. Stream não é suportado, então todo corpo pode ser reenviado e o BK-C6 nunca se aplica. |
| BK-B8 | A atestação fica ligada à sessão: `clientDataHash` = SHA-256 da string ASCII `possessio-attest-v1.<challenge>.<jkt>.<spki>`, onde `challenge` é o desafio do servidor em base64url, `jkt` é o thumbprint da chave DPoP e `spki` é base64url(SHA-256(SPKI)) da chave mTLS instalada, ou `-` quando não há (vetores `attestBinding`). O `attest` usa isso como `clientDataHash` do App Attest no iOS e como desafio da Key Attestation de uma chave nova só para atestar no Android. Quando o `createMtlsKey` é chamado com desafio no Android, a Key Attestation da própria chave nova usa `spki` = `-`, porque a chave ainda não existe; o SPKI dela está na folha da atestação. Chave do Secure Enclave não tem atestação própria, então no iOS o app chama `attest` depois de instalar o certificado. |
| BK-B9 | Passkey: a camada passa as opções WebAuthn do servidor (JSON) à API da plataforma e devolve a resposta da plataforma (JSON). O app precisa publicar os arquivos de associação (`webcredentials` no `apple-app-site-association`, `assetlinks.json`). Passkey nunca é prova de aparelho (BK-W3). |
| BK-B10 | Os erros têm os mesmos códigos em todas as camadas: `nativeModuleMissing`, `notConfigured`, `originNotAllowed`, `invalidUrl`, `noSession`, `keyLost`, `pinning` (com `host`), `deviceClockSuspect`, `network`, `bodyTooLarge`, `attestationUnavailable`, `passkeyCancelled`, `passkeyFailed`, `unsupported`. Nenhum erro carrega token, proof, chave ou corpo. |
| BK-B11 | `startSession` cria uma chave DPoP nova (apagando a anterior, BK-K4) e devolve o `jkt` para o `dpop_jkt` (BK-W1). `endSession` apaga a chave e os nonces. |
| BK-B12 | Matrícula mTLS pela camada: `createMtlsKey` cria a chave no nativo e devolve o CSR (BK-M4) e a atestação; `installCertificate` grava a cadeia emitida e reinicia as conexões (BK-M1). A chave privada nunca sai da Keychain nem do Keystore. |
| BK-B13 | O protocolo da ponte (nomes das operações, campos, códigos de erro) é o mesmo no React Native e no Flutter, e é testado pelos casos de [`contract/bridge-cases.json`](contract/bridge-cases.json) nos dois lados. |

### 2.1 Verificação da atestação no servidor

O verificador é o `go/attest`: App Attest (`apple-appattest`) e Key Attestation (`android-key`), CBOR e DER estritos, cadeia só até as raízes configuradas e na ordem enviada, raízes da Apple e do Google fixadas pelo SHA-256 do DER. O `clientDataHash` de BK-B8 amarra o `jkt` da sessão e o SPKI do mTLS, e o verificador sempre o recalcula. A matrícula (`go/enroll`) o usa por `enroll.PlatformAttestation`, que cumpre `InstalledKeyAttestationVerifier`. Para o Keycloak e os gateways JVM, que o chamam em processo, a biblioteca da integração JVM `possessio-server` traz o mesmo verificador (pacote `dev.possessio.server.attest`). O servidor de passkey no gate verifica WebAuthn, que é outro formato.

| ID | Regra |
|---|---|
| BK-B14 | O desafio de atestação tem 32 bytes aleatórios em base64url, é emitido pelo servidor para uma sessão (`jkt`), vale uma vez e por no máximo 5 minutos (padrão 2). A primeira tentativa de verificação o consome, com sucesso ou não. Desafio desconhecido, vencido, reutilizado ou de outra sessão é recusado antes de ler a evidência. |
| BK-B15 | O servidor nunca recebe o `clientDataHash` do cliente. Ele o recalcula por BK-B8 a partir do desafio que emitiu, do `jkt` da sessão e do SPKI da chave mTLS que conhece (`-` quando não há) (vetores `attestBinding`). |
| BK-B16 | O App Attest (`apple-appattest`) só é aceito se tudo isto valer: o objeto de atestação é CBOR estrito (tamanhos definidos, sem chave repetida em mapa, sem bytes sobrando, no máximo 64 KiB); `fmt` é `apple-appattest`; `x5c` (folha, depois intermediário) chega à Apple App Attestation Root CA fixada e todo certificado está válido na hora da verificação; a extensão `1.2.840.113635.100.8.2` da folha traz o nonce SHA-256(`authData` ‖ `clientDataHash`); `rpIdHash` é SHA-256(`<teamId>.<bundleId>`) da configuração; o contador é 0; `aaguid` é `appattest` seguido de sete bytes zero, ou `appattestdevelop` só com o ambiente de desenvolvimento habilitado na configuração (desligado por padrão); o id da credencial é o SHA-256 da chave pública da folha (ponto X9.62 não comprimido) e é igual ao `keyId` enviado pelo app; a chave COSE do `authData` é a chave da folha; a flag AT (0x40) está ligada; com a flag ED (0x80) ligada, exatamente um mapa CBOR estrito com chaves de texto segue a chave COSE e fecha o `authData` (as versões atuais do iOS incluem um, por exemplo `apple_bundle_version_01`), e sem ED nada segue a chave COSE; as extensões não decidem nada. O recibo volta para quem chamou sem verificação. |
| BK-B17 | A Android Key Attestation (`android-key`) só é aceita se: a cadeia (folha primeiro) confere assinatura por assinatura até uma das raízes configuradas e todo certificado está válido na hora da verificação; a folha traz a extensão `1.3.6.1.4.1.11129.2.1.17`; o `attestationChallenge` dela é igual ao `clientDataHash`; `attestationSecurityLevel` é TrustedEnvironment ou StrongBox, a menos que a atestação por software esteja habilitada na configuração (só emuladores e testes, desligada por padrão). O resultado informa o nível de segurança, a chave pública atestada e, quando houver, `verifiedBootState` e `deviceLocked`. A lista de revogação não é buscada pela biblioteca; quem implanta confere. |
| BK-B18 | Raízes vêm só da configuração. Um certificado raiz dentro da evidência nunca vira âncora de confiança. Em produção, a raiz da Apple e as raízes de atestação em hardware do Google; a cadeia de um emulador termina em outra raiz e é recusada, a menos que essa raiz seja configurada de propósito. A biblioteca traz as raízes oficiais fixadas pelo SHA-256 do DER e se recusa a carregar uma cópia diferente: Apple App Attestation Root CA `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932`; raízes de atestação em hardware do Google `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc` (RSA, serial f92009e853b6b045, 2022–2042) e `6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0` (Key Attestation CA1, EC P-384, 2025–2035). Elas continuam sendo passadas explicitamente na configuração; não há padrão implícito. Mudar a lista é uma mudança revisada da spec e do código. **Pendente:** o pin da Apple App Attestation Root CA ainda não foi confirmado por uma fonte independente (só pela cópia baixada de apple.com/certificateauthority); não trate como verificado até essa conferência ficar registrada. |
| BK-B19 | Uma recusa traz um motivo (`challenge`, `malformed`, `format`, `chain`, `nonce`, `rpId`, `counter`, `environment`, `keyId`, `securityLevel`) e nunca a evidência. A biblioteca nunca transforma uma verificação que falhou em aceite sem atestação; seguir sem atestação é política do servidor. |

## 3. Web (`@possessio/web`)

| ID | Regra |
|---|---|
| BK-B20 | A chave DPoP é ECDSA P-256 do WebCrypto, gerada com `extractable: false` e guardada como `CryptoKey` no IndexedDB. A `protection` dela é `browser`; o SDK nunca a informa como hardware. |
| BK-B21 | Os proofs seguem BK-J e BK-P à risca e são testados contra os mesmos vetores (`thumbprints`, `rfc7638`, `htu`, `htuInvalid`, `ath`, `proof`). O WebCrypto já devolve R ‖ S, então os vetores `der` não se aplicam. |
| BK-B22 | O cliente segue BK-C1 a BK-C7: proof novo por envio, nonce por origem, no máximo uma repetição, `redirect: "manual"` com DPoP, e corpo que não pode ser reenviado (`ReadableStream`) desliga a repetição. API em outra origem precisa liberar no CORS os cabeçalhos de requisição `DPoP` e `Authorization` e expor `DPoP-Nonce`, `WWW-Authenticate` e `Date`; sem isso o navegador os esconde e as regras de nonce e relógio não funcionam. |
| BK-B23 | Não há mTLS na Web. Um `jkt` da Web prende os tokens à sessão do navegador; nunca é registrado como aparelho (BK-S5). O servidor registra a sessão com nível de garantia `browser`. |
| BK-B24 | O DBSC é feito pelo navegador. O SDK não acrescenta nada na página; o lado do servidor é o `possessio-dbsc` e o gate (`BK-D*`). |
| BK-B25 | Uma chave por sessão de login: `startSession` troca a chave, `endSession` apaga. Armazenamento limpo pelo usuário ou pelo navegador (por exemplo, o Safari apagando o armazenamento de script depois de dias sem interação) significa chave perdida e novo login, nunca uma chave nova silenciosa com os tokens antigos. |
| BK-B26 | O cliente recusa origens fora de `allowedOrigins`. No navegador isso protege contra engano e chamada de "confused deputy", não contra script rodando na página (ST-104). |
| BK-B27 | Os auxiliares de passkey convertem o JSON de opções WebAuthn do servidor para os tipos do navegador e a resposta de volta para JSON, usando `parseCreationOptionsFromJSON` e `toJSON` quando o navegador os tem. |
| BK-B28 | Não há atestação na Web: o SDK não expõe chamada de atestação e o servidor não pede uma ao navegador. |
| BK-B29 | Os erros reaproveitam os códigos do BK-B10 que se aplicam (`originNotAllowed`, `invalidUrl`, `noSession`, `keyLost`, `network`, `passkeyCancelled`, `passkeyFailed`, `unsupported`). |

## 4. Ameaças

Mesmo formato de [suite/threat-model.pt-BR.md](suite/threat-model.pt-BR.md). TB1 é a fronteira do cliente.

| ID | TB | STRIDE | Ameaça | Mitigação | Regras | P×I | Risco |
|---|---|---|---|---|---|---|---|
| ST-98 | TB1 | S, E | Um bundle JS/Dart comprometido (atualização over-the-air, pacote malicioso) usa a camada como oráculo de assinatura para outra origem | Origens fixas no nativo; nenhuma chamada de assinatura crua ou de exportar proof; o proof nasce dentro do envio nativo | BK-B1, BK-B3 | 3×4 | Alto |
| ST-99 | TB1 | S, E | O app manda uma chamada protegida pela pilha do framework (`fetch`, `dio`, `Image`) e a requisição sai sem mTLS nem DPoP | O servidor recusa (BK-S1); a camada não tem fallback para bearer em origem protegida; a documentação lista as pilhas que não servem | BK-B2, BK-S1 | 4×2 | Médio |
| ST-100 | TB1 | I | Tokens ou proofs vazam por ferramentas de depuração de JS/Dart (inspetor de rede, logs, relatórios de crash) | O proof nunca cruza a ponte; cabeçalhos da requisição não voltam; erros não carregam segredo | BK-B5, BK-B10 | 3×3 | Médio |
| ST-101 | TB1 | S | Evidência de atestação é gerada para outra chave que não a da sessão e reaproveitada com uma chave roubada | O `clientDataHash` amarra desafio, `jkt` e SPKI do mTLS; o servidor recalcula | BK-B8 | 2×4 | Médio |
| ST-102 | TB1 | E | A camada cai em silêncio para uma chave JS/Dart ou para a pilha HTTP do framework quando falta o módulo nativo | Toda chamada falha com `nativeModuleMissing`; não há implementação de chave em JS/Dart nos pacotes | BK-B4 | 2×4 | Médio |
| ST-103 | TB1 | T | Alguém acrescenta código que exporta a chave para alimentar o `SecurityContext` do `dart:io` ou uma biblioteca TLS em JS, "para o mTLS funcionar" | Não há API de exportação; chave em hardware não exporta de qualquer jeito; uma mudança assim quebra o BK-B1 e é recusada na revisão | BK-B1 | 2×4 | Médio |
| ST-104 | TB1 | S, E | Web: script injetado na página (XSS, script de terceiro comprometido) usa a chave não exportável enquanto a página está aberta | CSP e Trusted Types; token de vida curta; step-up em operação sensível (BK-W4); residual: chave não exportável impede cópia, não uso no lugar | BK-B20, BK-B26 | 3×4 | Alto |
| ST-105 | TB1 | S | Web: malware copia o perfil do navegador, e com ele a chave WebCrypto, para outro computador | `jkt` da Web nunca é aparelho (BK-B23); o DBSC mantém a sessão do cookie presa onde o navegador usa TPM; nível de garantia `browser` | BK-B23, BK-D9 | 2×4 | Médio |
| ST-106 | TB1 | E | Web: um navegador sem DBSC é usado para manter viva uma sessão de cookie roubada | Detecção por comportamento e `unsupported_browser` em `enforce` | BK-D40 | 3×3 | Médio |
| ST-107 | TB1 | T, I | Em aparelho com root ou jailbreak, instrumentação (Frida e afins) intercepta a ponte para ler tokens ou disparar requisições | Mesmo risco residual do SDK nativo: a chave fica no hardware, a atestação sinaliza o aparelho, os tokens são curtos | BK-B8, BK-K2 | 2×3 | Médio |
| ST-108 | TB1 | D | Web: o navegador limpa o IndexedDB e o app cria em silêncio uma chave nova com os tokens antigos | Chave perdida significa novo login; tokens presos ao `jkt` antigo falham fechado | BK-B25 | 3×2 | Médio |
| ST-109 | TB1 | I | Um corpo de resposta grande copiado pela ponte esgota a memória em aparelho de entrada | Limite padrão de 8 MiB em cada sentido, erro `bodyTooLarge` | BK-B7 | 2×2 | Baixo |
| ST-210 | TB7 | S | Um objeto de atestação capturado numa sessão é reapresentado em outra, ou duas vezes | Desafio de uso único amarrado à sessão; `clientDataHash` recalculado pelo servidor com o `jkt` e o SPKI da sessão | BK-B14, BK-B15 | 3×4 | Alto |
| ST-211 | TB7 | S | Evidência gerada por outro app (outro time ou bundle id) é apresentada como nossa | `rpIdHash` comparado com o id do app configurado | BK-B16 | 2×4 | Médio |
| ST-212 | TB7 | E | Um objeto App Attest do ambiente de desenvolvimento é aceito em produção | `appattestdevelop` recusado sem habilitação na configuração, desligada por padrão | BK-B16 | 3×3 | Médio |
| ST-213 | TB7 | S | Uma cadeia forjada terminando numa raiz feita em casa, ou uma raiz colocada dentro do `x5c`, passa na verificação | Raízes fixadas na configuração; raízes da evidência ignoradas | BK-B18 | 2×5 | Alto |
| ST-214 | TB7 | D, T | CBOR ou DER montado esgota o parser ou é lido de forma diferente por dois parsers | Decodificador estrito: tamanhos definidos, sem chave repetida, sem bytes sobrando, limites de tamanho e profundidade | BK-B16 | 2×3 | Médio |
| ST-215 | TB7 | S | Uma Key Attestation de emulador ou só de software é aceita como hardware | Nível de segurança conferido; software só por configuração; raízes de emulador não são as do Google | BK-B17, BK-B18 | 3×4 | Alto |
| ST-216 | TB7 | S | A chave de atestação vazada de um modelo de aparelho (revogada pelo Google) continua assinando cadeias com cara de válidas | Quem implanta confere a lista de revogação do Google; a biblioteca documenta que não confere | BK-B17 | 2×4 | Médio (residual) |

## 5. Testes

- React Native e Flutter: os núcleos nativos da ponte (`kotlin/bridge`, `swift/Sources/PossessioBridge`) são testados contra `spec/vectors` (thumbprint, `htu`, `htuInvalid`, `ath`, `attestBinding`), e os proofs do núcleo Kotlin passam pelo validador da integração JVM. As camadas JS e Dart são testadas contra `contract/bridge-cases.json`, gerado por `bun tools/contract/bridge.ts`.
- Web: `web/` é testado direto contra `spec/vectors` (`bun test`), e `bun run test:browser` confere num Chromium de verdade que a chave do IndexedDB sobrevive a um recarregamento, não pode ser exportada e assina proofs que verificam.
- Atestação no servidor: o `go/attest` e a biblioteca da integração JVM são testados contra `spec/vectors/attestation.json`, gerado por `bun tools/vectors/generate.ts` com OpenSSL: uma cadeia App Attest sintética e uma cadeia Key Attestation sintética sob raízes de teste, que os testes injetam no lugar das raízes da Apple e do Google, mais um caso negativo por checagem. Os objetos reais de aparelho e de emulador são conferidos localmente e nunca entram no repositório.

## 6. Critérios de aceite

1. Nenhuma API pública de JS, Dart ou Web devolve chave privada, assinatura crua ou proof DPoP (BK-B1).
2. Requisição da camada para origem não configurada no nativo é recusada antes de assinar (BK-B3).
3. Sem o módulo nativo, toda chamada falha e nenhuma requisição sai (BK-B4).
4. O proof feito pela ponte valida no validador da integração JVM, com o `jkt` dos vetores (BK-B2).
5. O `clientDataHash` bate com os vetores `attestBinding` em todas as plataformas (BK-B8).
6. O SDK Web passa nos vetores `thumbprints`, `rfc7638`, `htu`, `htuInvalid` e `ath`, e a chave dele não pode ser exportada (BK-B20, BK-B21).
7. Com DPoP ligado, o cliente Web nunca segue redirect e repete no máximo uma vez (BK-B22).
8. O servidor recusa evidência de atestação cujo desafio seja desconhecido, vencido, reutilizado ou de outra sessão, e recalcula o `clientDataHash` ele mesmo (BK-B14, BK-B15).
9. Todo caso negativo de `attestation.json` é recusado com o motivo esperado, e os casos válidos de App Attest e de Key Attestation só passam com as raízes configuradas (BK-B16 a BK-B19).
