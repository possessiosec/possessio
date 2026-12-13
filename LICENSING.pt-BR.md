# Licenças

[English](LICENSING.md) · **Português (Brasil)**

O Possessio é código aberto sob duas licenças, escolhidas pelo caminho do arquivo. Decisão: [S-0049](spec/suite/adr/S-0049-agpl-and-activation.pt-BR.md).

| Caminho | Licença | Por quê |
|---|---|---|
| `swift/`, `Package.swift`, `kotlin/`, `web/`, `bindings/` (SDKs de iOS, Android, navegador, React Native e Flutter) | [Apache-2.0](LICENSES/Apache-2.0.txt) | Vão dentro do seu app. A Apache-2.0 deixa usar num app de código fechado e nas lojas. |
| Arquivos de build Gradle da raiz (`build.gradle.kts`, `settings.gradle.kts`, `gradle.properties`, `gradle/`, `gradlew*`) | [Apache-2.0](LICENSES/Apache-2.0.txt) | Montam os SDKs de Android e JVM. |
| Todo o resto: o gate, `go/`, a integração JVM (`java/`), `deploy/`, `tools/`, `spec/`, `formal/`, a documentação | [AGPL-3.0-only](LICENSES/AGPL-3.0-only.txt) (também no [`LICENSE`](LICENSE)) | Código de servidor. Quem modifica e roda como serviço de rede devolve a mudança para todos. |

Cada arquivo-fonte tem o cabeçalho `SPDX-License-Identifier`, que vale acima desta tabela. O portão de CI (`tools/ci/policy.ts`) barra o arquivo cujo cabeçalho não bate com o caminho.

## O que a AGPL-3.0 pede

- Rodar o gate e os componentes de servidor **sem modificar** não custa nada e só pede manter os avisos.
- Se você **modificar** um componente AGPL e deixar usuários interagirem com ele pela rede (o gate na frente da sua API faz isso), a seção 13 pede que você ofereça a esses usuários o código da sua versão modificada. Arquivos de configuração, políticas e o seu backend que fala com o gate por HTTP não são modificações do gate.
- As bibliotecas JVM (`possessio-server`, `possessio-keycloak`, `possessio-context`, o verificador de passkey) também são AGPL-3.0-only. Ligá-las dentro do seu servidor forma uma obra combinada; leia a seção 13 com o seu jurídico antes, ou ponha o gate na frente.

## A licença nunca desliga a proteção

O serviço pago (feed de inteligência e regras, atualizações assinadas, console gerenciada, SLA) é ativado por um token de licença assinado que o gate confere offline. Se o token vencer ou um limite estourar, o gate continua protegendo como antes; só avisa e deixa de receber o feed e as atualizações pagas. Veja [spec/suite/licensing.pt-BR.md](spec/suite/licensing.pt-BR.md).

## Marca

Nenhuma das licenças cobre o nome nem o logotipo "Possessio". Veja o [NOTICE](NOTICE).
