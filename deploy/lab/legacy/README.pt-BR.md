# Laboratório de aplicações legadas

[English](README.md) · **Português (Brasil)**

Duas aplicações que não sabem nada de prova de posse, um provedor de identidade de verdade, o serviço de matrícula e o gate, numa máquina só. As aplicações rodam das imagens dos próprios projetos, sem alteração de código. O laboratório responde a uma pergunta com uma execução que qualquer pessoa repete: dá para fazer a transição de token ao portador para token vinculado na frente de aplicações assim, e o que consegue um atacante que roubou um token ou um cookie de sessão?

```sh
deploy/lab/legacy/run.sh
```

O script compila os três binários, cria uma PKI descartável e a configuração do gate em `state/`, sobe tudo, roda o cliente, grava `results/<hora UTC>.json` e derruba o laboratório. Sai com erro se alguma verificação falhar. `KEEP=1` deixa de pé; sem isso, as chaves descartáveis em `state/` são apagadas na saída.

Precisa, na máquina: Go 1.27.5 ou mais novo, Docker com o plugin Compose, `curl`, `git`, e as portas 8443, 8444, 9443, 9444 e 8180 livres em `127.0.0.1`.

## O que roda

| Peça | Imagem ou binário | Papel |
|---|---|---|
| Keycloak | `quay.io/keycloak/keycloak` | Provedor de identidade. Emite access token vinculado por DPoP (`cnf.jkt`) quando o cliente manda a prova, e token ao portador comum quando não manda |
| `possessio-enroll` | `go/cmd/possessio-enroll` | Matricula aparelhos: desafio, CSR, certificado de uma CA de laboratório, cadastro em PostgreSQL |
| Envoy + `possessio-gate` | `go/cmd/possessio-gate` | A borda. TLS com o certificado do aparelho opcional no handshake; toda requisição passa pelo gate |
| DVWA + MariaDB | `ghcr.io/digininja/dvwa` | Aplicação legada 1: PHP, login próprio por formulário, cookie de sessão e tokens anti-CSRF. Rota `/dvwa/**` em `enforce`, exigindo prova, aparelho cadastrado e certificado |
| Gitea | `gitea/gitea` | Aplicação legada 2: confia num cabeçalho de usuário escrito pelo proxy reverso, como tantas aplicações internas. Rota `/gitea/**` em `monitor` com dono e prazo: o caso da migração |
| `possessio-legacylab` | `go/cmd/possessio-legacylab` | O cliente: o aplicativo legítimo e depois o atacante |

As aplicações ficam numa rede interna do Docker, sem porta publicada própria. Dois listeners do laboratório chegam a elas: a borda (`:8443`, todo pedido vai ao gate) e a linha de base da matriz (`:8444`, o mesmo Envoy sem gate, que existe para a matriz ter a coluna do "antes"). O listener de linha de base e o sidecar do operador (`:9444`) só existem para o laboratório e ficam presos a `127.0.0.1`. Elas nunca recebem o access token nem a prova; o Envoy tira os dois depois da decisão do gate.

## O que o cliente verifica

Matrícula: token ao portador sem prova não consegue nada; token com prova e CSR recebe um certificado; um segundo aparelho para o mesmo usuário é recusado sem o passo a mais.

DVWA, como aplicativo legítimo: página de instalação, um formulário POST com o token anti-CSRF da própria aplicação, o login da própria aplicação, uma página autenticada.

DVWA, como atacante com o cookie de sessão da aplicação. Cada ataque tem tudo o que o aplicativo legítimo tem, menos um fator, e a verificação exige o motivo que o próprio gate gravou no log de decisão. Uma recusa por outro motivo reprova a verificação.

| Verificação | O que falta | Motivo exigido |
|---|---|---|
| A1 | tudo, menos o cookie | `proof.MISSING` |
| A2 | a prova (token como `Bearer`, com o certificado) | `proof.MISSING` |
| A3 | a chave certa (prova assinada por outra chave, com o certificado) | `binding.JKT_MISMATCH` |
| A4 | o ineditismo (prova capturada e reapresentada, com o certificado) | `proof.JTI` |
| A5 | o certificado do aparelho | `cert.MISSING` |
| A6 | o certificado certo (o de outro aparelho cadastrado) | `device.CERTIFICATE_MISMATCH` |

Gitea: a aplicação enxerga o usuário que o gate verificou; uma escrita pela API dela funciona; um cabeçalho de identidade forjado pelo cliente nunca chega a ela. Um usuário sem aparelho ainda entra com token ao portador, porque a rota está em `monitor`; um usuário que já tem aparelho não entra (`proof.MISSING`). O cliente então matricula o segundo usuário e mede por quanto tempo o token ao portador dele continua valendo.

Revogação: o operador revoga um aparelho e o cliente mede por quanto tempo a borda ainda o aceita (depois, `device.REVOKED`).

As duas janelas medidas têm limite: a validade do cache do cadastro no gate (30 s, `-registry-ttl`) mais 5 s. Acima disso a verificação falha.

O motivo do gate é achado pela ordem: o cliente é o único cliente da borda e manda um pedido por vez, então a linha de decisão que aparece depois de um pedido é a dele.

## Matriz de migração

As mesmas duas aplicações também são roteadas sob `/off/`, `/monitor/` e `/enforce/`, cada prefixo com a rota naquele modo, e num segundo listener (`:8444`) sem gate nenhum, que é a linha de base. A borda do laboratório tem o mesmo teto de corpo do modelo de produção (`deploy/envoy/envoy.yaml`): um pedido com `content-length` acima de 64 KiB recebe 413 do Envoy antes do gate.

Quinze funções das duas aplicações (páginas, login, formulários, um arquivo estático, chamadas de API, um download, e corpos de 100 KiB enviados com `content-length` e sem ele) são exercitadas por cinco clientes. Três são clientes de migração, nos quatro braços: `legacy` (token ao portador, usuário sem aparelho), `conforming` (token vinculado à chave do aparelho, prova, certificado do aparelho) e `enrolled-bearer` (token ao portador de um usuário que tem aparelho). Dois são atacantes, só atrás da borda: `no-token` (sem credencial nenhuma) e `unenrolled-bound` (token vinculado e prova de uma chave que não é de aparelho nenhum, sem certificado). São 270 células. Cada célula grava o status, quem respondeu (o teto de corpo da borda, o gate ou a aplicação) e a decisão e o motivo do gate; `possessio-legacylab table -in results/<hora>.json` imprime todas.

O que as execuções gravadas mostram, nas verificações X1 a X11 e K1 a K4:

- Sem a borda toda função funciona para todo cliente de migração.
- Corpo com `content-length` acima de 64 KiB é recusado pela borda para todo cliente em todo modo, inclusive o conforme. Uma aplicação que recebe uploads maiores que isso não funciona atrás desta borda como está configurada; o operador precisa subir o teto naquela rota e aceitar que o gate não vai inspecionar o corpo.
- O cliente conforme funciona em todas as outras funções em `off`, `monitor` e `enforce`, inclusive com um corpo de 100 KiB sem `content-length`.
- O cliente legado funciona em `off` e `monitor`, menos quando um corpo acima de 64 KiB chega ao gate em parte: esse pedido é recusado com 413 (`request.BODY_NOT_INSPECTED`), e o download que depende dele não acha o arquivo (404). Em `enforce` ele é recusado em toda função.
- O token ao portador de um usuário que tem aparelho é recusado em toda função nos três modos.
- Pedido sem credencial é recusado em toda função em `enforce`. Em `off` e `monitor` ele chega à aplicação, que é o que esses modos significam: o DVWA atende com o login dele, e o Gitea, que recebe o usuário da borda, responde 401 porque nenhuma identidade chega a ele.
- Token vinculado a uma chave que não é de aparelho nenhum é recusado na rota que exige aparelho, em todo modo, e funciona na rota que só exige token vinculado.
- K1 e K2: o cookie de sessão da própria aplicação, sem token, é recusado em `enforce` e é atendido em `monitor`. O modo relaxado não protege a sessão da própria aplicação.
- K3: um token ao portador válido no cabeçalho com um segundo token num campo do formulário é recusado (`token.QUERY`).
- K4: o mesmo corpo de 100 KiB sem `content-length`, enviado 40 vezes em `off` e `monitor` com token ao portador, é recusado todas as vezes.

Esta matriz achou dois defeitos, já corrigidos. A primeira execução achou o cliente conforme recusado com 413 nos corpos grandes em `off` e `monitor`, embora o mesmo pedido passe em `enforce` (`TestRelaxedUninspectedBodyOnlyBlocksRequestsRelaxedByMode`). A K4 achou que o Envoy às vezes entrega ao gate o corpo cortado em 64 KiB sem o cabeçalho que avisa que ele é parcial: 9 de 40 e 4 de 40 desses pedidos passaram como inspecionados em duas execuções antes da correção, e uma execução de diagnóstico viu 4 de 40 chegarem com exatos 65.536 bytes e sem o aviso. O adaptador não conta mais um corpo de 64 KiB ou mais como visto, diga a borda o que disser (`TestBodyAtTheInspectionLimitIsNotWhole`); depois da correção, 0 de 40 em duas execuções.

Uma versão anterior da matriz contava o 401 da aplicação como recusa do gate sempre que o gate tinha gravado um motivo para o pedido. A célula agora só é recusa do gate quando a decisão gravada por ele é `deny`.

## Limites

- Sem aparelho físico: a matrícula roda sem atestação (`POSSESSIO_ENROLL_ALLOW_UNATTESTED`) e o primeiro aparelho não exige o passo a mais. As duas opções são recusadas pelo `possessio-enroll` fora do modo de laboratório. Um passo a mais bem-sucedido não é exercitado aqui.
- A borda não enxerga a sessão da própria aplicação. A verificação L1 registra isso: um usuário conforme (aparelho cadastrado, token dele, certificado dele) que apresenta o cookie de sessão do DVWA de outro usuário é atendido pelo DVWA como esse outro. A posse prende o token e o aparelho; não prende um cookie que a aplicação emitiu por conta própria.
- A matriz cobre duas aplicações e quinze funções escolhidas à mão. Não é uma amostra de aplicações legadas, e uma função que não está nela não foi experimentada.
- O teto de corpo é o do modelo de produção, mas o resto da borda do laboratório não é: veja o próximo item. WebSocket, gRPC e pedidos em fluxo não são exercitados.
- A configuração do Envoy foi escrita para o laboratório e é menor que `deploy/envoy/envoy.yaml`: sem WAF, sem limites de taxa, só HTTP/1.1 para o cliente, sem mTLS até o gate e até os backends.
- O gate só entrega cabeçalhos simples de identidade a um backend quando o operador declara que o salto até ele tem autenticação mútua. No laboratório esse salto é uma rede privada do Docker, sem mTLS; a declaração no `possessio-gate.json` gerado existe para o laboratório rodar, e não é verdade no laboratório.
- As duas janelas medidas são a validade do cache do cadastro no gate vista de fora, com um gate só. Não são uma distribuição e não dizem nada sobre vários gates.
- O cliente é um programa Go, não um telefone, e o caminho do navegador não é exercitado aqui.
- Senhas fixas e CA local. Portas presas a `127.0.0.1`. Nunca um desenho de produção.

## Execuções gravadas

Cada arquivo de resultado traz o commit em que rodou, se a árvore estava limpa, as versões de Go, Docker e Compose e as imagens. O log de decisão do gate daquela execução fica ao lado (`<hora>.gate.jsonl`).

`results/` guarda seis execuções de 2026-12-09, árvore limpa, no commit do ramo gravado em cada arquivo (Apple silicon, VM Colima com 4 CPUs e 6 GiB, Keycloak 26.4.7, Gitea 1.24.7, imagens fixadas por digest no `compose.yaml`). As duas mais recentes (`20261209T085809Z`, `20261209T090821Z`) são a matriz atual: as 43 verificações passaram nas duas. Um aparelho revogado continuou sendo aceito por 29,98 s e 30,15 s. O token ao portador de um usuário que acabou de matricular um aparelho continuou valendo por 27,66 s e 28,36 s; o teto são os 30 s que o gate guarda uma resposta do cadastro mais o passo da sondagem, e o quanto uma execução chega perto dele depende da idade da resposta em cache na hora da matrícula. O cliente manda um pedido com esse token logo antes da matrícula, mas o cache não se renova num acerto, e nessas duas execuções a entrada tinha sido criada uns 2 s antes pela K4; a execução descrita abaixo, em que ela era mais nova, registrou 30,16 s. Nenhum dos números é um pior caso medido; o teto é. As duas execuções anteriores (`20261209T063521Z`, `20261209T063651Z`) são a primeira matriz, com 33 verificações, sem o teto de corpo e sem as linhas de atacante; os 20,04 s e 21,51 s delas para a mesma janela não eram o pior caso, porque a resposta em cache já era antiga quando o aparelho foi matriculado.

Duas execuções do meio ficam guardadas porque são evidência, não porque passaram. A `20261209T083752Z` (39 de 41 verificações) é a primeira execução da matriz de 270 células; as duas falhas eram defeitos do cliente do laboratório, corrigidos no commit seguinte (um 401 da aplicação contado como recusa do gate, e um motivo esperado errado na K3). A `20261209T084224Z` (41 de 42, commit `3a838f32`, antes da correção do adaptador) é a única observação guardada do defeito do corpo cortado: a X4 falhou porque um corpo JSON de 100 KiB sem `content-length`, enviado em `off` com token ao portador, foi encaminhado e a aplicação respondeu 201. As taxas citadas acima (9 de 40, 4 de 40) e a execução de diagnóstico que viu corpos de exatos 65.536 bytes sem o aviso de corpo parcial não ficaram guardadas em arquivo; são o registro dos autores sobre execuções feitas enquanto o defeito era procurado, e o leitor só consegue conferir a falha da X4 neste arquivo e o 0 de 40 nas duas seguintes. Por que o Envoy omite o aviso não está estabelecido.

Com Colima, rode de um caminho que a VM monta (por padrão, a pasta do usuário); um repositório em volume externo não aparece para os contêineres. Ao rodar de uma cópia sem o `.git`, defina `POSSESSIO_LAB_COMMIT` e `POSSESSIO_LAB_DIRTY` para o resultado registrar de onde a cópia veio.
