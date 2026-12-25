# Guarda de saída, conteúdo por conta (`BK-QC`)

[English](output-content.md) · **Português (Brasil)**

> Rascunho 0.2.0 · 2026-12-23 · decisão [S-0038](adr/S-0038-output-content.pt-BR.md) (**aceita**). Opcional na instalação, desligada por padrão; ligada, observa e não bloqueia nada até ser promovida (§10). Implementação em `go/egress` e `go/cmd/possessio-egress`.
>
> **Uma guarda de saída, duas metades.** [output-ceilings.pt-BR.md](output-ceilings.pt-BR.md) (S-0034, aceita) é a metade de volume: quanto cada rota e cada aparelho recebe (`BK-Q`). Esta spec é a metade de conteúdo: de quem é o dado numa resposta (`BK-QC`). As duas dividem o sujeito (BK-Q34: aparelho validado, depois sessão vinculada; esta metade nunca usa o endereço do cliente, porque conteúdo precisa de uma conta), os modos `monitor` e `enforce` e a trilha de eventos (S-0019). O vínculo de sessão do BK-QC12 é a "sessão vinculada" do BK-Q34. O `possessio-egress` é o processo no caminho da resposta; a medida A do BK-Q30 (bytes de uma resposta) também fica nele e é o próximo passo depois desta metade (§8). Método adaptado do teste metamórfico de autorização (não-interferência entre contas, necessidade de credencial, solidez de um lado só); aqui ele roda no tráfego real em vez de em execuções de teste pareadas.

## 1. Por quê

Todo o resto da suíte olha o que **entra**. Um atacante que já tem uma sessão válida, ou um agente de IA usando uma sessão roubada, não precisa mandar nada que um contrato ou uma assinatura recuse: ele pede `GET /accounts/1001`, depois `1002`, depois `1003`. O backend legado tem a checagem de autorização quebrada (IDOR, autorização ausente), então toda resposta é um `200` bem formado. O estrago está na **resposta**: o dado de outro cliente sai do servidor.

O `possessio-egress` confere a resposta contra a identidade que o gate já verificou. Ele não conhece a política de acesso da aplicação e nunca tenta aprendê-la. Confere relações que **toda política correta** satisfaz, seja ela qual for:

| Relação | Vale quando | O que uma violação quer dizer |
|---|---|---|
| `cross_account` | A resposta para a conta A não traz marcador de outra conta | O backend entregou para A o registro de outra conta |
| `credential_necessity` | A resposta a um pedido sem identidade não traz marcador de conta | Dado de conta sai sem login |
| `owner_field` | Numa resposta JSON, o campo de dono declarado é A (ou um apelido de A) | O registro é de outra pessoa |

Um marcador é um **canário**: um valor aleatório que o operador planta no registro de uma conta (um campo de contato a mais, uma coluna oculta, uma linha isca) e cadastra como daquela conta. Só a Possessio e o operador o conhecem. O backend o serve como dado comum.

**A solidez é de um lado só, por construção.** Um canário de B numa resposta para A prova que o dado de B chegou a A, sem falso positivo desde que o canário seja único e esteja cadastrado para o dono certo (o carregador recusa valor repetido ou curto, BK-QC21). Uma resposta que passa não prova nada: só quer dizer que nenhum marcador plantado apareceu. Não existe veredito de "seguro".

## 2. Quem faz o quê

| Camada | Decide sobre | Vê |
|---|---|---|
| `possessio-waf` | Assinaturas de ataque no pedido | Pedido |
| Gate e guard | Identidade, posse, contrato do pedido | Pedido |
| **`possessio-egress`** | **De quem é o dado na resposta** | **Resposta, mais a identidade verificada do pedido** |
| Backend | Autorização e regras de negócio | Pedido |

O `possessio-egress` nunca muda um pedido além de tirar o `accept-encoding` nas rotas cobertas com alguma relação em `enforce` (BK-QC14) e nunca edita o corpo de uma resposta: deixa passar ou troca por uma recusa.

## 3. Posição e identidade (`BK-QC1x`)

```mermaid
flowchart LR
    c["Cliente"] --> e["Envoy"]
    e -- "ext_proc" --> w["possessio-waf"]
    e -- "ext_authz" --> g["gate + guard<br/>assina possessio-context"]
    e -- "ext_proc: cabeçalhos do pedido,<br/>cabeçalhos + corpo da resposta" --> o["possessio-egress"]
    e --> b[("Backend legado")]
    o -. "eventos, sem valores" .-> t["telemetria"]
```

| ID | Regra |
|---|---|
| BK-QC10 | O `possessio-egress` é um processo separado, um servidor `ext_proc` do Envoy cujo filtro vem **depois** do `ext_authz`, para que a fase de pedido veja os cabeçalhos que o gate acrescentou. |
| BK-QC11 | A identidade vem da asserção `possessio-context` assinada pelo gate (sujeito `sub`, aparelho `device_id`), verificada com o JWKS do gate, emissor, audiência, vida e um cache de repetição próprio (o verificador de `go/pcontext`). Cabeçalhos `x-possessio-*` em texto nunca valem; um pedido cujo contexto não verifica fica sem identidade. |
| BK-QC12 | Em aplicação web legada com login próprio (sem token, sem contexto), a identidade pode vir de um **vínculo de sessão**: o operador declara a rota de login, o campo do formulário com o nome do usuário, o nome do cookie de sessão e o redirecionamento que quer dizer sucesso. Quando um pedido de login recebe essa resposta de sucesso, o `possessio-egress` liga o cookie de sessão (guardado só como HMAC, com uma chave por aplicação) ao nome do usuário, por no máximo a vida de sessão configurada (padrão 8 h, teto 24 h). Login que falha não liga nada; um novo login bem-sucedido troca o vínculo. Havendo os dois, o contexto vale sobre o vínculo de sessão. |
| BK-QC13 | O filtro fica `disabled` na cadeia de filtros e é ligado no host virtual de cada aplicação coberta, então as outras nem chamam o serviço. Numa aplicação coberta o Envoy manda os cabeçalhos do pedido e da resposta (`SEND`). O `possessio-egress` pede, com `mode_override` (`allowed_override_modes` limitado aos três), o corpo do pedido só na rota de login (`BUFFERED_PARTIAL`); o corpo da resposta enquanto passa (`STREAMED`) nas rotas cobertas cujas relações só observam; e o corpo da resposta retido (`BUFFERED_PARTIAL`) nas rotas cobertas com alguma relação em `enforce`. As outras rotas pagam só as idas e voltas de cabeçalho. |
| BK-QC14 | Nas rotas cobertas com alguma relação em `enforce` o `possessio-egress` tira o `accept-encoding` do pedido (a única mutação permitida: `mutation_rules` com `allow_expression: "^accept-encoding$"`, `disallow_system: true`), para que o backend responda sem compressão. Uma resposta coberta que ainda venha codificada (`content-encoding` diferente de `identity`) é **ininspecionável**: recusada em `enforce`, deixada passar e contada em `monitor`. Em observação o pedido segue como veio, porque a borda não tem compressão própria e o cliente receberia outra resposta. O serviço lê uma **cópia** descomprimida da resposta `gzip` ou `deflate` (biblioteca padrão; `br` não é lido, não há biblioteca de brotli no módulo): no máximo 1 MiB de saída (nunca acima do `max_body`) e no máximo 100 bytes de saída por byte de entrada. Passou de qualquer teto, ou o stream não decodifica até o fim, a resposta é ininspecionável. A cópia sai do orçamento comum de 32 MiB; com ele esgotado a resposta é pulada, não recusada. A resposta do cliente nunca é tocada, e a resposta comprimida legível conta para as 1.000 do `promote`. `enforce` nunca descomprime. |
| BK-QC15 | O corpo da resposta nas rotas cobertas é inspecionado até 1 MiB (aceita de 64 KiB a 16 MiB). Em `enforce` a borda retém a resposta, então o limite é o buffer da borda (64 KiB na instalação); maior que isso é ininspecionável (BK-QC14) e recusado. **A observação nunca recusa**: stream que ele não consegue ler, resposta acima do limite ou quarentena antiga passam e são contados, e o filtro daquela aplicação tem `failure_mode_allow: true`. Com alguma relação em `enforce` a aplicação falha fechada: `failure_mode_allow: false`, resposta 503 sem o serviço. |
| BK-QC16 | Todo achado diz como o usuário era conhecido: `verified` (contexto assinado ou sessão vinculada), `unverified` (um cookie de sessão ou um contexto que a guarda não conseguiu confirmar) ou `none`. Usuário `unverified` nunca aparece como anônimo, e a contagem de respostas para não verificados é mostrada antes de uma promoção, porque o `enforce` recusa dado de conta nelas. |
| BK-QC17 | O `serve -dir` lê uma pasta por aplicação, `<dir>/<app>/{egress.json,owners.json,mode.json}`, e a escolhe pelo host do pedido. O `prepare` preenche o emissor, a audiência e a origem que o gate assina, para ninguém digitá-los. Os arquivos são relidos a cada 10 s; um inválido mantém o que está em vigor e gera alarme; na partida, aplicação em `enforce` que não carrega é erro, não passagem livre. |
| BK-QC18 | Em observação cada pedaço da resposta é liberado primeiro e lido depois. A memória das respostas em leitura tem teto de 32 MiB no processo; acima dele a resposta passa sem leitura e é contada como `skipped`. A aplicação cujas relações só observam (`open`) liga um segundo filtro, `possessio.egress_observe`, com `observability_mode: true` e `failure_mode_allow: true`: o Envoy manda uma cópia do pedido e da resposta (`STREAMED`, o único modo de corpo que ele aceita ali, então também o corpo de todo pedido) sem esperar o serviço e ignora o que ele responder, e um serviço travado não acrescenta atraso (`message_timeout` não vale; `deferred_close_timeout: 5s` limita o stream lateral). Cada filtro manda o próprio modo como metadado inicial do gRPC, `x-possessio-egress-mode: observe` (`possessio.egress_observe`) ou `enforce` (`possessio.egress`), e só esse metadado diz ao serviço o modo do stream: o rótulo do achado e se pode recusar. Se o `observability_mode` do `ProcessingRequest` divergir, o serviço gera alarme e vale o metadado. Sem metadado válido (ausente, repetido ou com valor desconhecido) decide o `observability_mode`, com alarme: `false` (stream síncrono, que só existe em rota em `enforce`) é recusado com 503, falha fechada; `true` é lido como observação. Num stream de observação o serviço nunca recusa, nunca retém e nunca rotula `blocked`, guarda só o formulário de login (até 64 KiB, do mesmo orçamento) e a resposta coberta, e registra tudo nele como observação, até rota já promovida com a borda ainda não recriada. A aplicação com alguma relação em `enforce` (`closed`) fica no `possessio.egress` síncrono: `message_timeout: 0.5s`, `failure_mode_allow: false`, 503 sem o serviço. |
| BK-QC19 | Os vínculos de sessão sobrevivem a um reinício. A cada 10 s, quando mudaram, e quando o serviço recebe ordem de parar, os vínculos de cada aplicação vão para um arquivo (0600, trocado inteiro): o HMAC do cookie, o usuário e o prazo do login, cifrados com AES-256-GCM por uma chave derivada para cada aplicação. O AAD leva o formato, a aplicação e o SHA-256 do certificado da CA interna, que nomeia a instalação: arquivo e chave copiados para outra instalação não abrem lá. A chave (`state.key`, 32 bytes aleatórios, 0600 do usuário do contêiner; o serviço recusa chave que outro lê) fica com a configuração, não com os dados, e também deixa estáveis os pseudônimos dos achados. Reiniciar nunca prolonga um login; um `lifetime` menor vale para os já guardados; os vencidos saem do disco na gravação seguinte, e o arquivo some quando a aplicação perde a guarda ou com `egress.sh off`. Arquivo ausente, alterado, cifrado com outra chave ou por outra instalação é ignorado inteiro, com alarme: o serviço sobe e aqueles usuários ficam não verificados. Sem a chave nada é guardado, com alarme, e a guarda segue (`TestStateFileIsSealed`, `TestStateFileOfAnotherInstallation`). |

## 4. Canários e donos (`BK-QC2x`)

| ID | Regra |
|---|---|
| BK-QC20 | O arquivo de donos (`owners.json`) lista canários `{ "value", "owners": [...] }`, `aliases` opcionais por sujeito (ids de dono do registro que querem dizer a mesma conta, como um id numérico de usuário) e sujeitos `privileged`. É arquivo do próprio servidor, relido a cada 10 s; nenhuma entrada de pedido o muda. Arquivo ilegível ou inválido mantém o conjunto em vigor e levanta alarme. |
| BK-QC21 | Um canário tem de 16 a 64 caracteres só de `[A-Za-z0-9]`, para que escape de HTML, JSON e URL nunca o mude. O carregador recusa o arquivo inteiro se um valor aparece duas vezes, se uma entrada não tem dono ou se um valor tem menos de 16 caracteres. Um canário compartilhado por várias contas (registro que elas dividem de verdade) lista todas em `owners`. |
| BK-QC22 | A comparação é por palavra inteira: o corpo é cortado em todo caractere fora de `[A-Za-z0-9]` e cada pedaço é procurado num conjunto hash. O custo é linear no tamanho do corpo e não depende do número de canários. |
| BK-QC23 | `possessio-egress canary -owner <sujeito>` imprime um valor novo: o prefixo `pc` e 26 caracteres base32 aleatórios (130 bits), e a linha para pôr no `owners.json`. |
| BK-QC24 | Sujeitos `privileged` (um papel de operação ou suporte que lê outras contas de forma legítima) ficam isentos de `cross_account` e `owner_field` nas rotas que têm `privileged_ok`; nunca de `credential_necessity`. Rota sem `privileged_ok` não isenta ninguém. |
| BK-QC25 | O `owner_field` lê caminhos JSON simples declarados por rota (`$.account_id`, `$.items[*].owner`) só quando o `content-type` da resposta é JSON. Caminho ausente não é violação; valor que não é texto nem inteiro é comparado pelo seu texto JSON. |

## 5. Decisão, contenção e modos (`BK-QC3x`)

| ID | Regra |
|---|---|
| BK-QC30 | Uma rota coberta lista as relações que confere. Uma resposta viola quando qualquer relação dispara. Em `enforce` a resposta é trocada por `403` com corpo fixo e sem detalhe; em `monitor` ela passa e um bloqueio hipotético é registrado. |
| BK-QC31 | Toda relação começa em `monitor`, também numa instalação nova. As relações de canário não têm falso positivo por construção (BK-QC21), mas um login declarado errado ou um canário cadastrado para o dono errado têm, e só o tráfego mostra isso. O operador passa cada família (`canary`, `owner_field`) para `enforce` pelo arquivo de modo; rotas novas voltam para `monitor`. O modo vem só do arquivo do próprio servidor, relido a cada 10 s, nunca de um pedido. |
| BK-QC32 | **Contenção.** Uma resposta bloqueada por `cross_account` ou `owner_field` põe quem a pediu em quarentena: o aparelho quando o contexto o nomeia; num vínculo de sessão legado, a sessão e a conta, para que um novo login com a mesma senha roubada não escape. Por 15 minutos (de 1 minuto a 24 h) todo pedido dele em qualquer rota é recusado já na fase de cabeçalhos com `403`, sem chegar ao backend. Isso transforma uma enumeração em uma tentativa vazada. Bloqueio hipotético em `monitor` não põe ninguém em quarentena. |
| BK-QC33 | A quarentena é por processo e limitada (100 000 portadores, o mais antigo sai primeiro). Armazenamento compartilhado e o desvio para a zona de engano (S-0027) são o próximo passo (§8). |
| BK-QC34 | Cada violação é uma linha de log: `possessio-egress relation=<r> outcome=<blocked|would_block|uninspectable> tx="<x-request-id>" route="<id da rota>" holder="<hmac>" owner="<hmac>" identity=<verified|unverified|none>`, e os mesmos campos no `egress.jsonl` (8 MiB, um arquivo antigo guardado), que a telemetria leva ao SIEM (BK-T88). O `status.json`, gravado a cada 10 s, tem modos, rotas, número de canários e contagens. Nunca o canário, o sujeito em claro, o registro ou qualquer byte do corpo. |

## 6. Configuração

Mesmos exemplos de [output-content.md §6](output-content.md#6-configuration).

## 7. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
|---|---|---|---|---|
| ST-340 | Um atacante autenticado ou um agente de IA enumera ids de registro e lê outras contas por uma checagem de autorização quebrada no backend | Canário ou campo de dono na resposta bloqueia; quem pediu vai para a quarentena depois do primeiro vazamento | BK-QC30..QC32 | Médio: registros sem canário nem campo de dono declarado não estão cobertos |
| ST-341 | O atacante pede uma representação que muda o canário (compressão, exportação em base64, imagem, campo parcial) | `accept-encoding` removido e respostas codificadas recusadas; canários alfanuméricos sobrevivem a escape; valor transformado não casa | BK-QC14, BK-QC21 | Médio: exportação que codifica campos não está coberta |
| ST-342 | Respostas enormes ou em streaming para passar sem inspeção | Limite de corpo; acima dele é recusado em `enforce`; falha fechada | BK-QC15 | Baixo |
| ST-343 | Um `x-possessio-user` ou cookie de sessão forjado faz a guarda achar que a resposta é da vítima | Só valem o contexto assinado ou a sessão vinculada; o vínculo só nasce de uma resposta de login bem-sucedido | BK-QC11, BK-QC12 | Baixo |
| ST-344 | Um canário errado (cadastrado para o dono errado, compartilhado mas listado para um só) bloqueia um usuário legítimo | Carregador recusa repetidos; registro compartilhado lista todos os donos; `monitor` por rota à disposição do operador | BK-QC21, BK-QC31 | Médio |
| ST-345 | Os valores dos canários vazam por log ou telemetria e o atacante aprende a evitá-los | Logs levam só HMAC; os valores nunca saem do arquivo de donos | BK-QC34 | Baixo |
| ST-346 | Esgotamento de memória com muitas sessões ou portadores em quarentena | Tabelas limitadas com descarte | BK-QC12, BK-QC33 | Baixo |
| ST-347 | O atacante espalha a enumeração por muitas contas ou aparelhos | Cada portador vai para a quarentena no primeiro vazamento; custa uma conta por registro vazado | BK-QC32 | Médio |
| ST-348 | Uma conta privilegiada é tomada e usada para ler tudo | `privileged` só é isento nas rotas que dizem isso; nunca em `credential_necessity`; cotas por aparelho da S-0034 | BK-QC24 | Alto até existirem as cotas por aparelho da S-0034 |
| ST-1269 | Ligar a guarda em observação já muda o que o cliente recebe: resposta retida, streaming quebrado, página grande recusada | Os pedaços da resposta passam antes de ser lidos; a observação nunca retém, edita nem recusa, e não mexe no `accept-encoding` (`TestObservationAnswerIsByteForByteTheSame`, com resposta gzip de verdade); resposta comprimida é lida numa cópia com teto (`TestObservationReadsACompressedCopy`, `TestCompressionBombStopsAtTheCeiling`) | BK-QC13, BK-QC14, BK-QC15, BK-QC18 | Baixo: resposta `br` não é lida enquanto observa |
| ST-1270 | O serviço para ou não consegue ler algo, e uma aplicação que só observa cai junto | `failure_mode_allow: true` naquele host virtual; aplicação não coberta nunca o chama; nada depende dele para subir | BK-QC13, BK-QC15 | Baixo: os achados daquele período se perdem |
| ST-1271 | Um usuário que a guarda não conseguiu identificar aparece como anônimo, o operador promove, e clientes legítimos são recusados | Identidade nomeada em cada achado e contada à parte; aviso na tela e no `promote` | BK-QC16 | Médio: um login que o serviço não viu fica desconhecido até o próximo |
| ST-1272 | Um operador com pressa, ou um arquivo danificado, põe a guarda em `enforce` cedo demais ou a desliga em silêncio | O `promote` mostra o que seria bloqueado e pede 1.000 respostas lidas; `demote` e `undo`; rotas novas voltam a observar; arquivo inválido mantém a versão anterior, com alarme | BK-QC17, BK-QC31, BK-CD84 | Baixo |
| ST-1273 | Uma falha na subida da pilha (certificado, arquivo) tira o filtro da borda, e uma aplicação em `enforce` roda sem ele | Preparação que falha deixa a borda como estava; só `POSSESSIO_EGRESS=off` tira o filtro, e a subida para se não conseguir | BK-CD84 | Baixo |
| ST-1274 | Quem lê a console, os logs ou a tela do administrador aprende os canários e os evita | A pasta com os canários não é montada na console; arquivos 0440, do root e do grupo do contêiner; os comandos mostram contagens, nunca valores | BK-QC34, BK-CO49, BK-CD84 | Baixo: apagar o arquivo que o operador escreveu fica com ele |
| ST-1275 | Muitas respostas grandes ao mesmo tempo esgotam a memória do serviço | Teto fixo de 32 MiB; acima dele a resposta passa e é contada | BK-QC18 | Médio: em observação um atacante pode usar a carga para passar sem leitura; a contagem mostra |
| ST-1276 | O arquivo de logins diz quem usou a aplicação, num disco roubado ou numa cópia dos dados, ou o guarda além do prazo | Cifrado, com a chave fora da pasta de dados; o cookie só como HMAC; logins vencidos saem do disco; apagado junto com a guarda | BK-QC19 | Baixo: quem lê os dados e a configuração do host o abre |
| ST-1277 | Quem consegue escrever na pasta de dados vincula o próprio cookie a outro cliente, e a guarda o toma pelo dono do dado | Cifra autenticada, presa à aplicação e à instalação (CA interna no AAD); nenhum outro contêiner monta a pasta nem a chave (`TestEgressStateIsOnlyInEgress`) | BK-QC19 | Baixo: repor um arquivo antigo da mesma aplicação traz de volta logins ainda dentro do prazo (ST-1280) |
| ST-1278 | O arquivo guardado, danificado ou sem a chave, impede o serviço de subir ou o faz confiar no usuário errado | Recusado inteiro, alarme, partida sem ninguém conhecido; o arquivo recusado fica como rastro (ST-1281) e um novo é gravado | BK-QC19 | Baixo: aqueles usuários ficam não verificados até entrarem de novo |
| ST-1279 | Os achados levam dado de cliente ao SIEM, ou uma enxurrada deles esconde o que importa | Só pseudônimos e nomes, de uma lista fechada; registro-isca de outro cliente entregue a usuário identificado é `alert`, resposta ilegível é `notice` | BK-QC34, BK-T88 | Médio: em volume, a fila da telemetria descarta e conta |
| ST-1280 | Quem consegue escrever na pasta de dados repõe um arquivo de logins mais antigo da mesma aplicação e instalação, e logins já encerrados voltam | Aberto. Para fechar: um contador de gravações guardado fora da pasta de dados (ao lado da chave) e selado no arquivo, para recusar arquivo mais antigo. Hoje o AEAD só prende aplicação e instalação, e o prazo continua valendo | BK-QC19 | Baixo: só voltam logins ainda dentro do prazo, e escrever na pasta de dados já pede root |
| ST-1281 | Um arquivo de logins recusado é sobrescrito na gravação seguinte, e o rastro da adulteração some | O arquivo recusado é renomeado para `APP.state.recusado` antes de qualquer gravação, e o alarme o cita; sai do disco com a aplicação e com o `egress.sh off` (`TestRefusedStateFileIsKept`) | BK-QC19 | Baixo: só o último arquivo recusado fica |
| ST-1282 | Uma rotação da CA interna muda a instalação no AAD, e nenhum login guardado abre mais | Aberto. Para fechar: nomear a instalação por um identificador que sobreviva à rotação (gravado pelo instalador ao lado da chave) em vez do certificado da CA. Hoje o arquivo é recusado com alarme (ST-1281) e ninguém é tomado por outro | BK-QC19 | Baixo: os usuários ficam não verificados até entrarem de novo |
| ST-1283 | O arquivo passado ao `egress.sh owners` muda entre a conferência e a cópia, e entra em vigor um arquivo não conferido | O arquivo é lido uma vez para uma cópia privada; a conferência e a cópia usam ela, e ela é apagada no fim (`egress.test.sh`: "entra o que foi conferido") | BK-CD84 | Baixo |
| ST-1284 | O `egress.sh undo` falha no meio (disco cheio, sinal) e deixa a guarda de uma aplicação com arquivos de duas versões | Aberto. Para fechar: gravar os três arquivos num diretório novo e trocá-lo num rename só. Hoje cada arquivo é trocado de forma atômica e a trava impede outro comando, mas não os três de uma vez | BK-CD84 | Baixo: o próximo `apply`, `owners` ou `undo` acerta; o serviço recusa conjunto inválido e mantém o que está em vigor |
| ST-1285 | Em observação o serviço responde 503 a uma mensagem fora de ordem, e o Envoy a entrega ao cliente | O filtro de observação roda com `observability_mode`, então o Envoy ignora qualquer resposta, e manda `x-possessio-egress-mode: observe`, então o serviço nunca recusa nesse stream (`TestObservabilityStreamOutOfOrder`, `TestStreamModeFromMetadata`) | BK-QC15, BK-QC18 | Baixo: só o laboratório com o Envoy fixado prova o lado da borda |
| ST-1286 | Em observação o formulário de login fica retido no buffer da borda (`BUFFERED_PARTIAL`) até o serviço responder, e um serviço travado atrasa o login | O filtro de observação manda o corpo do pedido em `STREAMED`, sem esperar; o serviço junta o formulário de login até 64 KiB, do orçamento comum (`TestObservabilityStreamBindsTheLogin`) | BK-QC13, BK-QC18 | Baixo: em observação o corpo de todo pedido vai ao serviço como cópia; só o laboratório mede o custo |

## 8. Fora do escopo e próximos passos

- Volume por rota e por aparelho é a [output-ceilings.pt-BR.md](output-ceilings.pt-BR.md) (S-0034); ela cobre a ST-348 e rotas sem canário. A medida A (bytes de uma resposta) entra no `possessio-egress` em seguida.
- Quarentena compartilhada entre instâncias e envio do portador em quarentena para a zona de engano (S-0027) em vez de recusar.
- Geração e plantio de canários a partir da visão que o sensor tem do esquema do banco.
- Respostas em streaming (server-sent events, downloads em pedaços) são lidas enquanto passam, em observação; em `enforce` uma rota coberta não pode transmitir aos poucos, porque a resposta espera o veredito.

## 9. Testes

- `go test ./egress ./cmd/possessio-egress` em `go/`: validação do arquivo de donos, comparação por palavra, cada relação, isenção de privilegiado, campos de dono, vínculo de sessão (sucesso, falha, troca, vencimento), verificação do contexto, quarentena, modos, corpos ininspecionáveis, linhas de log sem valores e o stream `ext_proc` por gRPC.
- Lab `lab-dvwa`, etapa 9: uma página com checagem de autorização quebrada (`/vulnerabilities/conta/?id=N`), a enumeração rodada por um usuário logado antes e depois do `possessio-egress`, e o registro do próprio usuário ainda servido.
- Lab `deploy/lab/egress/lab.sh`: o filtro que o `apps.sh` escreve, o Envoy fixado, mTLS e uma aplicação com a checagem de autorização quebrada. A observação registra e não muda nada do que o cliente vê (página de 300 KB, server-sent events, resposta codificada, serviço parado); a promoção bloqueia; o demote solta; sem o serviço, só a aplicação em `enforce` recusa.

## 10. Na instalação

Desligada por padrão. `egress.sh on` grava `POSSESSIO_EGRESS=on` no `host.env` e sobe o serviço; ele só entra na borda nas aplicações que têm arquivo. Comandos: [container-delivery.pt-BR.md](container-delivery.pt-BR.md) BK-CD84. Tela: [console.pt-BR.md](console.pt-BR.md) BK-CO49.

| Pergunta | Resposta |
|---|---|
| O que detecta | Um canário do cliente B, ou um campo de dono declarado com outro valor, numa resposta para o cliente A; dado de conta numa resposta para quem não entrou |
| Deve disparar | Ana, logada, abre `/account/?id=2` e a página traz o canário plantado no registro da Bia |
| Não deve disparar | Ana abre o próprio registro; um usuário do suporte listado em `privileged` numa rota com `privileged_ok`; um registro compartilhado que lista os dois donos |
| Falso positivo esperado | Canários: nenhum enquanto cada valor for único e cadastrado para o dono certo. Campos de dono: depende do caminho declarado; espere alguns até ele ficar certo, e por isso a observação vem antes. Nos dois, usuários que a guarda não identifica |
| Desligar sem deploy | Uma aplicação: `egress.sh demote APP` (10 s) ou `remove APP`. Todas: `egress.sh off` |
| Medir o impacto | `egress.sh status`, ou a tela: respostas lidas, o que seria bloqueado por relação, usuários não identificados, respostas ilegíveis |

**Custo.** Ler 16 KiB de HTML leva de 28 a 37 µs, e 16 KiB de JSON com campos de dono de 0,8 a 0,9 ms, os dois depois de a resposta sair (Apple M1 Pro, `BenchmarkObserve`). Na borda, um pedido por vez com resposta de 16 KiB, numa máquina virtual de 2 núcleos (`deploy/lab/egress/cost.sh`, 1.500 pedidos por caso): 0,56 ms a mais na mediana numa rota não coberta de uma aplicação coberta, 0,72 ms numa rota coberta em observação (1,0 e 1,5 ms no p95). Aplicação sem arquivo não chama o serviço. Limite do contêiner: 192 MiB, só necessários com ela ligada; o instalador então os soma na memória mínima (BK-CD85). Gravar 100.000 vínculos, o máximo de uma aplicação, leva 19 ms, e lê-los de volta 27 ms (`BenchmarkState`).

**Limites.**

- Dado de outro cliente sem canário nem campo de dono declarado passa sem registro.
- Em `enforce`, resposta coberta acima de 64 KiB é recusada, e rota coberta não pode transmitir aos poucos. Olhe a contagem de ilegíveis e o tamanho das páginas antes de promover.
- Um serviço morto sem aviso esquece os logins dos últimos 10 s; esses usuários contam como não verificados até entrarem de novo e, em `enforce`, têm dado de conta recusado. A quarentena fica na memória e acaba com o reinício.
- As contagens recomeçam com o serviço.
