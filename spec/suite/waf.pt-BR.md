# `possessio-waf`: WAF de assinatura na frente do gate

[English](waf.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-29 · decisão [S-0021](adr/S-0021-waf.pt-BR.md) (**aceita** em 2026-11-28: Go nativo por `ext_proc`, todas as rotas, promoção automática depois de 3 dias). Implementação em `go/waf` e `go/cmd/possessio-waf`; imagem em `deploy/waf`. Detalha o BK-G15 de [guard.pt-BR.md](guard.pt-BR.md).

## 1. Por quê

O gate prova posse e identidade. O `possessio-guard` restringe a forma do que um chamador autenticado manda. Nenhum dos dois procura conteúdo de ataque genérico (injeção de SQL, cross-site scripting, travessia de caminho, abuso de protocolo, varredura) dentro de texto livre, e muitas rotas legadas não têm contrato. O [Coraza](https://coraza.io) roda o OWASP Core Rule Set (CRS) para isso, em Go, a linguagem do caminho do gate (S-0015).

## 2. Quem faz o quê

| Camada | Decide sobre | Vê | Modo |
|---|---|---|---|
| `possessio-waf` (Coraza + CRS) | Assinaturas de ataque conhecidas em cabeçalhos, query, caminho e corpo | Toda requisição, autenticada ou não | `monitor` → `enforce` pela prontidão (§5) |
| Gate (identidade e posse) | Token, prova DPoP, aparelho, mTLS, DBSC, passkey | O que passou pelo WAF | por rota (S-0003) |
| `possessio-guard` | Contrato positivo por rota, patches virtuais, fluxo | Requisições autenticadas | por rota (S-0014) |
| Backend | Autorização e regras de negócio | O que o gate permitiu | — |

O WAF nunca substitui um contrato, e um contrato nunca desliga o WAF na sua rota: o contrato confere a forma (tipos, tamanhos, enums), o CRS confere o conteúdo dos campos que o contrato aceita como texto livre.

## 3. Posição (`BK-WAF1x`)

```mermaid
flowchart LR
    c["Cliente"] --> e["Envoy<br/>TLS, XFCC, x-request-id"]
    e -- "ext_proc: cabeçalhos + corpo guardado" --> w["possessio-waf<br/>Coraza + CRS 4"]
    e -- "ext_authz" --> g["possessio-gate<br/>+ guard"]
    e --> b[("Backend")]
    w -. "casamentos, sem valores" .-> cp["Plano de controle<br/>possessio-waf evaluate"]
    e -. "access log JSON" .-> cp
    cp -. "arquivo de modo" .-> w
```

| ID | Regra |
|---|---|
| BK-WAF10 | O `possessio-waf` é um processo separado, servidor `ext_proc` do Envoy, e o filtro dele vem **antes** do `ext_authz` em todo listener que tem os dois. Requisição que o WAF bloqueia nunca chega ao gate. Só a consulta de desvio do S-0027 e os limites da S-0029, que só recusam, podem vir antes dele (BK-WAF18). |
| BK-WAF11 | O Envoy manda os cabeçalhos da requisição (`SEND`) e o corpo guardado (`BUFFERED`); cabeçalhos, corpo e trailers da resposta não vão. `allow_mode_override: false` e `mutation_rules: { disallow_all: true }`: o WAF só permite ou recusa, nunca muda a requisição. |
| BK-WAF12 | Falha fechada: `failure_mode_allow: false` no filtro; o WAF recusa (503) a requisição que não consegue ler (sem `:method` ou `:path`, pedaço de corpo que não é o corpo inteiro, erro do motor) em qualquer modo, inclusive `monitor`. |
| BK-WAF13 | `deploy/envoy/envoy.yaml`, o laboratório e o bench mantêm essas configurações; `go/waf/envoy_test.go` confere, e a checagem das cópias instaladas pelo `doctor` é o próximo passo (§8). |
| BK-WAF14 | Cabeçalhos de prova ficam fora do CRS: `authorization`, `dpop`, `x-forwarded-client-cert`, `possessio-signature`, `possessio-context`, `secure-session-response`, mais os que o operador acrescentar (só nomes em minúsculas; `cookie`, `host`, `user-agent`, `content-type` e `referer` nunca podem sair). O gate os verifica por criptografia e recusa prova malformada. A exclusão é aplicada uma vez, quando as regras carregam (`SecRuleUpdateTargetByTag`), nunca por requisição. |
| BK-WAF15 | CRS no nível de paranoia 1, limiar de anomalia de entrada 5. Aceita paranoia 1..4 e limiar 1..20; nada mais frouxo. As regras locais usam os ids 18001 e 18002, fora da faixa do CRS; 18003 é o id no log de corpo acima do limite (recusado em enforce, "would block" em monitor); 18020 a 18022 são as recusas do §3.1; 18030 a 18034 são as regras de forma do corpo da §3.2. |
| BK-WAF16 | Corpo da requisição inspecionado até 64 KiB (aceita de 1 KiB a 16 MiB); corpo maior é recusado, nunca passa sem inspeção. JSON, formulário e multipart usam os processadores do Coraza. Corpo de resposta não é inspecionado. |
| BK-WAF17 | O conjunto de regras é fixado pelas versões dos módulos Go (Coraza, `coraza-coreruleset/v4`) em `go/go.sum`; versão nova é release nova, pelo canário do S-0012. Build com `-tags no_fs_access`: as regras vêm só do conjunto embutido, e a imagem é só leitura. |
| BK-WAF18 | Os únicos filtros que podem vir antes do `ext_proc` são os limites da S-0029 (`possessio.l7.identity`, que só escreve a chave interna do certificado, e os baldes de fichas, que só recusam com 429; BK-L7-10) e, imediatamente antes do WAF, a consulta de desvio só de leitura do S-0027 (BK-V18). Rota para a zona de engano desliga por rota o `ext_proc` e o `ext_authz` principal; o cabeçalho de desvio fica em `internal_only_headers`. Enquanto a consulta está no ar, uma origem desviada nunca vê recusa do WAF. |
| BK-WAF72 | Métodos por aplicação. A regra 911100 do CRS aceita `GET`, `HEAD`, `POST` e `OPTIONS`. A aplicação que usa mais declara no `apps.env`, `POSSESSIO_APP_n_EXTRA_METHODS` (`PUT`, `PATCH`, `DELETE`, separados por vírgula); o `apps.sh` escreve a lista como o metadado gRPC `x-possessio-methods` do host virtual e da rota WebSocket dessa aplicação, que o cliente não alcança, e o WAF a soma à lista daquele pedido só. Outra aplicação mantém a própria lista, e o conteúdo de um método declarado é inspecionado como qualquer outro. O `-allowed-methods` continua mudando a lista de todas as aplicações; a declaração se soma a ela. A console mantém a chave e não a edita. Falsos positivos esperados sem a chave: todo `PUT`, `PATCH` e `DELETE` de uma aplicação REST, que a janela de prontidão mostra como regra 911100 antes da promoção. Para desfazer, tire a chave e aplique. |
| BK-WAF73 | Uma declaração que não é exatamente uma lista desses três métodos, cada um uma vez, é recusada pelo `apps.sh` e pela console antes de escrever qualquer coisa; se uma chegar ao WAF assim mesmo, ou vier duas vezes, não declara nada e a recusa fica (falha fechada). A borda continua respondendo 405 a método fora da lista dela (BK-L7-13), então `TRACE` e `CONNECT` não podem ser declarados. |
| BK-WAF74 | A regra 933180 não lê o caminho de um arquivo que o modelo positivo aprendeu pelo caminho exato: [positive-model.pt-BR.md §11](positive-model.pt-BR.md#11-arquivos-conhecidos-pelo-caminho-exato). |
| BK-WAF75 | O pedido que só a regra 933180 marcou, num arquivo desses, não é falso positivo do BK-WAF31: [positive-model.pt-BR.md §11](positive-model.pt-BR.md#11-arquivos-conhecidos-pelo-caminho-exato). |

### 3.1 Protocolo até o backend e recusas locais (`BK-WAF40` a `BK-WAF42`, `BK-WAF50`, `BK-WAF69`)

Alguns servidores de arquivos estáticos tratam mal um pedido de várias faixas de bytes quando uma delas começa no fim do arquivo: em HTTP/2 ou HTTP/3 devolvem uma parte extra lida além do buffer, que pode trazer a configuração e as chaves do servidor, e uma parte pequena pode derrubar a máquina (o HTTP.sys do IIS é um deles, CVE-2026-145705). Pedir antes o nome curto 8.3 do arquivo (`/WEB~1.CON`) põe no cache um arquivo que o servidor nunca serviria, e aí essa parte pode trazê-lo. Em HTTP/1.1 o caminho com defeito não é usado. O Possessio fecha isso em dois lugares: o Envoy nunca fala HTTP/2 nem HTTP/3 com uma aplicação protegida, e o WAF recusa as duas metades do pedido.

| ID | Regra |
|---|---|
| BK-WAF40 | Um cabeçalho `Range` ou `Request-Range` com mais de uma faixa (vírgula depois de `bytes=`), ou mais de um cabeçalho `Range`, é recusado: regras locais 18020 e 18022, 403 em `enforce`, só registro em `monitor`. Uma faixa só (`bytes=0-1023`, `bytes=1048576-`, `bytes=-500`) passa. Custo: um cliente que pede várias faixas de uma vez (alguns leitores de PDF pedem) recebe a recusa e precisa baixar o arquivo inteiro. |
| BK-WAF41 | Um caminho com nome curto 8.3 (um `~` seguido de dígito, depois de até três rodadas de decodificação de URL, para pegar `%7e`, `%257e` e `%u007e`) é recusado: regra local 18021, nos mesmos modos. Um til seguido de letra (`/~usuario/`, `a~b.txt`) e um til na query passam. |
| BK-WAF42 | Todo cluster até uma aplicação protegida é só HTTP/1.1: sem `http2_protocol_options`, `http3_protocol_options`, `auto_config`, `use_downstream_protocol_config`, `USE_DOWNSTREAM_PROTOCOL` nem ALPN `h2`/`h3`. Vale para o modelo de produção, para os clusters que o `deploy/container/apps.sh` escreve para cada aplicação (o assistente do instalador usa ele) e para o `deploy/envoy/envoy.yaml`. Só os clusters do próprio Possessio (`possessio_*`: gate, WAF) usam HTTP/2. O `go/waf/backendproto_test.go` confere. |
| BK-WAF69 | A lista de arquivos restritos do CRS (regra 930130) fica como vem: `.env` em qualquer ponto do caminho é recusado, 403 em `enforce`, só registro em `monitor`. Isso pega também `/static/.env.js` e `/.env.json`, que o desvio para a jaula deixa passar (BK-TRAP24, S-0066): o desvio só decide o que vai para o engano, não o que o WAF aceita. Não há exceção de propósito, porque um `.env.js` pode guardar segredo do servidor e é procurado por robôs. Custo: um front que publica a configuração com esse nome precisa trocá-lo (`env.js`, `__env.js` e `env-config.js` passam); a janela de prontidão da BK-WAF32 mostra o caso antes da promoção. |
| BK-WAF50 | A borda responde só aos nomes exatos de cada aplicação (o host virtual lista o endereço público, com e sem `:8443`; nunca `*` nem curinga): qualquer outro `Host` recebe 404 da borda e não chega a aplicação nenhuma. Toda rota até uma aplicação protegida reescreve o `Host` para um nome fixo com `host_rewrite_literal`: o endereço público por padrão, ou `POSSESSIO_APP_n_BACKEND_HOST` do `apps.env` quando a aplicação espera outro. O valor que o cliente mandou (outra caixa, uma porta, um nome interno) nunca chega ao backend, e `auto_host_rewrite`, `host_rewrite_header` e `host_rewrite_path_regex` não são usados. Nenhum `upgrade_configs` liga `h2c`, então um cliente HTTP/1.1 nunca sobe para HTTP/2 em claro pela borda (BK-WAF42). Mesmas três configurações da BK-WAF42; o `go/waf/backendhost_test.go` confere. |

Essas regras locais ficam no motor do CRS e seguem o modo dele (BK-WAF30): em `monitor` só registram, com `disruptive=true`, para que a prontidão conte o que o `enforce` recusaria. Elas fazem parte da versão do conjunto de regras (`possessio-5`), então um `monitor` em andamento reinicia a contagem (BK-WAF36).

### 3.2 Forma do corpo (`BK-WAF43` a `BK-WAF46`)

O Coraza guarda os primeiros 1000 argumentos de um pedido (query e corpo juntos) e descarta o resto sem inspecionar; um payload depois do milésimo argumento chegava ao backend enquanto o mesmo payload como primeiro argumento era recusado. O parser multipart do PHP falhava com muitas partes, muitos cabeçalhos por parte ou nomes de campo muito aninhados antes de qualquer código da aplicação rodar (PHP2Shell, CVE-2026-109618/109619), e o ataque manda o corpo em pedaços, sem `Content-Length`. Cada regra abaixo só acrescenta uma recusa e não grava valor do pedido no log.

| ID | Regra |
|---|---|
| BK-WAF43 | Pedido cujos argumentos chegam ao limite do motor é recusado (regra local 18030, 413): nada passa sem inspeção. `tx.max_num_args` é 255 (ação local 18034, o valor recomendado pelo CRS), e a regra 920380 do CRS pontua pedido com mais argumentos. |
| BK-WAF44 | Nome de campo com mais de 32 níveis (`a[b][c]...`, metade do `max_input_nesting_level` do PHP) é recusado (regra local 18031, 403). |
| BK-WAF45 | Pedido `multipart/*` sem `Content-Length` é recusado (regra local 18032, 411). Os SDKs móveis mandam o tamanho do multipart que montam; upload contínuo de tamanho desconhecido vai para uma rota cujo WAF o permita. |
| BK-WAF46 | Corpo multipart com mais de 600 cabeçalhos de parte (dois para cada uma de 255 partes, com folga) é recusado (regra local 18033, 413). |

Como as outras regras locais, rodam no motor do CRS e seguem o modo dele: em `monitor` registram com `disruptive=true`, para a prontidão contar o que o `enforce` recusaria. Fazem parte da versão do conjunto de regras (`possessio-5`). Custo: formulário com mais de 255 campos é recusado em `enforce`; a janela de prontidão da BK-WAF32 mostra isso como falso positivo antes da promoção.

### 3.3 Bytes de controle (`BK-WAF67`)

Um backend que copia um valor do pedido para uma string C para no primeiro NUL, mas pode guardar o tamanho original: o nginx monta `root`/`alias` a partir de uma variável desse jeito e devolve o resto do buffer em `$document_root` (CVE-2026-141133, corrigida em 1.30.9 e 1.31.11). Para barrar a classe inteira não é preciso assinatura: nenhum pedido legítimo leva NUL, nem a maioria dos outros controles C0, onde a regra abaixo olha.

| ID | Regra |
|---|---|
| BK-WAF67 | Um byte de controle é recusado com 400 (regra local 18060) **em qualquer modo**, antes do motor do CRS, das regras de plataforma, dos patches virtuais e do modelo positivo: um controle C0 (0x00 a 0x1F) ou DEL (0x7F), cru ou em percent-encoding, depois de até três rodadas de decodificação (`%00`, `%2500`, `%25%30%30`) e na forma `%uXXXX`. No caminho e nos nomes de cabeçalho todo controle é recusado, inclusive TAB, CR e LF. Na query, nos valores de cabeçalho e no corpo cujo `Content-Type` é `application/x-www-form-urlencoded` ou JSON (`application/json`, `text/json`, `application/*+json`, inclusive o escape `\u00XX`), TAB, LF e CR passam, porque um textarea os manda (formulário GET, o `Referer` que leva a URL dele, formulário POST); TAB cru é o único controle que um valor de cabeçalho pode levar. Corpo `multipart/*` e qualquer outro corpo não são lidos por esta regra (upload binário). A linha do log não leva valor do pedido (BK-WAF22). A borda recusa os mesmos bytes no `:path` antes de qualquer filtro (BK-L7-65), então caminho e query continuam cobertos com o filtro do WAF removido do listener, salvo byte de controle cujo `%` e dígitos também vêm codificados (`%25%30%30`), que só o WAF decodifica; cabeçalhos e corpo dependem do WAF. |

Ao contrário de §3.1 e §3.2, esta recusa não segue o modo do CRS: `monitor` também recusa, porque nenhum cliente comum manda esses bytes e a janela de prontidão só contaria ataques. Ela não entra na versão do conjunto de regras do CRS. Os codecs do próprio Envoy já recusam controles crus no caminho, na query e em nomes e valores de cabeçalho (exceto TAB cru num valor), e o `normalize_path` recusa `%00` no caminho; medido com o Envoy 1.36.13, HTTP/1.1 e HTTP/2.

### 3.4 Long polling do Engine.IO (`BK-WAF70`, `BK-WAF71`)

Um cliente socket.io no navegador manda as mensagens com `POST /socket.io/` e `Content-Type: text/plain`. A regra 920420 do CRS recusa esse tipo: todo cliente assim era recusado em `enforce`, e a jail da borda depois o bania. Tirar a regra da rota seria pior: nenhum processador de corpo lê `text/plain`, e as mensagens chegariam ao backend sem inspeção.

| ID | Regra |
|---|---|
| BK-WAF70 | Uma mensagem de polling do Engine.IO v4 é mostrada ao CRS, às regras de plataforma e aos patches virtuais decodificada, como corpo JSON (um objeto por pacote: namespace, dados, texto de um anexo base64). Vale só para `POST` em exatamente `/socket.io/`, com `EIO=4`, `transport=polling` e um `sid` opaco (`[A-Za-z0-9_-]`, até 64), cada um uma vez, um `Content-Type: text/plain` sem parâmetro além de `charset=utf-8`, e sem `Content-Encoding`. Nenhuma regra do CRS é removida, o backend recebe o pedido sem mudança, e as regras de plataforma e os patches também o leem como veio. |
| BK-WAF71 | Um corpo fora da gramática mantém o próprio tipo, e a 920420 o recusa como antes: mais de 128 pacotes, JSON que o `go/jsonstrict` recusa (chave duplicada, mais de 16 níveis, UTF-8 inválido), byte de controle, anexo que não é base64 estrito ou não é texto, pacote que só um servidor manda, ou visão decodificada acima do limite de corpo da aplicação. Um pacote assim recusa o corpo inteiro. |

Deve disparar: `42["search",{"q":"1' UNION SELECT ..."}]` no primeiro pacote, num do meio, no último ou num anexo. Não deve disparar: `42["message",{"text":"até às 10"}]`. Os falsos positivos são os do CRS em JSON. Para voltar sem deploy, ponha o WAF em `monitor`; não há chave própria, porque sem a decodificação todo cliente de polling é recusado. Fora do alcance: Engine.IO 3, outro caminho, anexo binário (segue recusado) e os quadros de um WebSocket, que o WAF não vê (ST-1300). Entra na versão do conjunto de regras (`possessio-7`), então um `monitor` em curso recomeça o relógio (BK-WAF36).

Um modelo positivo aprendido antes desta regra não tem a rota `POST` de `/socket.io/` e recusa o polling como `unknown_route` até ser aprendido de novo: [positive-model.pt-BR.md §3](positive-model.pt-BR.md#3-requisitos).

| ID | Ameaça | Mitigação | Requisitos | Risco |
|---|---|---|---|---|
| ST-1360 | Um ataque vai numa mensagem de polling do socket.io, cujo corpo `text/plain` nenhuma regra lê, ou num pacote ou codificação que o WAF decodifica diferente do backend | Os pacotes são decodificados por uma gramática estrita e toda regra os lê; o que não decodifica mantém a recusa pelo tipo. Residual: um caminho próprio do Engine.IO segue recusado; quadros de WebSocket não são inspecionados | BK-WAF70, BK-WAF71 | Medium |

## 4. Logs e id da requisição (`BK-WAF2x`)

| ID | Regra |
|---|---|
| BK-WAF20 | Cada casamento é uma linha: `possessio-waf rule=<id> severity=<s> disruptive=<bool> tx="<x-request-id>" path="<caminho sem query>"`. |
| BK-WAF21 | O id da transação é o `x-request-id` do Envoy, gerado pelo Envoy (`generate_request_id: true`, `preserve_external_request_id: false`); um id fora de `[A-Za-z0-9._:-]{1,128}` é trocado por um aleatório. Ele junta os casamentos do WAF ao access log. |
| BK-WAF22 | Nada de valor da requisição no log: nem o dado casado, nem a mensagem da regra (uma regra pode expandir `MATCHED_VAR` nela), nem a query. `SecAuditEngine Off` e `SecDebugLogLevel 0`. |
| BK-WAF23 | O access log do Envoy no formato JSON de referência tem `request_id`, `code`, `flags`, `upstream` e `source`. `source` é endereço IP, dado pessoal pela LGPD: a retenção segue a política de logs do operador, e o avaliador guarda só contagens. Na instalação em Compose a borda escreve essa linha para **todo** pedido, permitido ou não, na saída padrão (journal, etiqueta `possessio-edge`), sem caminho, consulta nem cabeçalho; a chave de runtime `possessio.edge_log.readiness` pode amostrar (padrão 100 %), o que só atrasa a promoção. |

## 5. De `monitor` para `enforce` (`BK-WAF3x`)

| ID | Regra |
|---|---|
| BK-WAF30 | Instalação nova, ou conjunto de regras novo, começa em `monitor` (`SecRuleEngine DetectionOnly`): toda regra roda e registra, nada é bloqueado, salvo as recusas que valem em qualquer modo: requisição que o WAF não consegue ler (BK-WAF12), regras de plataforma (BK-WAF48) e byte de controle (BK-WAF67). O modo vem só do arquivo do próprio servidor (`{"mode":"monitor"}`), relido a cada 10 s; nenhuma entrada da requisição o escolhe (BK-X1). Arquivo ilegível mantém o modo em vigor e dispara alarme. |
| BK-WAF31 | `possessio-waf evaluate` junta o log do WAF e o access log da janela. **Falso positivo** é uma requisição que o gate permitiu (chegou ao backend e o `ext_authz` não recusou) e que o WAF teria bloqueado (regra de anomalia de entrada do CRS 949110/949111, ou regra local disruptiva). Bloqueio de requisição que o gate recusou, ou que nunca chegou a ele, não conta. |
| BK-WAF32 | A promoção para `enforce` é automática quando tudo vale: pelo menos 72 h em `monitor` (o piso não pode baixar), pelo menos 10 000 requisições permitidas pelo gate de pelo menos 50 origens, no máximo 0,1 % de falsos positivos (teto de 1 %), e a mesma versão do conjunto de regras na janela inteira. |
| BK-WAF33 | Uma origem enche no máximo 5 % da cota de falsos positivos, para que um atacante autenticado não segure o WAF em `monitor` mandando cargas que o gate permite (ST-136). |
| BK-WAF34 | O `monitor` expira em 30 dias e então vira `enforce` de qualquer forma, com alarme nos últimos 3 dias (S-0003). |
| BK-WAF35 | **Sem rebaixamento automático.** Em `enforce`, um pico de recusas dispara alarme e nunca volta o WAF para `monitor` (ST-137). Uma pessoa rebaixa escrevendo o arquivo de modo e marca `hold_until` 7 dias à frente no estado do avaliador, o que segura a promoção automática (`ReasonHeld`). |
| BK-WAF36 | Troca do conjunto de regras em `monitor` recomeça a contagem; em `enforce` passa pelo canário do S-0012 e não volta para `monitor`. |
| BK-WAF37 | Cada decisão informa as contagens e até 10 regras do CRS que mais contribuíram para os falsos positivos, para ajuste; nunca valores da requisição. |
| BK-WAF38 | A instalação em Compose agenda a avaliação (`install.sh apply --systemd`): o timer root `possessio-waf-promote` roda `deploy/container/waf-promote.sh run` de hora em hora. Ele lê os dois logs do journal desde `monitor_since`, roda o `evaluate` na imagem do WAF em execução (sem rede, sem capacidade, só leitura, access log em fluxo) e escreve `{"mode":"enforce"}` no arquivo de modo só quando a decisão é `promote`; `restart` reinicia o relógio com o conjunto de regras. Cada passo vai para `/var/lib/possessio-waf-eval/history.log` e para o journal da unidade, e a promoção guarda o arquivo anterior em `possessio-waf.json.prev`. `waf-promote.sh demote`, ou um humano escrevendo `monitor` no arquivo de modo, é o rebaixamento do BK-WAF35 (espera de 7 dias). O assistente cria o arquivo de modo uma vez e nunca o reescreve. |
| BK-WAF68 | Uma pessoa pode promover sem esperar a janela: `waf-promote.sh now` (root, no servidor) roda o mesmo `evaluate`, mostra os pedidos que o gate aceitou, as origens, os falsos positivos e o teto, e pergunta. `--yes` não pergunta e recusa quando os falsos positivos passam do teto ou nada pôde ser medido; `--force` promove assim mesmo. O arquivo de modo anterior fica em `.prev` e os números vão para o histórico. `undo` é a volta do último `now` ou `demote`: devolve o arquivo de modo (no lugar) e o estado exatamente como eram, então o relógio da observação e a trava seguem de onde estavam; recusa se o arquivo de modo mudou depois desse comando. O piso automático da BK-WAF32 não muda. |

### Regras de plataforma (`BK-WAF47..49`, `BK-WAF51`)

| ID | Regra |
|---|---|
| BK-WAF47 | Uma aplicação pode ser marcada com a plataforma do backend (`POSSESSIO_APP_<n>_PLATFORM`; `iis-aspnet` ou `php`). A borda envia a marca como metadado gRPC do stream de `ext_proc` daquele host virtual (`x-possessio-platform`, por `ExtProcPerRoute`); o WAF a lê só do stream, nunca de um header do pedido, então o cliente não a escolhe. Valor desconhecido ou repetido é ignorado. Aplicações sem marca não mudam. |
| BK-WAF48 | Uma aplicação marcada recebe as regras da sua plataforma num motor Coraza separado, sempre em `enforce`, qualquer que seja o modo do CRS (`monitor` ou `enforce`). As regras só recusam (`deny,status:403`); nenhuma libera, pula ou altera outra regra. Os ids são locais (18040..18049) e as linhas de log começam com `possessio-platform`, então não contam para a prontidão do CRS do BK-WAF31. |
| BK-WAF49 | `iis-aspnet` recusa, no caminho decodificado (`REQUEST_FILENAME`, até três decodificações de URL): separadores de linha e de parágrafo, next line, aspas duplas curvas e de largura total e CR/LF (18040, um comando VB.NET que escapa da linha `#ExternalSource` gerada); um segmento de dois ou mais pontos seguido só de pontos ou espaços, com `/` ou `\` (18041, a travessia legada `...`); e os mesmos caracteres na forma `%uXXXX` (18042). O ASP.NET comum passa: sessões sem cookie `(S(...))`, `(X(...)S(...))`, aspas curvas na query string, `WebResource.axd`, nomes de arquivo com `..` dentro de um segmento (ST-723). |
| BK-WAF51 | `php` (aplicação PHP ou CGI legada que pode entregar valores do pedido a um shell POSIX) recusa, em qualquer argumento do pedido (`ARGS`, query e corpo, decodificado mais uma vez e em minúsculas), um separador de shell (`;`, `&`, `|`, quebra de linha, crase ou `$(`), espaços ou `${IFS}` opcionais, um caminho absoluto opcional e um comando de shell de uma lista fixa (identidade, listagem, ferramentas de rede, interpretadores e shells; palavras comuns como `more`, `head`, `find` ficam de fora), seguido do fim do valor, de espaço ou de outro metacaractere de shell (18043). O CRS em paranoia 1 deixa passar `;id` e `&&id` (CWE-78, achado da bateria de legados); texto livre com `;` ou `&` passa (`Tom & Jerry`, `sort=id;desc`). |

## 6. Medições

Laboratório `deploy/lab/bench` (perfil A, gate, Envoy 1.36.2 com 2 workers, backend de eco), VM x86 da nuvem com 4 vCPU, 2026-11-29, requisição `dpop+device` permitida com prova nova, 5 000 requisições depois de 1 000 de aquecimento, duas rodadas (`deploy/lab/bench/measure-waf.sh`). Milissegundos.

| Caminho | p50 | p99 | req/s, 16 conexões |
|---|---|---|---|
| Só Envoy (8082) | 1,83–1,92 | 2,38–2,59 | — |
| Só `possessio-waf` (8084) | 3,04–3,30 | 4,19–5,13 | — |
| Só gate (8080) | 3,25–3,37 | 4,50–5,22 | 1 435–1 654 |
| **`possessio-waf` + gate (8083)** | **4,41–4,56** | **6,21–6,87** | **833–965** |
| Recusa do gate, sem token (8080) | 0,48–0,52 | 0,87–0,99 | — |
| `possessio-waf` + recusa do gate (8083) | 1,57–1,71 | 2,68–2,94 | — |
| Variante A (wasm) + gate, mesmo laboratório | 5,19–6,32 | 10,33–10,93 | 530–609 |

O WAF soma 1,0 a 1,3 ms no p50 e 1,0 a 2,4 ms no p99 a uma requisição permitida, e leva cerca de 40 % da vazão desta máquina de 4 vCPU (Envoy, gate e WAF dividem a máquina). Só CPU (`go test -bench Inspect`, sem rede): 0,37 ms num GET limpo e 1,0 ms num corpo JSON pequeno. Aplicar a exclusão dos cabeçalhos de prova por requisição com `ctl`, em vez de uma vez na carga, custava 1,0 ms por GET (um quarto da CPU); por isso a exclusão é um `SecRuleUpdateTargetByTag` na carga (BK-WAF14).

Notas: o bench chama o Envoy por IP, então a regra 920350 do CRS ("cabeçalho Host é um endereço IP numérico") casa e registra em toda requisição, o que um nome de host de verdade não faz; os números são um teto. A linha da variante A é o filtro `coraza-proxy-wasm` (TinyGo, V8, CRS 4.14) medido do mesmo jeito antes de ser rejeitado (S-0021).

## 7. Testes

- `go test -tags no_fs_access ./waf` em `go/`: configuração, inspetor (ataques bloqueados, tráfego limpo e cabeçalhos de prova liberados, corpo grande recusado, monitor informa o que bloquearia, log sem valores, falha fechada, payload depois do milésimo argumento, contagem de argumentos, aninhamento profundo, multipart sem tamanho, cabeçalhos de parte demais, recusas de várias faixas e de nome curto 8.3 nos dois modos), `ext_proc` por gRPC (só cabeçalhos, corpo guardado, corpo em pedaços recusado, troca de modo), prontidão (3 dias, mínimos, falsos positivos, tráfego de ataque ignorado, cota por origem, troca de regras, espera, expiração, sem rebaixamento automático, pisos da política) a checagem de deriva do Envoy e a checagem de que todo cluster de aplicação protegida fica só em HTTP/1.1 (modelo de produção, `apps.sh`, configuração de referência).
- `deploy/waf/smoke.sh`: Envoy e `possessio-waf` de verdade em enforce, em monitor e com o WAF parado (15 casos).

## 8. Fora do escopo e próximos passos

Inspeção da resposta (vazamento de dados) fica de fora, como no guard.pt-BR.md §2. Próximos: checagem do BK-WAF13 no `doctor`; testes diferenciais da leitura de corpo do WAF contra a checagem de ambiguidade do guard (ST-138); exclusões por rota assinadas no pacote de política (BK-R).
