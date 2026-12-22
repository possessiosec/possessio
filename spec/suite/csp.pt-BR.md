# Proteção do lado do navegador: CSP adaptativa e integridade de script (`BK-CP`)

[English](csp.md) · **Português (Brasil)**

> Rascunho 0.1.0 · desenho e código (`go/csp`, `go/cmd/possessio-csp`). Decisão: [S-0054](adr/S-0054-csp.pt-BR.md) (proposto). Relacionados: [page-insertion.pt-BR.md](page-insertion.pt-BR.md) (S-0035: a borda só acrescenta ao HTML, nunca script), [waf.md](waf.md), [edge.pt-BR.md](edge.pt-BR.md). Onde as duas línguas divergirem, vale o inglês.

## 1. Por quê

O WAF barra a injeção na entrada e o gate prova quem está pedindo. Nenhum dos dois protege o navegador do que o servidor legado devolve. Se um arquivo do servidor legado é alterado, ou uma página reflete um script, o navegador o executa com a sessão do usuário. Nada na suíte ficava entre esse script e o usuário.

A borda vê toda página e todo script na saída, então pode fazer duas coisas que a aplicação legada não pode ser mudada para fazer:

- **Dizer ao navegador o que a página pode carregar e executar** (Content Security Policy), aprendido da aplicação e aprovado por um operador, para que o próprio navegador recuse um script injetado.
- **Conferir cada script com a versão aprovada** antes que chegue ao navegador, para que um script alterado no servidor seja recusado na borda, mesmo vindo da própria origem da aplicação, por onde uma lista de origens o deixaria passar.

Nenhuma das duas muda um byte da página. CSP é um cabeçalho; a integridade de script lê o script e o repassa intacto ou o recusa.

## 2. Onde roda (`BK-CP7x`)

| ID | Regra |
| --- | --- |
| BK-CP70 | O `possessio-csp` é um servidor `ext_proc` do Envoy, filtro `possessio.csp`, entre o WAF e o gate. Na ida responde ao endereço de relatórios antes do gate; na volta vê a resposta da aplicação legada depois do gate. |
| BK-CP71 | Fora do ar significa recusa (`failure_mode_allow: false`, 503), como no WAF, sempre que a versão em vigor aplica algo; com tudo em observação, veja BK-CP73. O servidor pede corpo ao Envoy só onde precisa (`allow_mode_override`): o corpo do relatório, as páginas de rota em aprendizado e os scripts de rota conferida. O resto custa uma ida e volta de cabeçalhos. |
| BK-CP72 | O salto do ext_proc é mTLS com chamadores SPIFFE fora do loopback (BK-H50), como no WAF e no gate. |
| BK-CP73 | A escolha é por aplicação, no host virtual dela (`ExtProcPerRoute` com `overrides.failure_mode_allow`, Envoy 1.36): enquanto nenhuma rota dela barra, `true`, e sem o serviço a página dela passa sem o cabeçalho, já que nada seria bloqueado; assim que uma aplica política, confere scripts em `enforce`, ou os confere em `monitor` com a lista da central não vazia (BK-CP92), `false` (503). Uma aplicação que barra não derruba as outras junto com o serviço. O filtro em si fica `false` quando alguma aplicação barra, para host virtual fora da política. O `possessio-csp edge` calcula a escolha pela versão em vigor; o `start.sh` a aplica a cada subida, e o `csp.sh approve`, `rollback` e `edge` a aplicam na hora (pelo `start.sh`, que recria o Envoy). O `apps.sh csp-edge` deixa a marca `envoy-recreate.pending` antes de trocar o arquivo, e o `start.sh` só a tira depois de recriar o Envoy: uma subida que falhou não deixa o Envoy na borda velha. Uma versão automática (`csp-auto`, sem rede) não alcança o host: a console mostra "política em vigor ≠ modo da borda", com o comando, até um `csp.sh edge` ou o próximo `start.sh`. |
| BK-CP74 | Na instalação padrão o `csp` tem só a rede da borda, sem porta publicada, e lê o repositório sem poder escrever; o `csp-auto` não tem rede, e só escreve no repositório enquanto `POSSESSIO_CSP_PROMOTE` não for `off`. Os dois rodam sem root, sem capabilities e com sistema de arquivos só leitura. |

## 3. Política, versões e aprovação (`BK-CP0x`, `BK-CP5x`)

| ID | Regra |
| --- | --- |
| BK-CP01 | Um arquivo de política lista aplicações por host, cada uma com rotas por prefixo de caminho (o mais longo vence). Uma rota tem política `enforce`, `reportOnly` ou as duas (o passo usual: a política atual aplicada e a próxima só relatada). |
| BK-CP02 | O arquivo é lido de forma estrita: chave repetida, campo desconhecido e diretiva desconhecida são recusados. |
| BK-CP03 | Um valor de política tem até 4 KiB de ASCII imprimível, sem vírgula (a vírgula começa uma segunda política) e sem aspas soltas; cada diretiva uma vez. |
| BK-CP04 | Política aplicada que mantém `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'`, `*`, `http:`, `https:`, `data:` ou `blob:` como fonte de script é recusada, a menos que a rota diga o dono e o motivo (`unsafeAccepted`). Política só de relatório pode tê-los: não bloqueia nada. |
| BK-CP05 | O destino dos relatórios é um caminho fixo sob `/__possessio/` (padrão `/__possessio/csp-report`). |
| BK-CP50 | As versões ficam na máquina da borda: `versions/<n>.json` (nunca reescrito), `current` e `history.jsonl`. |
| BK-CP51 | `possessio-csp approve -by -reason` valida um arquivo e o guarda como a próxima versão, que entra em vigor em até 5 s. O número escrito no arquivo é substituído. |
| BK-CP52 | `possessio-csp rollback -by -reason` volta à versão que vigorava antes da atual. Aprovação empilha, rollback desempilha: dois rollbacks voltam duas versões. |
| BK-CP53 | Cada linha do histórico leva o SHA-256 da versão e da linha anterior. O servidor só aplica uma versão se ela for o topo do histórico refeito e o arquivo ainda tiver o resumo aprovado; senão mantém a versão em vigor e alarma. Na partida, sem versão válida, não sobe. |
| BK-CP54 | O `serve` só lê o repositório. Quem escreve é o operador (`approve`, `rollback`) e o `possessio-csp auto`, sob BK-CP80..CP92, cada versão com autor e motivo. |
| BK-CP55 | `possessio-csp seed -app id=host,…` acrescenta cada aplicação que nenhuma versão cobre ainda, com uma rota `/`: a base estrita como relatório, aprendizado ligado, scripts desligados. Nunca aplica, nunca muda nem remove o que existe, e não escreve nada quando não há o que acrescentar. |
| BK-CP56 | Quem escreve no repositório trava o diretório. O `auto` só aprova a partir da versão sobre a qual decidiu; se um operador a mudou no meio, a rodada é descartada e decidida de novo. |
| BK-CP57 | O `deploy/container/csp.sh` é o comando do operador na instalação em contêiner: `status`, `draft`, `approve` e `rollback` rodam num contêiner descartável da imagem verificada, sem rede, com a conta do serviço. |

## 4. Os cabeçalhos (`BK-CP1x`)

| ID | Regra |
| --- | --- |
| BK-CP10 | A borda acrescenta `Content-Security-Policy` e `Content-Security-Policy-Report-Only`; nunca troca nem remove as da aplicação. O navegador aplica todas as políticas presentes, então a da borda só pode apertar. |
| BK-CP11 | Cada política ganha `report-uri` e `report-to` apontando para a borda, a menos que já nomeie os seus, e a resposta ganha `Reporting-Endpoints`. Com `report-to` o Chromium usa só a Reporting API, que só entrega por HTTPS; em produção a borda é sempre HTTPS. |
| BK-CP12 | Os cabeçalhos vão só em documentos HTML (`text/html`, `application/xhtml+xml`), com qualquer status (página de erro também reflete script). Scripts iniciados como worker não recebem política da borda. |

## 5. Relatórios (`BK-CP2x`)

| ID | Regra |
| --- | --- |
| BK-CP20 | `POST /__possessio/csp-report` em qualquer host servido pela borda é respondido pela borda (204) e nunca chega ao gate nem à aplicação legada. Outros métodos recebem 405. |
| BK-CP21 | Limites: corpo até 16 KiB, no máximo 20 relatórios por lote da Reporting API, 20 relatórios de rajada por endereço de cliente recarregados a um a cada 2 s, 400 de rajada para todos. Acima disso: 413 ou 429 e um evento `csp.report.dropped`: o primeiro de cada motivo no minuto sai na hora, os outros viram uma contagem. O Envoy de referência tem rota própria para o endereço, com buffer de 16 KiB, então corpo maior é recusado antes de chegar ao `possessio-csp`, com ou sem `content-length`. Essa rota não passa pelo WAF nem pelo gate, que não têm o que conferir ali, e tem balde de taxa próprio: página que manda muitos relatórios não gasta o limite de quem navega. O corpo só é lido pelo parser estrito (`jsonstrict`), nunca pelo `encoding/json`: membro repetido ou desconhecido, tipo errado, dado depois do valor e UTF-8 inválido recusam o relatório (400). Outros tipos de relatório num lote da Reporting API são pulados sem ler o corpo. O log de eventos, os arquivos de estado e o repositório de versões são lidos do mesmo jeito. |
| BK-CP22 | Minimização: query string e fragmento são descartados; URL de fora fica só com a origem, URL da mesma origem só com o caminho, cortado no primeiro `;` (`jsessionid` e outros parâmetros de caminho) e com cada segmento que parece token (24 caracteres ou mais, ou 16 ou mais em hex, ou em base64 com dígitos) trocado por `:token`; o caminho da página no inventário também; amostra de script, referrer, cópia da política e user agent nunca são guardados. Relatórios sobre hosts que a borda não protege não são gravados. |
| BK-CP23 | Relatório é sinal que qualquer um pode forjar. Nunca autoriza uma fonte e nunca muda uma política. |
| BK-CP24 | Uma violação é escrita uma vez; as repetições são contadas e escritas num resumo por minuto (`csp.violation.repeat`). A tabela é limitada; além dela, violações novas são contadas como descartadas. |

## 6. Aprendizado e candidata (`BK-CP4x`)

| ID | Regra |
| --- | --- |
| BK-CP40 | Nas rotas com `learn`, a borda lê cada página HTML com o tokenizador do time do Go, sem alterá-la, e registra o que ela carrega ou executa: scripts externos, hashes de scripts e estilos inline, folhas de estilo, imagens, frames, destinos de formulário, objetos, `<base>`, tratadores de evento inline, links `javascript:` e política em `<meta>`. |
| BK-CP41 | Páginas e scripts são lidos até `maxScriptBytes` (padrão 2 MiB). Acima disso, o inventário da página fica marcado como parcial. |
| BK-CP42 | `possessio-csp candidate` transforma o log numa candidata por rota: uma base estrita (`default-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'self'`…) mais cada fonte de fato observada, com a origem (página ou relatório), quantas vezes e desde quando. |
| BK-CP43 | A candidata é proposta. `candidate -as-policy` imprime a versão em vigor com cada candidata como política report-only da rota; o operador revisa e aprova como qualquer versão. Passar a `enforce` é sempre uma aprovação. Nas rotas com `promote: manual` é o único caminho para `enforce`. |
| BK-CP44 | `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'` e curingas nunca são propostos. Tratadores de evento inline, links `javascript:` e atributos de estilo aparecem como notas: aplicar a política os quebra, e o operador decide (estilo é risco menor que script). |
| BK-CP45 | Caminho de script visto com mais de um resumo durante o aprendizado vai para conflito, não para a proposta: um servidor comprometido pode ter servido um script alterado durante a janela de aprendizado. |
| BK-CP46 | Contaminação: um item só entra no inventário depois que `learnClients` endereços de cliente distintos (padrão 2) o receberam, e um pedaço da página cujo texto veio do alvo do pedido (caminho e query, decodificados) nunca é aprendido. Uma injeção refletida, vista só pelo atacante e copiada da URL, não vira hash aprovado. |
| BK-CP47 | As páginas guardadas para leitura usam no máximo `-learn-max-bytes` ao todo (padrão 16 MiB). Acima disso a página passa sem ser lida e o inventário dela é marcado parcial. A página é inspecionada depois de a resposta ir ao Envoy, então a leitura não a atrasa, e as tabelas do que foi visto são limitadas. |

## 7. Integridade de script (`BK-CP3x`)

| ID | Regra |
| --- | --- |
| BK-CP30 | Por rota, `scripts.mode` é `off`, `monitor` ou `enforce`, com `approved` ligando o caminho do script (sem query) a um ou mais resumos SHA-256 do conteúdo. |
| BK-CP31 | Em `enforce` o Envoy segura o script inteiro (buffered) e a borda só o repassa se o resumo estiver aprovado. A rota que serve scripts precisa de buffer de pelo menos `maxScriptBytes`. |
| BK-CP32 | Em `monitor` o script é lido enquanto passa e repassado intacto; as diferenças são registradas. |
| BK-CP33 | Script alterado (`script.changed`), não listado (`script.unlisted`, a menos que `unlisted: "allow"`) e o que a borda não consegue ler inteiro (`script.unverifiable`) são recusados com 403 em `enforce` e registrados nos dois modos, uma vez por caminho, resumo e versão. |
| BK-CP34 | O resumo é do conteúdo decodificado. A borda lê identidade, gzip e deflate e reduz o `Accept-Encoding` do pedido a esses, para que o legado não responda com brotli ou zstd, só onde lê a resposta: todo pedido de rota que recusa script não verificável (scripts em `enforce`, ou em `monitor` com a lista da central); no resto, nas rotas conferidas ou em aprendizado, só scripts e, nas rotas em aprendizado, páginas, reconhecidos pelo `Sec-Fetch-Dest` ou, sem ele, pela extensão do caminho. Imagens, estilos, fontes e chamadas de API mantêm o `Accept-Encoding` do navegador. |
| BK-CP35 | Vários resumos por caminho são aceitos enquanto uma versão nova da aplicação entra; o antigo sai na aprovação seguinte. |
| BK-CP36 | A integridade de script é a defesa contra arquivo alterado no servidor legado. CSP sozinha não a substitui: o arquivo vem da própria origem da aplicação, que toda política útil permite. |

## 8. Visibilidade (`BK-CP6x`)

| ID | Regra |
| --- | --- |
| BK-CP60 | Eventos (JSONL, arquivo `0600`, girado em `-events-max-bytes`): `csp.violation`, `csp.violation.repeat`, `csp.report.dropped`, `csp.inventory`, `script.seen`, `script.changed`, `script.unlisted`, `script.unverifiable`, `script.denied`, `csp.route.clients`, `csp.policy.version`, `csp.policy.alarm`. |
| BK-CP61 | A console mostra a versão em vigor e o histórico, as rotas e seus modos, as violações por rota e fonte bloqueada, os scripts recusados ou alterados a candidata, e a promoção automática e a assinatura (BK-CP84, BK-CP93). Nunca aprova: a aprovação roda na máquina da borda. |

## 9. Promoção automática e assinatura (`BK-CP8x`, `BK-CP9x`)

Como uma rota sai do report-only: sozinha depois de uma janela limpa, na hora quando a implantação está sob ataque, ou por um operador nas rotas marcadas `manual`. O que a borda descobre sobre itens comprometidos é compartilhado com a central dos assinantes, como serviço de assinatura.

| ID | Regra |
| --- | --- |
| BK-CP80 | Cada rota tem `promote`: `auto` (padrão) ou `manual`. O `possessio-csp auto` é um processo à parte, com escrita no repositório; o `serve` continua só lendo. Toda versão automática entra no histórico com o autor `possessio-csp auto` e o motivo, e se desfaz com `rollback` como qualquer outra. |
| BK-CP81 | Janela limpa, fora de ataque. Uma rota em aprendizado vai para `enforce` quando (a) o aprendizado, contado do primeiro evento da rota nos logs lidos, durou `auto.minDays` (padrão 14, mínimo 7), (b) a candidata não mudou, sem fonte nova nem resumo de script novo, por `auto.quietDays` (padrão 7), e (c) ao menos `auto.minClients` endereços de cliente distintos (padrão 50) carregaram as páginas dela (`csp.route.clients`). Nenhuma norma fixa essa janela: a prática é manter report-only até os relatórios pararem de mostrar recursos legítimos. Duas semanas cobrem dois ciclos semanais (páginas, rotinas e relatórios semanais); quem tem páginas mensais sobe `minDays` para 35. Log perdido na rotação encurta o que é lido e só atrasa a promoção. |
| BK-CP82 | Fora de ataque, a rota não é promovida enquanto aplicar quebraria algo: tratador de evento inline ou link `javascript:` nas páginas, `eval` relatado por um navegador numa diretiva de script, ou script visto com mais de uma versão. Ela aparece como "precisa de operador". Pedaço refletido nunca conta (BK-CP46), então um link forjado não segura a rota. |
| BK-CP83 | Sob ataque (a postura da camada de runtime do possessio-l7 é `paranoia`, lida com `-posture-root`), toda rota automática ainda em aprendizado é promovida na primeira rodada, só com o que foi visto pela primeira vez antes do início do ataque menos `auto.attackLookbackMinutes` (padrão 60; 0 permitido). O que apareceu depois fica de fora e é listado. Rota sem nada aprendido recebe a base da mesma origem. Sob ataque, o que quebraria não segura a promoção. Camada nunca escrita desde que o `auto` subiu é uma pilha ainda subindo e não conta como ataque; a que foi lida e depois some, conta. A versão promovida fica depois do fim do ataque; o operador desfaz com `rollback`. |
| BK-CP84 | Cada rodada grava `<state>/auto-status.json`: a versão, se a implantação está sob ataque e desde quando, o estado de cada rota (promovida, pronta e só proposta (BK-CP86), aguardando com a data mais cedo, precisa de operador, manual, aplicada) e a assinatura. A console mostra. |
| BK-CP85 | O `possessio-csp auto` lê o log de eventos aos poucos e atravessa a rotação; linha incompleta espera a próxima rodada. |
| BK-CP86 | `auto -propose` faz as mesmas rodadas sem mudar a versão: a rota que seria promovida aparece como `ready`. Sem `-propose`, a rota cuja versão automática um operador desfez fica à espera do operador e não é promovida de novo sozinha. Com `-propose` a lista da central (BK-CP92) também é só proposta: o `auto-status.json` mostra quantos resumos esperam (`subscription.proposed`), e um operador os aprova. |
| BK-CP90 | Indicadores de comprometimento, classificados pela própria borda: script aprovado cujo conteúdo mudou (`script.changed`), script da lista da central servido pelo legado (`script.denied`) e origem de fora bloqueada ao menos 5 vezes por política aplicada em diretivas de script, conexão, frame ou formulário. Violação em report-only e esquemas de extensão nunca contam. O indicador leva só tipo, valor (SHA-256 do script ou a origem), diretiva, motivo, contagem e primeira e última vez: nenhuma aplicação, rota, caminho, página ou cliente. |
| BK-CP91 | Indicadores são serviço de assinatura. Com token de licença (`-license-file`, o token guardado pelo gerenciador de licença), o `possessio-csp auto` os classifica e envia por POST a `-central-url`, em mTLS com o certificado do sync e o token no cabeçalho `possessio-license`; a central confere o direito (BK-LC33). Sem token nada é classificado, guardado ou enviado, e a proteção em si não muda. Indicador não enviado espera em `<state>/indicators.pending.json` (no máximo 10 000). |
| BK-CP92 | A lista da central. `-feed` aponta um arquivo `{"v":1,"deniedScripts":[…]}` entregue pelo canal assinado do plano de controle. Resumo novo vira versão com `deniedScripts`, e script com um deles é recusado (403) em toda rota que confere scripts, em `monitor` como em `enforce`. Enquanto a lista não está vazia, as rotas em `monitor` seguram o script como em `enforce`. Só com assinatura. |
| BK-CP93 | A console mostra se a assinatura está ativa, quantos indicadores foram enviados e quantos esperam, e quantos scripts da lista foram recusados. |

## 10. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
| --- | --- | --- | --- | --- |
| ST-640 | Script alterado no servidor legado roda no navegador de todos | Resumo de cada script conferido na borda; recusado em `enforce` | BK-CP30..CP36 | Baixo nas rotas conferidas; Alto onde `scripts.mode` é off |
| ST-641 | Injeção refletida ou persistente executa script na página | CSP aprovada sem `'unsafe-inline'`; script inline só por hash | BK-CP04, BK-CP10 | Médio (gadgets no código permitido, páginas deixadas em report-only) |
| ST-642 | Script injetado manda dados para fora | `connect-src`, `img-src`, `form-action` só para destinos observados | BK-CP42 | Médio (CSP não fecha todo canal, como navegação) |
| ST-643 | A janela de aprendizado é envenenada para o script do atacante ser proposto | Limiar de clientes distintos, filtro de reflexo, conflito não proposto, aprovação do operador, notas do que nunca é proposto | BK-CP43..CP46 | Médio (injeção persistente vista por muitos clientes no aprendizado depende da revisão do operador) |
| ST-644 | Enxurrada de relatórios enche o disco ou esconde relatórios reais | Limites de tamanho e taxa, deduplicação com contagem, recusas contadas, tabelas limitadas, log girado | BK-CP21, BK-CP24, BK-CP60 | Baixo |
| ST-645 | Relatórios forjados empurram uma fonte para a política | Relatório é sinal; candidata é proposta; aprovação por uma pessoa | BK-CP23, BK-CP43 | Baixo |
| ST-646 | Relatórios vazam dado pessoal (token em URL, amostra de script) | Minimização antes de gravar | BK-CP22 | Baixo |
| ST-647 | Uma política quebra a aplicação | Report-only primeiro, candidata a partir das páginas da própria aplicação, aprovação, rollback num comando | BK-CP43, BK-CP52 | Médio |
| ST-648 | Arquivo de política editado no lugar, ou `current` apontando para outra versão, enfraquece a proteção em silêncio | Histórico encadeado por SHA-256, resumo conferido antes de aplicar, alarme e versão em vigor mantida | BK-CP53 | Baixo (root na máquina da borda reescreve tudo; endurecimento do host, S-0053) |
| ST-649 | A borda deixa de repassar scripts (codificação não verificável, tamanho, falha) | Codificações reduzidas, limite de tamanho com buffer próprio da rota, `monitor` primeiro, 503 na falha como no WAF | BK-CP31, BK-CP34, BK-CP71 | Médio (em `enforce` o script não verificável é recusado de propósito) |
| ST-650 | O tokenizador vira alvo de HTML forjado | Só leitura, teto de tamanho, fuzz na CI; a página é repassada aconteça o que acontecer | BK-CP40, BK-CP41 | Baixo |
| ST-651 | Injeção de cabeçalho pelo valor da política | ASCII imprimível, sem vírgula nem aspa solta, só diretivas conhecidas | BK-CP03 | Baixo |
| ST-652 | Um atacante paciente alimenta a janela limpa para a promoção automática levar a fonte dele | Duas semanas, uma semana sem mudança, 50 clientes distintos, limiar de clientes por item, filtro de reflexo, conflito e o que quebraria esperam o operador, histórico e rollback | BK-CP46, BK-CP81, BK-CP82 | Médio (injeção persistente vista por muitos clientes durante semanas; `promote: manual` nas rotas mais sensíveis) |
| ST-653 | A promoção sob ataque quebra a aplicação ou leva o script do atacante | Só o que foi visto antes do ataque menos a margem; o resto é listado; rollback | BK-CP83 | Médio (quebra aceita sob ataque; injeção mais antiga que a margem) |
| ST-654 | Uma postura forjada força a promoção, ou a desliga | A postura vem da camada de runtime do operador, escrita pelo sync verificado (BK-O10), nunca de pedido; arquivo já lido que some ou fica ilegível conta como ataque, o que só aperta | BK-CP83 | Baixo |
| ST-655 | Indicadores vazam dado do cliente para a central ou para outros assinantes | Só resumo ou origem, nunca aplicação, caminho, página ou cliente; mTLS; só com assinatura | BK-CP90, BK-CP91 | Baixo (uma origem mostra um terceiro que a página do cliente foi levada a carregar) |
| ST-656 | Uma lista da central envenenada recusa os scripts da própria aplicação | Só resumos, nunca origens nem caminhos; entregue pelo canal assinado; uma versão por mudança, com histórico e rollback; recusas contadas na console | BK-CP92 | Médio (uma central comprometida pode negar os scripts que listar) |
| ST-1156 | A primeira política da instalação padrão bloqueia uma aplicação que ninguém revisou | A versão inicial é só de relatório, nunca aplica e nunca mexe no que existe | BK-CP55 | Baixo |
| ST-1157 | A promoção automática volta logo depois de o operador desfazê-la, e a aplicação continua quebrada | Rota desfeita por uma pessoa fica retida; `POSSESSIO_CSP_PROMOTE=off` deixa toda promoção com o operador | BK-CP86 | Baixo |
| ST-1158 | Duas escritas simultâneas no repositório perdem uma aprovação ou quebram a cadeia do histórico | Trava no diretório; o `auto` só aprova a partir da versão que leu | BK-CP56 | Baixo |
| ST-1159 | Páginas grandes pedidas ao mesmo tempo esgotam a memória do serviço | Teto dos bytes guardados; acima dele a página passa sem ser lida; limite de memória do contêiner | BK-CP41, BK-CP47 | Baixo (o aprendizado fica mais lento sob carga) |
| ST-1160 | Uma pilha ainda subindo parece sob ataque e aplica sem nada aprendido | Postura nunca escrita não é ataque | BK-CP83 | Baixo (apagar a camada antes da primeira leitura esconde um ataque até o próximo sync) |
| ST-1161 | O serviço fora do ar derruba as páginas junto, ou uma política aplicada deixa de ser enviada em silêncio | Por aplicação: aberto só enquanto nada dela barra, 503 no resto; aplicado a cada subida e a cada `csp.sh approve` ou `rollback`; uma marca faz a subida seguinte recriar o Envoy se uma falhou | BK-CP71, BK-CP73 | Baixo (depois de uma promoção automática a borda mantém a escolha anterior, apontada na console, até um `csp.sh edge` ou o próximo `start.sh`) |
| ST-1162 | Um contêiner `csp` comprometido lê ou muda páginas de todas as aplicações | mTLS só a partir do Envoy, rede interna sem saída, repositório só leitura, sem root nem capabilities; o Envoy o deixa mudar cabeçalhos, nunca o roteamento | BK-CP72, BK-CP74 | Médio (ele vê cabeçalhos de resposta e páginas em aprendizado, e poderia responder no lugar da aplicação) |

## 11. O que fica de fora

- **Reescrever a página para pôr nonce** nos scripts inline confiáveis. Mudaria os bytes da página, o que o S-0035 proíbe para tudo que não seja comentário, link e campo oculto acrescentados, e um nonce posto em todo script autorizaria também os injetados. Scripts inline são permitidos por hash. O que se perde: script inline cujo texto muda a cada resposta (um token, o nome do usuário, um horário escrito nele) não tem hash estável, então aquela página não chega a `enforce` sem a aplicação levar o script para um arquivo ou o operador aceitar `'unsafe-inline'`; e sem nonce nem hash nos scripts externos não há `'strict-dynamic'`, então a política lista origens, que um gadget num host permitido consegue contornar. Contra servidor comprometido o nonce não ajudaria: é o servidor que o emite.
- **Atributos de Subresource Integrity** na página, pelo mesmo motivo. A integridade de script na borda cobre os scripts da própria aplicação. O que se perde: script de terceiro carregado de outra origem (CDN, analytics, chat) fica limitado só pela origem; se esse fornecedor for comprometido, o navegador roda o script alterado. A lista da central (BK-CP92) recusa resumo comprometido conhecido só quando o script passa pela borda. Contra servidor comprometido o SRI também não ajudaria: o atacante muda a página e o hash juntos.
- **`'strict-dynamic'` e Trusted Types**: possíveis depois, por aplicação, quando a cadeia de confiança dos scripts dela for conhecida.
- **Workers**: a borda não põe política em scripts de worker.
- **Injeções no corpo do pedido** (persistidas por um POST): o filtro de reflexo só lê o alvo do pedido; restam o limiar de clientes distintos e a revisão do operador.

## 12. Instalação padrão (`BK-CP55`, `BK-CP57`, `BK-CP73`, `BK-CP74`)

A pilha de produção sobe o `csp` (o servidor `ext_proc`) e o `csp-auto` (`possessio-csp auto`), e o `start.sh` põe o filtro na borda que o `apps.sh` gerou. Um `envoy.yaml` escrito à mão fica como está, e a pilha avisa.

| `host.env` | Efeito |
| --- | --- |
| `POSSESSIO_CSP=on` (padrão) | Observação: cabeçalho só de relatório nas páginas de cada aplicação do `apps.env`, aprendizado, nada bloqueado |
| `POSSESSIO_CSP=off` | Nenhum dos dois serviços roda, o filtro sai da borda e a console diz isso |
| `POSSESSIO_CSP_PROMOTE=attack` (padrão) | Promoção automática depois da janela limpa (BK-CP81) e, sob ataque, na hora (BK-CP83) |
| `POSSESSIO_CSP_PROMOTE=window` | Promoção automática só depois da janela limpa (BK-CP81) |
| `POSSESSIO_CSP_PROMOTE=off` | O `csp-auto` só diz quais rotas estão prontas; quem aprova é o operador |
| `POSSESSIO_CSP=off` (qualquer valor da promoção) | O `csp-auto` não roda e a política fica só leitura |

Rode o `deploy/hardening/compose/start.sh` depois de mudar; o Envoy só é recriado quando o arquivo da borda mudou.

Por que a promoção é automática por padrão: uma política que só relata não protege ninguém, e a maioria das instalações nunca aprova uma à mão. O que isso custa, e o que limita: numa aplicação que escreve o nome do usuário ou um token num script inline, a borda não tem o que aprender ali (BK-CP46), então a janela pode fechar limpa e aplicar ainda quebra a página; uma versão nova da aplicação depois da promoção traz scripts que ninguém aprovou; e quem conseguir pôr a borda na postura de ataque faria uma rota sem nada aprendido bloquear tudo de fora da própria origem (a postura só vem da sincronização verificada, ST-654). Rota marcada `promote: manual` nunca é promovida; o `csp.sh rollback` desfaz uma versão automática e deixa essa rota retida para o operador (BK-CP86); `POSSESSIO_CSP_PROMOTE=off` volta a aprovação à mão para todas as rotas. Uma instalação atualizada de uma versão com a promoção desligada passa a promover no próximo `start.sh`, a não ser que o `host.env` diga `off`.

Para revisar e aplicar, na máquina da borda:

```sh
cd /opt/possessio/current/deploy/container
sudo ./csp.sh status
sudo ./csp.sh draft >rascunho.json     # a versão em vigor com o que foi aprendido, só como relatório
sudo ./csp.sh approve rascunho.json "quem" "por quê"
sudo ./csp.sh rollback "quem" "por quê"
```

Para aplicar, passe o valor de `reportOnly` da rota para `enforce` no rascunho. O `approve` e o `rollback` põem a borda no modo correspondente (pelo `start.sh`), para a borda recusar em vez de deixar a página daquela aplicação passar quando o serviço estiver fora (BK-CP73). Depois de uma promoção automática, rode `sudo ./csp.sh edge`; a console diz quando é preciso.

O que a observação muda nas páginas: cada resposta HTML de uma aplicação ganha `Content-Security-Policy-Report-Only` e `Reporting-Endpoints` (BK-CP11), que mandam o navegador relatar em `/__possessio/csp-report` no mesmo host; nada é bloqueado.

Limites desta instalação: a integridade de script fica em `off`, porque `enforce` segura o script inteiro e as rotas geradas têm o buffer padrão do Envoy, de 1 MiB. Aplicação em porta diferente de 443 e 8443 precisa do `host:porta` na política. Medido no Envoy de produção, num notebook, com página de 116 bytes: a mediana foi de 1,0 ms para 1,7 ms e o percentil 99 de 1,9 ms para 3,3 ms; 60 páginas simultâneas de 1,4 MB levaram o serviço a 38 MiB dos 80 MiB.

## 13. Laboratório

`deploy/lab/csp/lab.sh` roda uma página legada vulnerável de propósito (injeção refletida e uma chave que altera o script dela como faria um invasor), o `possessio-csp`, o Envoy e o Chromium:

| Passo | Passa quando |
| --- | --- |
| A. Aprendizado em report-only | Nada é bloqueado; o script injetado roda e o relatório dele chega; o script injetado não é aprendido |
| B. Candidata aprovada em `enforce` | A página legítima funciona (o script dela e o inline rodam); o script injetado e o tratador de evento injetado são bloqueados; o relatório de bloqueio chega |
| C. Script alterado no servidor legado | A borda o recusa com 403; o código que lê o cookie nunca roda; `script.changed` registrado |
| D. Rollback | A versão anterior volta a valer em até 5 s |
| E. Sob ataque | Com a postura em `paranoia`, o `possessio-csp auto` promove a rota em aprendizado na primeira rodada; a página legítima continua funcionando e o script e o tratador injetados são bloqueados |
