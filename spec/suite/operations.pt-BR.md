# Operação da máquina da proteção: capacidade, cotas de disco, alertas e atualização com volta automática

[English](operations.md) · **Português (Brasil)**

> Decisão: [S-0047](adr/S-0047-operations.pt-BR.md). Código: `go/ops` (`capacity`, `quota`, `alert`, `rollout`), `go/cmd/possessio-ops`, `deploy/hardening/capacity.conf`, `deploy/container/install.sh` (`detect_capacity`) e as telas Início, Armazenamento e Atualizações da console. Complementa [continuous-update.pt-BR.md](continuous-update.pt-BR.md) (S-0012) no lado do servidor.

## 1. Por quê

Uma proteção que trava porque o disco encheu, que não cabe na máquina na hora de rodar a versão nova ao lado da atual, ou que atualiza e derruba a aplicação protegida sem ninguém saber, vira o incidente que devia evitar. Este documento junta quatro coisas que respondem a isso:

1. o instalador e o agente de operação calculam, com as mesmas contas, se a máquina aguenta a pilha, as cotas de dados e um canário completo ao mesmo tempo; se não aguenta, recusam e dizem quanto falta;
2. cada tipo de dado gravado (trilha, transações, WAF, logs, pcap, histórico, cofre do engano, coletor) tem a sua cota no disco e gira pelos arquivos mais antigos; a console mostra a data do registro mais antigo ainda presente e avisa quando o espaço ou o tempo de registro fica curto;
3. alarmes e relatórios saem por e-mail (SMTP com STARTTLS, SMTPS ou relay interno);
4. a atualização no servidor sobe um canário, olha a saúde de verdade (aplicação protegida, gate, borda, erros, latência) e volta sozinha quando ela piora; a versão que precisou voltar fica marcada como ruim e nunca é reinstalada.

## 2. O agente `possessio-ops`

Processo próprio na máquina da proteção. A cada rodada (padrão 1 minuto) ele:

1. mede CPU, memória, carga e disco;
2. aplica as cotas de disco por tipo (§4);
3. roda as sondas de saúde: aplicações protegidas pelo caminho real (gate e borda), o gate e a borda, de cada lado (versão em serviço e canário);
4. conduz a guarda de atualização (§5);
5. calcula os alarmes e manda por e-mail o que mudou (§6);
6. grava `ops-status.json` (modo 0600), que a console lê (§7).

Ele nunca lê corpos de requisição nem o conteúdo dos registros: só tamanhos, datas, contagens, tempos de resposta e versões. Do primeiro registro de um arquivo JSONL, decodifica apenas o campo de tempo (`ts`, `time` ou `timestamp`). Toda remoção de arquivo, decisão de atualização e envio de e-mail vai para a trilha de auditoria do próprio agente (`go/audit`, encadeada e com checkpoints assinados por uma chave só dela).

Comandos:

| Comando | Para quê |
|---|---|
| `possessio-ops capacity -conf capacity.conf -compose base.yaml[,extra.yaml] -data-dir DIR [-mode install\|canary] [-services gate,waf] [-json]` | a mesma checagem do instalador, ou a do canário |
| `possessio-ops run -config ops.json` | o serviço |
| `possessio-ops once -config ops.json` | uma rodada só (diagnóstico) |
| `possessio-ops mail-test -config ops.json` | manda um e-mail de teste |
| `possessio-ops report -config ops.json` | manda o relatório agora |
| `possessio-ops resume -config ops.json -version V -digest sha256:…` | libera uma atualização retida depois de corrigida à mão |

Exemplo de configuração: [`deploy/hardening/ops/ops.example.json`](../../deploy/hardening/ops/ops.example.json). Campos desconhecidos são erro; caminhos precisam ser absolutos e limpos; a senha do SMTP vem de um arquivo, nunca da configuração.

## 3. Capacidade

O perfil é [`deploy/hardening/capacity.conf`](../../deploy/hardening/capacity.conf). Memória e CPU de cada serviço vêm dos limites do compose; o perfil diz só o que o compose não diz: a reserva do sistema, os núcleos mínimos e a mais durante o canário, os serviços de estado compartilhado (Redis, Postgres, telemetria, história do aparelho e CSP, que o canário usa sem copiar, BK-U20), o tamanho de uma versão das imagens e quantas ficam no disco (N, N-1, N-2 e o canário), a reserva final do disco e as cotas por tipo.

Contas da instalação, com o perfil padrão:

| Recurso | Precisa | De onde vem |
|---|---|---|
| Memória | 7,5 GiB (11,5 GiB com o Keycloak) | limites da versão em execução 4,25 GiB + limites do canário sem o estado compartilhado (Redis, PostgreSQL, telemetria, história do aparelho, CSP) 1,25 GiB + reserva do sistema 2 GiB |
| CPU | 3 núcleos | mínimo da pilha 2 + 1 durante o canário |
| Disco livre | 73 GiB | imagens de 4 versões 6 GiB + cotas de dados 63 GiB + reserva final 4 GiB |

Com o engano ativo, que liga por padrão quando cabe (BK-OP06), a conta sobe para 4 núcleos, 8,5 GiB de memória (o engano pede 512 MiB, contados duas vezes por causa do canário) e 75 GiB de disco (a cota de 2 GiB do engano). Abaixo do mínimo da tabela acima, a instalação é recusada. Entre o mínimo e a conta com o engano, a pilha instala sem ele e o instalador diz quanto falta para ligá-lo. O serviço do engano (`possessio-deceive`) ainda não vem na pilha: até vir, `POSSESSIO_DECEIVE` só guarda a decisão, não liga nada, e o instalador e o `possessio-ops capacity` dizem isso.

Antes de cada canário a conta muda: memória disponível agora contra os limites só dos serviços que a versão altera, mais a reserva; disco livre contra uma versão de imagens, mais o que cada cota ainda pode crescer, mais a reserva final.

| ID | Regra |
|---|---|
| BK-OP01 | O instalador (`install.sh check/apply`, `detect_capacity`) e o `possessio-ops` leem o mesmo `capacity.conf` e os mesmos limites do compose e fazem as mesmas contas, com as mesmas mensagens. O teste do instalador e o teste de `go/ops/capacity` conferem os mesmos números. |
| BK-OP02 | Faltando CPU, memória ou disco para a pilha, as cotas e um canário completo, o instalador recusa (bloqueio, sem opção de forçar) e diz, por recurso, quanto tem, quanto precisa, quanto falta e de que parcelas a necessidade é feita. |
| BK-OP03 | Antes de subir um canário, a guarda de atualização refaz a conta para os serviços que a versão altera. Sem recurso, adia a versão, diz a falta exata, audita e manda e-mail; nada muda no que está rodando. |
| BK-OP04 | A cada rodada o agente refaz a conta de um canário da pilha inteira e a console mostra se cabe; não cabendo, sai um aviso antes que uma atualização precise. |
| BK-OP05 | O perfil é lido de forma estrita: chave desconhecida, chave repetida, número fora da faixa, retenção mínima sem cota ou tipo com retenção mínima na ordem de cessão são erro. |
| BK-OP06 | O engano ativo (`possessio-deceive`) vem ligado por padrão quando a máquina, além da pilha e do canário, tem os núcleos (`deceive_cpu_cores`), a memória (`deceive_mem_mib`, em dobro por causa do canário) e o disco das cotas dele (`deceive_quotas`). O resultado fica no `host.env` como `POSSESSIO_DECEIVE=on` ou `off` e no `--json` como `"deceive"`. |
| BK-OP07 | O mínimo da instalação é o da pilha sem o engano. Abaixo dele, a instalação é recusada (BK-OP02). Entre o mínimo e a conta com o engano, a instalação segue com o engano desligado, e o instalador diz, por recurso, quanto falta para ligá-lo. |
| BK-OP08 | `--deceive on` exige o engano: sem folga, a instalação é recusada com o que falta. `--deceive off` desliga sem fazer a conta. O padrão é `auto`. `possessio-ops capacity` responde do mesmo jeito. |

## 4. Cotas de disco por tipo

Tipos do perfil padrão: `trail` (trilha de auditoria e telemetria, retenção mínima de 400 dias), `transactions` (decisões do gate), `waf`, `logs`, `pcap`, `history` (história do aparelho, incluindo a janela de 24 horas), `deceive` (cofre do engano), `collector`, `postgres` e `redis`. Cada tipo aponta para um diretório na configuração do agente; um tipo sem diretório nesta máquina (por exemplo um Postgres externo) não entra na rotação.

Regras, na ordem em que valem:

| ID | Regra |
|---|---|
| BK-OP10 | Cada tipo apaga os seus arquivos inteiros mais antigos até caber na própria cota. O arquivo mais novo de um tipo nunca é apagado, porque o componente pode estar escrevendo nele. |
| BK-OP11 | Cotas e retenções mínimas ficam no `capacity.conf`; diretórios e padrões de nome, no `ops.json`. Um tipo configurado sem cota é erro na partida. |
| BK-OP12 | Para cada tipo o status traz uso e cota, número de arquivos, o registro mais antigo ainda presente (lido do primeiro registro, ou a data do arquivo, marcada como aproximada), o ritmo de gravação por dia e quantos dias a cota guarda nesse ritmo. Abaixo do mínimo do tipo (a retenção mínima, ou 7 dias por padrão, ajustável por tipo), sai o alarme de pouco tempo de registro. |
| BK-OP13 | A reserva final do disco nunca é usada pelas cotas. Quando o espaço livre cai abaixo dela, os tipos descartáveis cedem os seus arquivos mais antigos, na ordem do perfil (`give_order`: pcap, logs, waf, coletor, transações, engano, histórico), mesmo abaixo da própria cota, até a reserva voltar. |
| BK-OP14 | Um tipo com retenção mínima (a trilha, 400 dias) nunca perde um arquivo mais novo que ela, nem pela cota nem pela reserva. Acima da cota ele avança sobre a folga dos outros tipos, com alarme. Depois dos 400 dias gira como os outros. |
| BK-OP15 | Se depois da cessão o espaço livre ainda está abaixo da reserva, o agente cria o arquivo de pausa da captura de pacotes (o gravador de pcap para de gravar enquanto ele existe), dá alarme crítico de retenção em risco e de reserva ameaçada. A captura volta quando o espaço livre passa da reserva com 10% de folga, para não oscilar. |
| BK-OP16 | Só entram arquivos comuns diretamente no diretório do tipo. Links simbólicos e subdiretórios são ignorados; a remoção passa por um `os.Root` do diretório e confere de novo que o nome ainda é um arquivo comum. |
| BK-OP17 | Toda remoção (por cota ou por cessão), pausa e retomada vai para a trilha de auditoria do agente com tipo, arquivo e tamanho. |
| BK-OP18 | O status e os e-mails carregam só tamanhos, datas, contagens e nomes de tipo: nada do conteúdo dos registros. |

## 5. Atualização com guarda de saúde e volta automática

O caminho até a máquina é o de S-0012: imagens assinadas com cosign pela identidade da CI, manifesto de versão assinado por canal, o servidor só faz pull e confere assinatura, identidade e digest antes de baixar. O componente que busca e verifica entrega a versão aprovada à guarda escrevendo `offer.json` (versão, digest e serviços alterados) no diretório da guarda. A guarda decide o resto:

```mermaid
flowchart LR
    O["offer.json<br/>versão verificada"] --> A{"mais nova que a atual?<br/>não marcada ruim?<br/>nenhuma outra em curso?"}
    A -- não --> R["recusada<br/>(auditada, e-mail)"]
    A -- sim --> C{"cabe o canário?<br/>(BK-OP03)"}
    C -- não --> D["adiada com a falta exata"]
    C -- sim --> S["canário 1 → 5 → 25 → 50 → 100 %"]
    S -- "saúde piorou" --> V["volta já<br/>versão marcada ruim"]
    S -- ok --> P["promovida"]
    P --> W{"observação 48 h"}
    W -- "saúde piorou" --> V2["volta para N-1<br/>(pula ruins, depois N-2)"]
    W -- ok --> E["estável"]
    V2 -- "sem versão boa<br/>ou a volta falhou" --> H["retida: alarme crítico,<br/>espera um operador"]
```

| ID | Regra |
|---|---|
| BK-OP30 | A guarda só aceita versão já verificada pelo canal assinado, com digest `sha256:` válido. Recusa a versão que não for mais nova que a em execução (antidowngrade), a marcada como ruim (por versão ou por digest) e qualquer oferta enquanto outra atualização está em curso ou retida. |
| BK-OP31 | O tráfego avança em degraus (padrão 1, 5, 25, 50 e 100 %) com tempo mínimo por degrau (padrão 30 min); no fim, promove e observa por 48 horas antes de declarar estável. |
| BK-OP32 | A volta é imediata quando, do lado do canário (ou, na observação, da versão promovida), a aplicação protegida, o gate ou a borda falham em 3 sondas seguidas. Também volta quando a taxa de erro das sondas passa a de referência em mais de 2 pontos, ou quando o p99 passa 1,5 vez o de referência e mais 50 ms, com ao menos 20 amostras. A referência é o lado em serviço medido na mesma janela; na observação, a base gravada antes do canário. As sondas são do próprio agente, pelo caminho real, e não métricas publicadas pela versão sob teste. |
| BK-OP33 | Depois da promoção a volta vai para N-1; se N-1 estiver marcada ruim, para N-2. Sem versão boa guardada, a guarda fica retida, com alarme crítico, até um operador corrigir e liberar com `resume` (que recusa declarar em execução uma versão ruim). |
| BK-OP34 | A versão que precisou voltar é marcada ruim em `bad.json` (versão, digest, motivo, evidência, degrau) e nunca é reinstalada. A marca é reportada por e-mail na hora e fica registrada como reportada. |
| BK-OP35 | O agente não executa programa nem fala com o runtime de contêiner: cada troca (`canary`, `weight`, `promote`, `rollback`) vira um arquivo de pedido (`request-SEQ.json`, com valores já validados) no diretório de trocas, e o executor da pilha responde com `result-SEQ.json`. Recusa ou falta de resposta no prazo (padrão 10 min) é falha. Se a volta falhar, a guarda fica retida e dá alarme crítico; nunca tenta outra coisa por conta própria. |
| BK-OP36 | Cada decisão (recusa, adiamento, canário, degrau, promoção, estável, volta, marca, retenção, liberação) vai para a trilha de auditoria. Volta, marca, retenção, recusa e adiamento saem por e-mail na hora, fora do ritmo dos alarmes. Estado e lista de ruins são gravados de forma atômica com modo 0600. |

## 6. Alertas e relatórios por e-mail

| ID | Regra |
|---|---|
| BK-OP20 | Três modos: `starttls` (exige STARTTLS antes de qualquer comando, porta 587 ou relay que ofereça), `tls` (SMTPS, porta 465) e `plain-relay` (sem TLS, aceito só para relay interno: o nome precisa resolver só para endereço de loopback ou privado, e não pode ter senha). A senha vem de um arquivo; uma CA própria pode ser informada. |
| BK-OP21 | Em `starttls` o envio nunca cai para texto claro: sem STARTTLS oferecido, falha. O certificado do servidor é conferido (nome e cadeia, TLS 1.2 ou mais). |
| BK-OP22 | Uma mensagem por rodada, só quando algo começou, agravou ou terminou; enquanto um alarme continua, um lembrete a cada 6 horas (ajustável). O assunto diz o servidor e a gravidade. |
| BK-OP23 | No máximo 12 mensagens por hora (ajustável). O que não sai pelo limite é contado e vai, inclusive o que se resolveu, na próxima mensagem permitida. |
| BK-OP24 | Texto de alarme não injeta cabeçalho nem destinatário: valores de cabeçalho perdem quebras de linha e o corpo vai em quoted-printable. Remetente e destinatários são conferidos na partida. |
| BK-OP25 | Alarmes: disco livre (aviso abaixo de 15 %, crítico abaixo de 5 %), memória disponível (10 % e 5 %), carga por núcleo (0,9 e 1,5), latência p99 das aplicações protegidas (500 ms e 2 s), aplicação, gate ou borda fora do ar, falhas nas sondas, reserva do disco ameaçada, pcap pausado, retenção mínima em risco, pouco tempo de registro, cota excedida por retenção, atualização retida, sem recurso para o próximo canário, envio de e-mail falhando e falha de qualquer verificação do agente. Limites ajustáveis no `ops.json`. |
| BK-OP26 | O status é gravado a cada rodada, mesmo parcial quando uma verificação falha, para a console nunca mostrar um status antigo como atual. |
| BK-OP27 | Relatório diário na hora configurada (UTC): saúde, alarmes, latência, versões, versões ruins, máquina e, por tipo, uso, cota, registro mais antigo e dias que a cota guarda. `report` manda na hora; `mail-test` confere o caminho. |

## 7. Console

| ID | Regra |
|---|---|
| BK-OP40 | A console lê `ops-status.json` só para leitura (`-ops-status`), com sessão. Arquivo ausente, ilegível ou com mais de 5 minutos aparece como tal, nunca como dado atual. |
| BK-OP41 | Início é a tela depois da entrada: saúde do ambiente, latência p99 e p50 agora, falhas nas sondas, versão em execução, canário e degrau, alarmes ativos, disco livre, memória disponível, carga por núcleo, tabela de sondas e o estado do envio de e-mail. |
| BK-OP42 | Armazenamento: por tipo, uso e cota, registro mais antigo presente, dias que a cota guarda, ritmo, retenção mínima e marcas de pouco tempo ou acima da cota; reserva final e espaço livre; aviso de pcap pausado. |
| BK-OP43 | Atualizações: versão em execução, guardadas para voltar, fase, espaço para o próximo canário, versões ruins com motivo e se já foram reportadas, e as decisões recentes. |

## 8. Ameaças

| ID | Ameaça | Mitigação | Risco residual |
|---|---|---|---|
| ST-510 | Disco cheio por logs, pcap ou transações trava a proteção | BK-OP10, OP13, OP15, alarmes OP25 | baixo |
| ST-511 | Atacante gera volume para empurrar a trilha e apagar evidências antes de 400 dias | BK-OP14 (trilha intocável antes do prazo), OP13 (descartáveis cedem), OP15 (pcap pausa, alarme crítico) | aceito: com o disco realmente esgotado, perde-se captura nova, nunca trilha dentro do prazo |
| ST-512 | Link simbólico num diretório de dados faz a rotação apagar arquivo fora dele | BK-OP16 | baixo |
| ST-513 | Versão quebrada ou maliciosa volta a ser instalada depois de uma volta | BK-OP34, OP30 | baixo |
| ST-514 | Downgrade para versão antiga e vulnerável | BK-OP30 (antidowngrade), OP33 (só N-1/N-2 boas), BK-U42 | baixo |
| ST-515 | Atualização derruba a aplicação protegida sem ninguém perceber | BK-OP32, OP33, OP36 | baixo |
| ST-516 | Versão sob teste falsifica as próprias métricas para passar no canário | BK-OP32: sondas do agente pelo caminho real, não métricas do workload (BK-U32) | médio: uma versão que só falha em fluxos que as sondas não exercitam passa; as sondas devem cobrir as rotas críticas |
| ST-517 | Rebaixamento do SMTP para texto claro expõe alarmes ou a senha | BK-OP20, OP21 | baixo |
| ST-518 | Texto de alarme injeta cabeçalho ou destinatário | BK-OP24 | baixo |
| ST-519 | Enxurrada de e-mails por alarme oscilando esconde o importante | BK-OP22, OP23 | baixo |
| ST-520 | E-mail parou de sair e ninguém sabe | BK-OP25 (alarme de envio falhando), OP41 (estado na console) | baixo |
| ST-521 | Console mostra status velho ou falso como tudo normal | BK-OP26, OP40 (status velho marcado); arquivo 0600 do mesmo usuário | aceito: quem escreve no diretório de estado do agente controla o que a console mostra |
| ST-522 | Status ou e-mail vaza conteúdo de registros ou dado pessoal | BK-OP18 | baixo |
| ST-523 | Máquina pequena trava no primeiro canário | BK-OP02, OP03, OP04 | baixo |
| ST-524 | Processo local escreve `offer.json` com uma versão não verificada | BK-OP30 confere forma, antidowngrade e lista de ruins; o diretório da guarda é 0700 do usuário do agente | aceito: a assinatura é conferida por quem busca a versão (S-0012); a guarda confia nesse componente |
| ST-525 | O agente de operação, se comprometido, comanda contêineres | BK-OP35: ele só escreve pedidos; quem tem acesso ao runtime é o executor, que valida cada pedido | baixo |
| ST-526 | O engano ativo ligado numa máquina sem folga disputa memória e CPU com o gate e derruba a proteção do legado | BK-OP06, OP07: ele só liga com folga para ele e para o canário dele; sem folga, a pilha instala sem ele | baixo |
| ST-1193 | Depois de um rollback, um serviço que só a versão recusada tinha continua no ar, com o acesso dele a logs e segredos, fora de qualquer versão em uso | BK-OP60 | baixo: remoção que falha sai na saída do executor e o contêiner fica |

ST-527 a ST-529 ficam reservadas para esta frente.

O agente na instalação padrão (§12):

| ID | Ameaça | Mitigação | Risco residual |
|---|---|---|---|
| ST-1180 | O agente passa a rodar em todo host, perto do root, e lê toda pasta de dados: quem o toma lê logs e a trilha assinada | BK-OP55: nenhuma porta aberta, só `CAP_DAC_READ_SEARCH`, só soquete IP, nenhum dispositivo, nenhuma chamada de sistema privilegiada, sistema de arquivos só leitura fora das pastas dele, 128 MiB; binário do pacote assinado; ele lê nomes, tamanhos, datas e o campo de tempo do primeiro registro | baixo |
| ST-1181 | Um serviço ligado por uma atualização apaga registros que o operador guardava | BK-OP56: só mede; além da configuração, a unidade não tem escrita nos dados | baixo |
| ST-1182 | A pasta do status entrega à console mais que o status: a chave da trilha do agente ou o estado da atualização | BK-OP55: pasta própria, do root, com esse único arquivo; a de estado é 0700 e não é montada | baixo |
| ST-1183 | A sonda dá alarme falso em toda instalação (rota em enforce, certificado do operador, servidor que não alcança o próprio endereço público), e o alarme de verdade é ignorado | BK-OP57: 401 e 403 com o corpo JSON do gate são o gate de pé, outra recusa é fora do ar; com visitante direto a sonda vai à borda local e confia no certificado dela | médio: atrás de CDN a sonda depende do caminho público, e uma resposta da própria CDN pode esconder a origem; uma sonda sem prova não distingue um gate que recusa todos, nem um destino fora do ar atrás de rota em enforce |
| ST-1184 | Uma atualização reinicia a guarda enquanto ela espera a troca que pediu, e a volta automática se perde | BK-OP58: com pedido pendente o reinício espera a próxima subida | baixo |
| ST-1185 | Ligar a atualização automática depois, rodando o instalador de novo, apagava do `host.env` a pasta dos segredos e a borda gerada, e a pilha voltava sem elas | BK-OP59: comando próprio, que só mexe nas unidades dele e no `ops.json`; BK-CD80: o instalador conserva o que não é dele, e também o login e o assinante escolhidos antes; duas rodadas dão o mesmo arquivo | baixo |
| ST-1222 | Durante a troca de um componente, um pedido chega à aplicação sem passar pelo WAF ou pelo gate | BK-OP61, OP63, OP65: os filtros continuam falhando fechados com uma ou duas instâncias atrás deles, a resposta de manutenção sai do primeiro filtro da borda, e o segundo Envoy só recebe conexão com a mesma configuração carregada e o gate respondendo | baixo |
| ST-1223 | Dois gates, o que sai e o que chega, escrevem juntos o registro de decisões: corrente quebrada, alarme falso de adulteração, linha perdida | BK-OP62 | baixo: mais de 65.536 decisões esperando em memória contam como perdidas na linha seguinte; um gate retirado enquanto ainda espera deixa as linhas dele num arquivo ao lado, que não vai ao SIEM |
| ST-1224 | A página de manutenção fica no ar depois de uma atualização interrompida, ou quem escreve na pasta de runtime (o gate) a liga | BK-OP66: ela sai em toda saída do script, depois de no máximo 10 minutos e no começo de qualquer `start.sh` | baixo: ela só recusa, e o gate já pode recusar todo pedido |
| ST-1225 | O desvio para o segundo Envoy fica para trás e a porta aponta para um contêiner que não existe mais | BK-OP66: o segundo Envoy continua atendendo enquanto a regra existe; os dois saem juntos, em toda saída e no próximo `start.sh`, menos quando o Envoy da porta não está pronto: aí os dois ficam, com alarme. Nenhum sobrevive a um reinício do servidor | baixo |
| ST-1226 | Uma versão nova que se diz pronta, mas decide errado, recebe todo o tráfego em meio minuto | BK-OP32, OP54: as sondas da guarda comparam com a referência e voltam, agora também sem derrubar o tráfego | médio: no Compose não há degraus de 1, 5, 25 e 50 % em observação; a subida gradual só evita a partida a frio |
| ST-1227 | Trocar o Redis esvazia a memória das provas já usadas, e uma prova capturada segundos antes é aceita mais uma vez | a página não encurta isso; é preciso ter capturado a prova e o token, e a janela acaba com a idade da prova (`dpop.maxAgeSeconds`) | médio, igual a qualquer reinício do Redis |
| ST-1292 | Reiniciar ou atualizar o Docker do servidor, pelo sistema ou à mão, para a unidade da pilha e remove todos os contêineres: as aplicações ficam fora até as imagens serem conferidas de novo | BK-OP119: a unidade quer o Docker, mas não o exige; o `live-restore` mantém os contêineres | baixo: parar o Docker de vez deixa os contêineres rodando sem quem os administre |
| ST-1294 | Atualizar à mão, rodando o instalador de novo, apaga a configuração do gate: a rota protegida volta para monitor e aceita pedido sem prova, e o usuário legítimo é recusado; ou a versão antiga volta por cima da nova sem ninguém notar | BK-CD87, BK-CD88, BK-CD89: a configuração fica, e um apply não afrouxa sem pedir; o Docker não é reiniciado à toa; falha volta e termina com erro. BK-OP123: a guarda assume a versão instalada à mão | baixo: uma rota posta à mão sai quando a aplicação dela sai do `apps.env`, com aviso |

## 9. Critérios de aceite

1. Num host de 6 GiB, 2 núcleos e 50 GiB livres, `install.sh check` recusa e diz: falta 1 núcleo, faltam 1,5 GiB de memória, faltam 23 GiB de disco, com as parcelas (BK-OP02). Com 16 GB, 4 núcleos e 200 GiB, passa com o engano ativo ligado (BK-OP06). Com 7,5 GiB, passa sem o engano e diz que faltam 1 GiB para ligá-lo; com `--deceive on`, recusa (BK-OP07, OP08).
2. Um canário do gate com as cotas cheias cabe; com as cotas vazias e pouco disco, é adiado com a falta exata (BK-OP03).
3. A trilha com 3 segmentos de até 399 dias, acima da cota e com o disco abaixo da reserva, fica inteira; pcap e logs cedem; sem mais o que ceder, o pcap pausa e o alarme crítico sai; com 10 % de folga, volta (BK-OP13..OP15).
4. Um link simbólico no diretório de um tipo não leva à remoção do alvo (BK-OP16).
5. A aplicação protegida falhando 3 sondas no canário provoca volta, marca a versão ruim, e a mesma versão oferecida de novo é recusada, também depois de reiniciar o agente (BK-OP32, OP34).
6. Na observação, a borda sem responder volta para N-1; com N-1 ruim, para N-2; sem nenhuma, a guarda fica retida até `resume` (BK-OP33).
7. STARTTLS sem oferta do servidor não envia nada; certificado não confiável falha; `plain-relay` para endereço público é recusado (BK-OP21, OP20).
8. A console mostra Início depois da entrada, e marca o status como velho quando ele tem mais de 5 minutos (BK-OP40, OP41).

## 10. O que ainda falta

- Degraus com parte fixa em observação (1, 5, 25 e 50 %) no Compose. Hoje a troca é lado a lado com subida gradual de 20 s (§13), e a guarda julga em 100 %.
- O giro por cota na instalação padrão: lá o agente só mede (BK-OP56).
- Sondas próprias do gate e da borda; hoje uma sonda por aplicação atravessa os dois.

## 11. Busca da versão e executor das trocas (`deploy/container/update.sh`)

| ID | Regra |
|---|---|
| BK-OP50 | `update.sh fetch` (timer do systemd, a cada 6 h com atraso aleatório) descobre a release mais nova pelo redirecionamento de `/releases/latest` do canal (`POSSESSIO_UPDATE_REPO`, padrão o repositório público), só por HTTPS, sem API nem token. Versão igual ou mais velha que a em execução não é oferecida. |
| BK-OP51 | O pacote só é guardado e oferecido depois de `cosign verify-blob` conferir a assinatura: keyless com a identidade do workflow de release (a mesma regex do comando de entrada) ou, em rede isolada e no ensaio, uma chave fixada (`POSSESSIO_UPDATE_KEY`). Depois confere estrutura do tar, `SHA256SUMS` interno e `POSSESSIO_VERSION` igual à tag. Qualquer falha não guarda nada e não oferece nada. |
| BK-OP52 | A versão aprovada fica em `/opt/possessio/<versão>` com `.release-digest` (o SHA-256 do pacote assinado); a oferta à guarda é `offer.json` com versão e esse digest, gravado de forma atômica, 0600, com o dono do diretório da guarda. |
| BK-OP53 | `update.sh exec` (path do systemd no diretório de trocas) atende os pedidos da guarda. Estratégia in-place: `canary` aponta `current` para a versão nova e sobe pelo `start.sh` dela (que só sobe imagem assinada e atestada); se não subir, volta o link e sobe a anterior e responde falha. `rollback` faz o mesmo para a versão pedida. Só troca para versão guardada com o digest conferido; `weight` só aceita 100 %. |
| BK-OP54 | Com `update.strategy: in-place` a guarda usa um degrau de 100 % e julga a versão nova nas sondas do lado estável contra a referência medida antes da troca; a volta durante o canário troca a pilha de volta de verdade. |
| BK-OP60 | Depois de voltar para uma versão (rollback, ou versão nova que não subiu), o executor para e remove os contêineres que a outra versão criou para serviços que esta não declara. Ele decide pelos rótulos do Compose: o contêiner foi criado a partir da pasta da outra versão e nenhum compose da versão que fica declara o serviço. Os diretórios de dados ficam. Não é `--remove-orphans`: o nome do projeto é o da pasta, `compose`, e a opção levaria contêineres de qualquer outra pilha do servidor com o mesmo nome. |
| BK-OP113 | Depois de responder, o `exec` espera a guarda ler a resposta (no máximo 10 s) antes de terminar: a unidade path do systemd dispara enquanto a pasta das trocas não está vazia, e terminar na hora a faria disparar várias vezes por segundo até o systemd parar de atendê-la, deixando sem executor o pedido seguinte, talvez o da volta. A unidade não tem limite de partidas, uma atualização a refresca, e um path parado por esse motivo é ligado de novo. Quando a versão trouxe outra guarda, ela é reiniciada depois de a resposta ser lida, sem pedido pendente. |
| BK-OP122 | A busca oferece de novo a versão já conferida e guardada que não está em execução, não é ruim e não tem oferta pendente, com a guarda parada (`idle`): uma oferta recusada porque outra atualização estava em curso, ou perdida, não fica esquecida. |
| BK-OP123 | Quando a versão em execução é mais nova que a que a guarda conhece, porque foi instalada à mão, a busca oferece à guarda a própria versão em execução. Na próxima janela de manutenção, sem nada a trocar, a guarda passa a observá-la e a responder por ela, com a de antes como volta. |

Ensaio de ponta a ponta sem publicar nada: `deploy/container/test/update.e2e.sh` (GitHub simulado por HTTPS local, pacotes do `bundle.sh` assinados com chave de teste, `update.sh` e `possessio-ops` reais): N → N+1 sozinho, assinatura de outra chave recusada, pacote adulterado recusado, versão que derruba a aplicação volta sozinha e fica marcada ruim, a mesma versão oferecida de novo é recusada, versão velha não é oferecida.
- O gravador de pcap ainda não existe na pilha; quando existir, precisa respeitar o arquivo de pausa.

## 12. Instalação padrão (BK-OP55 a BK-OP59)

O agente roda no host, fora da pilha: ele precisa dizer que a pilha caiu, e não tira nada da memória dos contêineres. O `units.sh` o instala a cada subida, então quem só atualiza também o recebe.

| ID | Regra |
|---|---|
| BK-OP55 | O `units.sh` copia o `possessio-ops` do pacote assinado, escreve o `ops.json` e a unidade `possessio-ops` e a liga, com ou sem atualização automática. A unidade lê as pastas de dados só com `CAP_DAC_READ_SEARCH` e só escreve nas pastas dela (na das trocas só com a guarda ligada). Roda com uid root porque as pastas de estado e de troca são do root e o executor confia nelas por isso; além de ler, não tem poder de root: só soquete IP (nenhum local), nenhum dispositivo, chamadas de sistema de `@system-service` sem `@privileged` e `@resources`, kernel, relógio e nome do host protegidos. A console monta, só leitura, uma pasta que tem apenas a cópia do status (0640, grupo da console): `${POSSESSIO_DATA_DIR}/ops`, com a pasta de dados lida como o Compose a lê (ambiente, depois `host.env` ou `POSSESSIO_HOST_ENV`; só caminho absoluto limpo). O `-status-dir` e o `ReadWritePaths` da unidade e os tipos medidos e o `data_dir` de um `ops.json` novo usam essa mesma pasta. Precisa do systemd e do `install.sh apply --systemd`; sem eles, ou com `POSSESSIO_OPS=off` no `host.env`, a pilha sobe e as telas dizem como ligar. |
| BK-OP56 | No `ops.json` do instalador, `measure_only` vem ligado: cada tipo é medido e tem alarme, nenhum é apagado. Cada log já gira pelo logrotate ou pelo próprio serviço. |
| BK-OP57 | Uma sonda por aplicação do `apps.env`. Com o visitante chegando direto, ela vai a `127.0.0.1:8443` com o nome da aplicação e só confia no certificado da borda, lido a cada sonda; atrás de CDN ou proxy, onde a borda recusa qualquer outro, faz o caminho público. 401 e 403 contam como de pé só com o corpo JSON do gate (`{"error":"<código>"}`): são o gate recusando um pedido sem prova. 401/403 sem corpo, a recusa em texto do WAF ou da borda, 5xx, conexão recusada e tempo esgotado contam como fora do ar. A sonda é um `GET /` por minuto com o agente `possessio-ops-probe`, e aparece no log do gate. |
| BK-OP58 | Um `ops.json` que já existe é do operador: só a linha de sondas e os tipos vazios que o instalador escreveu são refrescados. Binário ou configuração nova reinicia o agente, nunca com um pedido de troca pendente. |
| BK-OP59 | `sudo /opt/possessio/current/deploy/container/units.sh auto-update` liga a atualização automática numa instalação que já existe: busca assinada, executor e guarda. Sem a guarda (pacote sem `possessio-ops`, ou `POSSESSIO_OPS=off`) recusa e não escreve unidade. A tela Atualizações mostra a versão em execução e esse comando enquanto ela está desligada. Para desligar: `sudo systemctl disable --now possessio-update-fetch.timer`. |
| BK-OP112 | Antes de escrever qualquer unidade, o `units.sh` garante que o grupo e a conta 65532 existem no servidor, e cria `possessio-svc` (de sistema, sem senha, sem shell, sem pasta) quando não existem: o systemd recusa a unidade cujo `User=` ou `Group=` é desconhecido, mesmo em número, e o agente, a guarda e as cópias de log reiniciariam sem parar. Um número já em uso com outro nome fica como está. Se não conseguir criar, para, com o comando a rodar. As unidades que falhavam por isso sobem na hora, também numa atualização. |

Conferido com o binário de verdade num contêiner só com essa capability, sobre pastas de outro dono, e no ensaio da atualização. Não conferido: a unidade num systemd de verdade e a sonda por uma porta do Docker com o `userland-proxy` desligado.

## 13. Troca de componente sem derrubar o tráfego (BK-OP61 a BK-OP68)

O `start.sh` troca o que mudou com a pilha no ar (`deploy/hardening/compose/rollover.sh`). Vale igual para a atualização automática, a volta, o `apps.sh apply` e uma rodada à mão. `POSSESSIO_ROLLOVER=off` no `host.env` volta à troca no lugar.

| Componente | Como | O que o visitante vê |
|---|---|---|
| gate, WAF, política do navegador | o novo sobe ao lado do antigo, o tráfego passa aos poucos, o antigo sai | nada |
| Envoy | um segundo Envoy recebe as conexões novas enquanto o contêiner da porta é recriado | nada |
| Redis, PostgreSQL, Keycloak, matrícula de aparelhos, relays | só pode haver um: trocado no lugar | a página de manutenção, por segundos |
| console, coletor, telemetria, história | fora do caminho do pedido | nada |

| ID | Regra |
|---|---|
| BK-OP61 | No SIGTERM o gate, o WAF e o `possessio-csp` avisam que estão saindo (saúde gRPC `NOT_SERVING`, `/readyz` e `/healthz` 503), continuam respondendo por 6 s, terminam o que têm na mão (até 5 s), gravam o que está na fila e só então param. Lado a lado só com o rótulo `possessio.handover` nos dois contêineres, o que está no ar saudável e um Envoy em uso que saiba escolher entre dois. Um gate com o cadastro de passkeys em arquivo (`reonboard`) nunca roda em dobro. |
| BK-OP62 | Um gate por vez escreve o registro de decisões e o feed da história, com uma trava exclusiva ao lado do arquivo. O que chega guarda as linhas em memória, abre o arquivo quando o outro sai e continua a mesma corrente. Trava que ninguém larga em 5 minutos dá alarme, e o gate escreve assim mesmo. |
| BK-OP63 | A resposta de manutenção é dada pelo primeiro filtro HTTP da borda, antes dos limites, do WAF e do gate: 503, `Retry-After: 10`, `no-store`; uma página em inglês, português e espanhol para quem aceita HTML, JSON (`unavailable.MAINTENANCE`) para os outros. Quem a liga é uma chave de runtime que só o host escreve, `possessio.maintenance.percent`; qualquer outro estado é desligado. Com ela ligada, nenhum pedido chega à aplicação. |
| BK-OP64 | A borda confere a saúde do gate, do WAF e do `possessio-csp` a cada segundo e só manda pedido a quem está pronto. Uma instância nova fica fora da conta, panic incluído, até passar no primeiro teste; então começa com 5 % da parte dela e chega à parte inteira em 20 s. O `/readyz` só sobe com a porta do filtro aberta e o certificado lido. Com uma instância só, falhar no teste não muda nada: os filtros continuam chamando por ela e continuam falhando fechados. |
| BK-OP65 | O segundo Envoy sobe do mesmo serviço (imagem, perfis, redes), sem porta publicada. Com ele respondendo e o gate saudável para ele, uma regra marcada do iptables manda para ele as conexões novas da porta 8443; as abertas ficam onde estão. O primeiro é avisado para fechar as conexões à medida que as respostas terminam, o contêiner da porta é recriado, a regra sai e o segundo esvazia e sai. O bloqueio do fail2ban continua valendo. Precisa de root, Docker com iptables e `nsenter`; sem isso (Podman, Docker com nftables) o Envoy é recriado no lugar, com a porta fechada por cerca de um segundo. Conexões por IPv6 ou do próprio host pelo `localhost` também veem esse segundo, porque entram pelo proxy do próprio Docker. |
| BK-OP66 | O novo que não fica pronto, que falha uma vez enquanto é observado ou que o Envoy da porta ainda não escolhe é retirado e o antigo continua, intocado; o `start.sh` falha e o executor volta (BK-OP53). O mesmo quando o `start.sh` morre no meio (timeout do systemd, Ctrl-C): a saída dele retira o novo. Página, desvio e segundo Envoy são limpos em toda saída e no começo da próxima rodada, menos quando o Envoy da porta não está pronto: o desvio e o segundo Envoy, que passou no teste, ficam então com alarme, ou a porta fecharia. A página também sai sozinha depois de 10 minutos. |
| BK-OP67 | Quando algo do caminho do pedido precisa ser trocado no lugar, tudo o que mudou é trocado de uma vez sob a página, que só sai com o cadastro pronto. Um Envoy que ainda não conhece a página fica sem ela: a troca é como era antes. Logo depois de uma borda nova, vale a que o Envoy no ar leu. A matrícula de aparelhos e a jaula ficam fora do caminho das aplicações: são trocadas no fim, sem a página, e recusam durante esses segundos. |
| BK-OP68 | Uma borda gerada por versão sem a página é gerada de novo com as mesmas respostas (`apps.sh refresh`) e entra com a troca do Envoy. Se isso falhar, a borda em uso continua. |
| BK-OP125 | Dois gates nunca atendem lado a lado com regras diferentes. O `possessio-gate.json` é montado como arquivo único, então um gate no ar segue lendo o arquivo que existia quando subiu, mesmo depois de o arquivo ser trocado. Quando o arquivo foi gravado no mesmo segundo da partida do gate no ar ou depois (ou uma das datas não se lê), o gate é trocado no lugar, sob a página de manutenção, e não lado a lado. O `apps.sh apply` não regrava um `possessio-gate.json` igual, então o apply repetido continua trocando o gate lado a lado. |
| BK-OP119 | Parar ou reiniciar o Docker não para a pilha: a `possessio-stack.service` sobe depois dele (`Wants=` e `After=`), mas não depende dele (`Requires=`), o que rodaria `start.sh --down` antes de o Docker parar e removeria os contêineres que o `live-restore` mantém no ar. A instalação com a unidade antiga a tem corrigida na próxima subida. |

Quem mede a troca, com contêineres de verdade e tráfego contínuo, é o `deploy/hardening/test/rollover.real.sh` (root e Docker; fora da CI). Uma rodada, 60 pedidos por segundo de outra rede e do próprio host, HTTP/1.1 e HTTP/2, conexões reaproveitadas e novas:

| Trocado | Pedidos | Respondidos como sempre | Página de manutenção | Sem resposta ou recusados |
|---|---|---|---|---|
| gate, lado a lado | 2.340 | 2.340 | 0 | 0 |
| WAF, lado a lado | 2.340 | 2.340 | 0 | 0 |
| Envoy, lado a lado, com pedidos de 3 s em curso | 864 | 864 | 0 | 0 |
| gate que não sobe | 623 | 623 | 0 | 0 |
| Redis | 1.002 | 165 | 837 (8 s) | 0 |
| gate, no lugar (para comparar) | 749 | 732 | 0 | 17 |
| Envoy, no lugar (para comparar) | 414 | 381 | 0 | 33 |

O gate rodou no perfil de laboratório (memória no lugar do Redis e do PostgreSQL) e sem AppArmor; a borda, o WAF, o seccomp e o mTLS são os de produção.
