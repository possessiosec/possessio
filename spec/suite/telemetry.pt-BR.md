# Telemetria e auditoria

[English](telemetry.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-28 · especificado e implementado em `go/telemetry` e `go/audit`. Decisão: [S-0019](adr/S-0019-telemetry-and-siem-export.pt-BR.md) (proposta). Escolhas em aberto: [telemetry-questions.pt-BR.md](telemetry-questions.pt-BR.md). O inglês prevalece.

## 1. Por quê

Todo componente da suíte já decide com motivos tipados e guarda algum registro local: o gate escreve um log de decisão encadeado por hash (BK-X31), o guard emite eventos só com campos declarados (BK-G92), a deception audita toda mudança de modo (BK-V17), o sensor e o fence mandam envelopes assinados ao coletor (BK-N60, BK-N121), o plano de controle registra toda troca de bundle (BK-R15). Nenhum chega ao SIEM da organização num formato único, e cada um que tentasse teria de resolver de novo os mesmos problemas: nunca vazar um segredo, nunca atrasar o caminho da requisição, nunca perder um evento em silêncio e provar depois que a trilha não foi editada.

Este componente faz isso uma vez. Dá a toda fonte um evento versionado, uma regra de redação, um barramento não bloqueante, uma trilha de auditoria à prova de adulteração e um exportador syslog, configurado pelo painel de controle. A detecção em tempo de execução do Tetragon (S-0011, BK-H31) entra no mesmo pipeline e sai pelo mesmo syslog.

```mermaid
flowchart LR
    gate["gate<br/>decisões"] --> bus
    guard["guard<br/>eventos BK-G92"] --> bus
    deceive["deceive<br/>auditoria BK-V17"] --> bus
    coraza["audit log JSON<br/>do Coraza"] --> ing["ingestores<br/>JSON estrito"]
    col["coletor<br/>sensor + fence"] --> ing
    tet["export JSON<br/>do Tetragon"] --> ing
    glog["arquivo do log<br/>de decisão do gate"] --> ing
    panel["API do painel<br/>destinos SIEM"] --> bus
    ing --> bus["barramento<br/>lista de permissão, pseudônimos,<br/>nunca bloqueia"]
    bus --> trail[("trilha de auditoria<br/>cadeia de hash +<br/>checkpoints Ed25519")]
    bus --> d1["destino 1<br/>fila + spool"] --> s1["SIEM (TLS)"]
    bus --> d2["destino 2<br/>fila + spool"] --> s2["SIEM (TLS)"]
```

## 2. Modelo de evento (`BK-T1x`)

| ID | Regra |
|---|---|
| BK-T10 | Todo evento segue o esquema `possessio.telemetry/1` ([telemetry-event.v1.schema.json](telemetry-event.v1.schema.json)): `v` (1), `id` (128 bits aleatórios, base64url), `ts` (RFC 3339, UTC, milissegundos), `tenant`, `source`, `type`, `severity` (nome do RFC 5424), `outcome`, `reason`, `component`, `host` e `attrs` (mapa plano de string, inteiro ou booleano). Nenhum outro membro é aceito. Acrescentar um atributo opcional mantém a versão 1; renomear ou remover qualquer coisa é versão 2, e o exportador emite as duas por uma release. |
| BK-T11 | `reason` é um código tipado `familia.CODIGO`, nunca texto livre. Os motivos do gate passam sem mudança (`proof.*`, `token.*`, `binding.*`, `device.*`, `config.*`, motivos do guard e dos módulos); as famílias que este componente acrescenta estão no §4. Fonte que entrega algo que não é código recebe `telemetry.UNKNOWN_REASON` e o original é descartado. |
| BK-T12 | Cada tipo de evento tem severidade padrão (§4). A severidade é a escala do RFC 5424: 0 emergency a 7 debug. |
| BK-T13 | A entrega é pelo menos uma vez. O `id` é estável entre novas tentativas e reenvios do spool, para o SIEM deduplicar. |
| BK-T14 | `source` é um de `gate`, `guard`, `waf`, `sensor`, `fence`, `deceive`, `tetragon`, `panel`, `audit`, `telemetry`, `bundle`; `type` é `fonte.nome` em minúsculas. |
| BK-T15 | O componente de telemetria acrescenta dois atributos opcionais de uma tabela fixa dele, nunca da fonte: `attack`, a técnica do MITRE ATT&CK (v20.1), e `cwe`, a fraqueza do CWE (5.0, separadas por vírgula quando há mais de uma). A tabela usa o motivo exato, depois a família do motivo (`proof`, `binding`, `token`, `device` como T1550.001; `dbsc`, `bsig` como T1550.004), depois o tipo; no `waf.match` o CWE vem das tags de ataque do CRS e dos ids das regras locais. Um `attack` ou `cwe` que a fonte mande é descarte de campo. Evento sem entrada sai sem eles. Os valores seguem [attack-cwe-coverage.pt-BR.md](attack-cwe-coverage.pt-BR.md). |

## 3. Nunca segredos (`BK-T2x`)

| ID | Regra |
|---|---|
| BK-T20 | Cada tipo de evento declara os atributos que pode levar (§4). Qualquer outro é descartado antes de entrar na fila e contado (`telemetry.dropped`, causa `field`). Nunca saem, não importa o que a fonte entregue: tokens de acesso, refresh tokens, provas DPoP, chaves de qualquer tipo, cookies, `Authorization`, corpos de requisição e resposta, query strings, caminhos crus, certificados, argumentos de processo, variáveis de ambiente, diretórios de trabalho, dado casado e mensagens de regra do Coraza. |
| BK-T21 | Todo valor string tem no máximo 256 bytes de UTF-8 válido sem caracteres de controle. Valor que parece segredo mesmo num campo permitido (JWS ou JWT compacto, bloco PEM, prefixo `Bearer ` ou `DPoP `, JWK com `d`) é descartado e contado (causa `secret`). A lista de permissão é a regra; a heurística é a segunda linha. |
| BK-T22 | ID de aparelho, `jkt`, `x5t#S256`, subject e endereços de cliente e de par são pseudonimizados: `p1:` + base64url dos primeiros 16 bytes do HMAC-SHA-256 com a chave de pseudônimo do tenant sobre `possessio-pseudo/1`, o tipo e o valor, separados por um byte zero. O mesmo valor e a mesma chave dão o mesmo pseudônimo, para o SOC correlacionar; sem a chave ninguém reverte. A chave é lida por referência do KMS ou do Vault (BK-H40, BK-H41); trocá-la muda todos os pseudônimos e é, ela mesma, um evento de auditoria. O `sub_hash` sem chave do log do gate nunca sai: hash sem chave de um espaço pequeno de identificadores (um CPF) se reverte por enumeração. |
| BK-T23 | Um teste passa segredos canário conhecidos por toda fonte e todo formato e falha se qualquer byte deles chegar a um destino (TT-05). |

## 4. Tipos de evento e motivos

| Tipo | Severidade padrão | Atributos (pseudonimizados em *itálico*) |
|---|---|---|
| `gate.decision` | info (allow), notice (deny), warning (5xx) | `rid`, `caller`, `method`, `route`, `mode`, `decision`, `status`, `config`, *`jkt`*, *`device_id`*, *`x5t`*, *`sub`* |
| `guard.event` | notice | `kind`, `application`, `release`, `subject`, `detail`, `path` (só caminho declarado do contrato) |
| `waf.match` | notice, warning quando bloquearia em `monitor`, error quando bloqueia em `enforce` | `tx`, `rules` (IDs separados por vírgula), `tags`, `waf_severity`, `blocking`, `interrupted`, `engine` (`monitor` ou `enforce`), `status`, `method`, *`client_ip`* |
| `waf.mode_change` | warning | `from`, `to` |
| `waf.alarm` | alert | `alarm`, `mode` |
| `sensor.bypass_detected` | alert | `sensor`, `port`, `via` (`connection` ou `access_log`), `count`, *`remote`* |
| `sensor.alarm` | warning | `sensor`, `alarm`, `from`, `to` |
| `sensor.envelope_refused` | warning | `sensor` |
| `fence.command` | notice, warning quando recusado | `sensor`, `action`, `result`, `port`, `plan_hash` |
| `fence.alarm` | alert | `sensor`, `alarm`, `port` |
| `deceive.mode_change` | notice, alert quando `alarm` | `route`, `from`, `to`, `actor`, `alarm` |
| `deceive.attack_cost` | info; uma por sessão de engano encerrada, sempre estimativa (attack-cost.pt-BR.md BK-Z45) | `route`, `source_class`, `stage`, `tactics`, `requests`, `bytes`, `held_ms`, `dwell_ms`, `maze_pages`, `maze_nodes`, `maze_depth`, `hidden_followed`, `blind_probes`, `dumps`, `catalog_queries`, `catalog_rows`, `est_tokens`, `est_tokens_ctx`, `multiplier_x100`, `our_cost_ms`, `estimate` |
| `tetragon.process_exec` | warning | `binary`, `namespace`, `pod`, `node`, `container` |
| `tetragon.process_kprobe` | alert | `policy`, `function`, `action`, `binary`, `namespace`, `pod`, `node`, `container`, `dst_port`, *`dst_ip`* |
| `bundle.sync` | notice, warning para recusas e afrouxamento, alert quando vencido | `event`, `version`, `prev_version`, `digest`, `diff`, `loosening`, `signers`, `deadline`, `loosened` (lido do log de decisão do gate, onde o BK-R15 já os encadeia; não é copiado para esta trilha) |
| `audit.checkpoint` | notice | `trail`, `at_seq`, `at_hash`, `key`, `sig` |
| `audit.chain_broken` | critical | `trail`, `line` |
| `panel.siem_destination_changed` | notice, warning para texto claro ou remoção | `actor`, `destination`, `op`, `fields`, `before`, `after`, `version` |
| `panel.siem_change_refused` | warning | `actor`, `destination`, `op` |
| `panel.siem_test` | info | `actor`, `destination`, `result` |
| `telemetry.heartbeat` | info | `destinations`, `uptime_s` |
| `telemetry.dropped` | warning | `cause`, `count`, `destination` |
| `telemetry.plaintext_destination` | warning | `destination`, `transport` |
| `telemetry.ingest_error` | warning | `input`, `count` |
| `telemetry.test` | info | `destination` |
| `history.freeze` | notice | `id`, `trigger`, `subject`, `session`, `lines`, `digest`, `hold_until` (os sujeitos são pseudônimos `h1` da chave da história, S-0043) |
| `history.freeze_capped` | warning | `trigger`, `count` |
| `history.checkpoint` | info | `at_seq`, `at_hash`, `key`, `sig` |
| `history.capacity` | warning | `what` (`memory`, `pending`, `disk`, `stopped`, `refused`), `count` |
| `history.purge_failed` | alert | `cause` |
| `history.source_chain_broken` | alert | `source`, `line` |
| `advisor.call` | info | `feature`, `cached`, `tokens_in`, `tokens_out` |
| `advisor.call_failed` | warning | `feature`, `reason` |
| `advisor.draft` | info | `feature`, `validator` |
| `advisor.draft_rejected` | notice | `feature`, `validator` |
| `advisor.budget` | warning | `feature`, `reason` |
| `egress.finding` | warning | `rid`, `application`, `route`, `relation`, `result`, `identity`, `holder`, `owner` (`holder` e `owner` são HMAC da chave da guarda de saída, S-0038) |

Famílias de motivo acrescentadas aqui: `waf.RULE_MATCH`, `waf.WOULD_BLOCK`, `waf.INTERRUPTED`, `waf.MONITOR_TO_ENFORCE`, `waf.ENFORCE_TO_MONITOR`, `waf.MODE_FILE_UNREADABLE`, `waf.MODE_COMPILE_FAILED`, `waf.POSITIVE_KEY_MISMATCH`, `waf.POSITIVE_NO_FILE_TYPES`, `bundle.<evento>`, `tetragon.<nome da política sem o prefixo possessio->` (por exemplo `tetragon.unexpected-exec`), `tetragon.PROCESS_EXEC`, `sensor.BYPASS`, `sensor.<alarme>`, `fence.<resultado ou alarme>`, `deceive.<de>_TO_<para>`, `audit.CHECKPOINT`, `audit.CHAIN_BROKEN`, `panel.CREATE`, `panel.REPLACE`, `panel.DELETE`, `panel.REFUSED`, `telemetry.HEARTBEAT`, `telemetry.DROPPED`, `telemetry.PLAINTEXT`, `telemetry.INGEST_ERROR`, `telemetry.TEST`, `telemetry.UNKNOWN_REASON`, `history.<TIPO>`, `advisor.<TIPO>`. Formato: `^[a-z][a-z0-9_]*\.[A-Za-z0-9_.-]{1,96}$`.

## 5. Barramento (`BK-T3x`)

| ID | Regra |
|---|---|
| BK-T30 | `Emit` nunca bloqueia, nunca devolve erro e nunca propaga pânico para quem chama. A fila é limitada (padrão 65 536); cheia, o evento é descartado e contado por fonte e causa. O gate nunca espera o SIEM, e falha de telemetria nunca muda uma decisão (BK-G90). |
| BK-T31 | Os contadores de descarte só crescem. A cada 60 s sai um `telemetry.dropped` para cada causa que descartou algo desde o relatório anterior, com essa contagem; os contadores também estão no endpoint de saúde. Perda nunca é silenciosa. |
| BK-T32 | Cada destino tem fila e spool próprios, para que um SIEM lento ou fora do ar nunca atrase outro destino nem a trilha. |
| BK-T33 | Um `telemetry.heartbeat` vai a todo destino a cada 60 s, para o SIEM alarmar no silêncio (ST-148). |

## 6. Trilha de auditoria (`BK-T4x`)

| ID | Regra |
|---|---|
| BK-T40 | Eventos da classe auditoria (`audit.chain_broken`, `panel.*`, `deceive.mode_change`, `fence.*`, `tetragon.process_kprobe`, `sensor.bypass_detected`) entram na trilha de auditoria local antes de ir para a fila de exportação. O formato da linha é o do log de decisão do gate (BK-X31): `{"v":1,"seq":n,…,"prev":p,"hash":h}` com `h` = base64url(SHA-256(`p` + LF + a linha até `prev`)). Um verificador confere os dois. |
| BK-T41 | A cada 1000 linhas ou 5 minutos, o que vier antes, a trilha escreve uma linha de checkpoint assinada com Ed25519 sobre `possessio-audit-checkpoint/1` LF id da trilha LF seq LF hash LF hora. A chave de assinatura é usada por uma interface de assinador para poder ficar num KMS (BK-H40); o laboratório usa um arquivo de chave. Cada checkpoint é exportado como `audit.checkpoint` para todo destino que recebe auditoria, e o SIEM guarda uma âncora que um editor local não consegue reescrever. |
| BK-T42 | `possessio-telemetry verify-audit` confere a cadeia desde a gênese, toda assinatura de checkpoint e a ordem dos checkpoints, e aponta a primeira linha quebrada. Apagar a cauda depois do último checkpoint se descobre comparando com o último `audit.checkpoint` que o SIEM guarda. |
| BK-T43 | A trilha gira por tamanho (padrão 64 MiB) em segmentos; o segmento novo continua a cadeia a partir do último hash. A retenção (padrão 400 dias) remove só segmentos inteiros cujas linhas estão todas cobertas por um checkpoint num segmento posterior; cada remoção é uma linha de auditoria. Arquivos `0600` num diretório que só o usuário do serviço escreve. |
| BK-T44 | Quando o log de decisão do gate é ingerido de um arquivo, a cadeia é conferida durante a leitura. Uma quebra gera `audit.chain_broken` (critical) e a leitura segue na próxima linha válida, para o SOC ver a quebra e o que vem depois. Reinício do gate não é quebra: com `POSSESSIO_DECISION_LOG_FILE` o gate continua da última linha completa desse arquivo (ou do girado mais novo), e só adota uma linha que confere o próprio elo, então uma última linha editada ou cortada ainda aparece como quebra. |

## 7. Exportação syslog (`BK-T5x`)

| ID | Regra |
|---|---|
| BK-T50 | As mensagens seguem o RFC 5424: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG`. PRI é facility (padrão `local4`, 20) × 8 + severidade. TIMESTAMP é RFC 3339 UTC com microssegundos. HOSTNAME (≤ 255), APP-NAME (`possessio-<fonte>`, ≤ 48), PROCID (≤ 128) e MSGID (o tipo do evento, ≤ 32) são US-ASCII imprimível sem espaço, `-` quando vazios. Structured data é um elemento `possessio@<PEN>` com `v`, `id`, `tenant`, `source`, `type`, `reason`, e `"`, `\` e `]` nos valores recebem escape com `\`. O número de empresa é configurável; o padrão 32473 é o número de documentação do RFC 5612 até o projeto registrar o seu. O BOM UTF-8 antes de MSG vem desligado e pode ser ligado por destino. |
| BK-T51 | O formato do corpo (MSG) é escolhido por destino: **JSON** (padrão, o próprio evento), **CEF** (`CEF:0|Possessio|<produto>|<versão>|<tipo>|<motivo>|<0-10>|ext`, com `\|` e `\\` no cabeçalho e `\=`, `\\`, `\n`, `\r` nos valores da extensão) ou **LEEF 2.0** (`LEEF:2.0|Possessio|<produto>|<versão>|<tipo>|x09|atributos`, tab como delimitador declarado; tab, CR e LF dentro de valores viram espaço, `\|` e `\\` no cabeçalho) ou **OCSF** 1.10.0 em JSON (§7.1). Cada formato tem golden files e um teste de fuzz que prova que um evento é sempre um registro. |
| BK-T52 | O transporte é escolhido por destino: **TLS** (RFC 5425, padrão) com TLS 1.2 ou mais novo, certificado do servidor verificado contra as raízes do sistema ou um bundle de CA fixado, nome do servidor que precisa casar, e certificado de cliente opcional (mTLS) cuja chave é lida por referência; **TCP** com contagem de octetos (RFC 6587 §3.4.1, nunca quebra de linha); **UDP** (RFC 5426, uma mensagem por datagrama, no máximo 2048 bytes por padrão; mensagens maiores são cortadas e contadas). TCP e UDP são texto claro e só são aceitos com `allow_plaintext: true`; o painel mostra um alerta permanente e `telemetry.plaintext_destination` se repete a cada hora. |
| BK-T53 | Cada destino tem fila em memória limitada (padrão 10 000 eventos) e spool em disco limitado (padrão 256 MiB, `0600`). Num erro de escrita a conexão é fechada, o evento vai para o spool e a reconexão recua exponencialmente de 1 s a 60 s com jitter. Depois de reconectar, o spool sai primeiro, em ordem. Spool cheio remove o segmento mais antigo e conta os eventos perdidos; os eventos de auditoria ficam na trilha, que é o registro de referência. UDP não tem spool. |
| BK-T54 | Cada destino filtra por severidade mínima, por fontes e por prefixos de tipo. Eventos `deceive` só vão a destinos que listam `deceive` nas fontes explicitamente (BK-T71). |
| BK-T55 | Até 16 destinos, independentes. O host de um destino vem só da configuração do painel, nunca do conteúdo de um evento. |

### 7.1 Corpo OCSF (`BK-T9x`)

| ID | Regra |
|---|---|
| BK-T90 | `format: "ocsf"` escreve o corpo como um evento OCSF em JSON, versão 1.10.0 do esquema, numa linha. O cabeçalho RFC 5424 e o structured data ficam como no BK-T50, e um relay continua roteando pelo tipo. |
| BK-T91 | Só três classes. `gate.decision` é **HTTP Activity** (4002, categoria 4): `activity_id` pelo método (Get 3, Post 6, Patch 9, outros 99), `http_request.http_method` e `uid` (o id do pedido), `http_response.code`. `waf.match`, `waf.alarm`, `sensor.bypass_detected`, `sensor.alarm`, `fence.alarm`, `tetragon.process_kprobe`, `audit.chain_broken`, `history.source_chain_broken` e `history.purge_failed` são **Detection Finding** (2004, categoria 2, atividade Create) com `finding_info.uid` (o id do evento), `title`, `types` e, no WAF, `analytic.uid` com as regras. Todo outro tipo é **Base Event** (0, atividade Other): nenhuma classe é declarada sem que o evento a preencha. `type_uid` é `class_uid` × 100 + `activity_id`. |
| BK-T92 | `metadata`: `version` 1.10.0, `product` (nome e fabricante Possessio, versão, `feature.name` = fonte), `uid` = id do evento, `event_code` = tipo, `log_name` `possessio.telemetry`, `tenant_uid`. `time` em milissegundos de época. `severity_id` pela severidade do syslog: emergency 6, alert e critical 5, error 4, warning 3, notice 2, info e debug 1. `status_detail` é o motivo. |
| BK-T93 | A decisão do gate e o casamento do WAF levam o perfil `security_control`: `action_id` e `disposition_id` são allow → Allowed/Allowed, monitor-allow → Allowed/Logged, challenge → Denied/Challenge, deny → Denied/Blocked; WAF que interrompeu → Denied/Blocked, só casou → Observed/Detected. |
| BK-T94 | Nada entra e nada se perde: o corpo OCSF sai só do evento limpo (BK-T20..T22), pseudônimo continua pseudônimo, e todo atributo do catálogo sem campo OCSF vai para `unmapped` com o nome do catálogo. Um teste passa todo tipo do catálogo pelo formato e confere os obrigatórios da classe, a regra do `type_uid` e que nenhum atributo se perde; o teste de fuzz do BK-T51 cobre o OCSF também. |

| ID | Ameaça | Mitigação | Regras | Risco |
| --- | --- | --- | --- | --- |
| ST-887 | O mapeamento OCSF perde um atributo, ou um pseudônimo volta a ser valor cru no caminho do SIEM | Montado só do evento limpo; unmapped guarda o resto; teste sobre o catálogo inteiro | BK-T94 | Baixo |
| ST-888 | Uma regra do SIEM conta um monitor-allow como passagem limpa, ou um desafio como bloqueio, e o analista lê errado um ataque | Disposições distintas (Logged, Challenge) e `status_id` Failure em todo pedido que falhou numa checagem | BK-T93 | Baixo |
| ST-889 | Uma versão nova do OCSF renomeia um campo e o SIEM descarta eventos calado | Versão fixada em `metadata.version`; versão e classes nomeadas aqui e trocadas só com teste | BK-T90, BK-T92 | Baixo |

## 8. Configuração no painel (`BK-T6x`)

| ID | Regra |
|---|---|
| BK-T60 | A API de gestão tem `GET /v1/siem/destinations`, `POST /v1/siem/destinations`, `GET`, `PUT` e `DELETE /v1/siem/destinations/{id}`, `POST /v1/siem/destinations/{id}/validate` (checagem da configuração e, para TCP e TLS, conexão e handshake) e `POST /v1/siem/destinations/{id}/test` (um evento `telemetry.test` pelo pipeline real desse destino). |
| BK-T61 | Os corpos de requisição são lidos com o parser estrito (`jsonstrict`), no máximo 64 KiB; membros desconhecidos são recusados. Erros são códigos tipados `siem.*` com o nome do campo, sem ecoar o valor. |
| BK-T62 | Segredos são guardados só por referência: `secret:<nome>` (BK-T82), `vault:<caminho>#<campo>`, `kms:<id da chave>` e `file:<caminho>` no perfil de laboratório. Bloco PEM, chave privada ou senha em linha em qualquer campo é recusado (`siem.INLINE_SECRET`). As respostas levam referências, nunca material secreto. |
| BK-T63 | Toda mudança é evento de auditoria (`panel.siem_destination_changed`) com autor, destino, operação, os nomes dos campos alterados e os digests da configuração antes e depois; mudança recusada é `panel.siem_change_refused`; `validate` e `test` também são auditados. |
| BK-T64 | A API escuta só na interface de gestão, com mTLS; o autor é o subject do certificado do cliente. Escritas pedem `If-Match` com a versão atual, para dois operadores nunca se sobrescreverem em silêncio (`412` caso contrário). |
| BK-T65 | Destino em texto claro devolve `alerts: ["plaintext_transport"]` em toda resposta que o mostra. Remover o último destino que recebe auditoria, ou tirar `audit` das suas fontes, devolve `alerts: ["audit_export_off"]` e o evento da mudança é warning: é assim que um intruso cegaria o SOC. |
| BK-T66 | `validate` e `test` só alcançam hosts da lista local `allowed_hosts` quando ela existe, e no máximo uma chamada por segundo por autor, para a API não virar scanner de portas (ST-151). |
| BK-T78 | `POST /v1/siem/destinations/{id}/pause` e `/resume` desligam e religam `enabled` com `If-Match`, como mudança versionada anunciada aos destinos antes de valer e auditada com op `pause` ou `resume`, igual a um replace (a tela SIEM da console, S-0041). |
| BK-T79 | Um certificado de cliente cujo CN está em `panel.delegating_clients` (a console) pode dizer, em `Possessio-Actor`, o operador por quem age; o autor passa a ser `<subject> via <operador>`. O cabeçalho de qualquer outro cliente é ignorado. A console registra a mesma mudança na própria trilha com o operador que ela autenticou. |
| BK-T67 | A troca de destino vale com a credencial do próprio painel, sem segunda assinatura local (S-0019). Antes de valer, `panel.siem_destination_changed` é entregue aos destinos ainda em vigor, para o SIEM que vai perder o fluxo ver quem mudou e para onde (digest); a troca é uma linha da trilha encadeada por hash; a passagem de TLS para TCP ou UDP mantém o alerta de texto claro do BK-T65. Risco aceito: ST-154. |
| BK-T82 | `secret:<nome>` lê `<nome>` da pasta de segredos do contêiner (`/run/secrets`, a convenção do Compose), também fora do laboratório. O nome é fechado (`[a-z0-9][a-z0-9-]{0,63}`, sem barra, sem ponto) e o arquivo é aberto preso a essa pasta; não pode ser legível por grupo nem por outros, tem no máximo 64 KiB e não pode estar vazio; erro nunca traz o valor. Um destino SIEM só pode usar nomes que começam com `siem-` (senão `siem.SECRET_REF`), então quem edita destinos nunca alcança as chaves da própria telemetria. |

## 9. Fontes (`BK-T7x`)

| ID | Regra |
|---|---|
| BK-T70 | **Gate.** Um `gate.decision` por decisão com rota, modo, decisão, status, motivo, chamador, ID da requisição e hash da configuração, e chave, aparelho, certificado e subject pseudonimizados. No processo por `gate.Options.Audit` (o adaptador fica ao lado do log de decisão encadeado), ou ingerindo o arquivo do log de decisão. |
| BK-T71 | **Deceive.** A emissão é fora de banda: não muda a resposta, os cabeçalhos nem o tempo, e roda depois da decisão. Eventos `deceive.*` só vão a destinos que nomeiam `deceive`, porque os logs de operação comuns são lidos por mais gente do que o SOC. Nenhum evento de outra fonte diz que uma requisição foi desviada. |
| BK-T72 | **Guard.** Cada evento BK-G92 vira `guard.event`; `path` só passa quando é um caminho declarado de contrato (começa com `/` e não tem query), nunca o caminho cru da requisição. |
| BK-T73 | **WAF.** O ingestor lê o log do `possessio-waf` (S-0021, BK-WAF20..WAF22: Coraza com CRS por `ext_proc`, `SecAuditEngine Off`): um `waf.match` por casamento de regra com o ID da regra, a severidade do CRS, o ID da transação (o `x-request-id` do Envoy), se o casamento decide um bloqueio (anomalia de entrada 949110 ou 949111 do CRS, ou regra disruptiva fora da faixa do CRS) e o modo em vigor (`monitor` ou `enforce`, das linhas de modo do próprio processo); `waf.mode_change` quando o modo muda (classe auditoria) e `waf.alarm` quando o arquivo de modo não pode ser lido ou um modo não compila. O caminho da linha nunca sai. Para implantações com outro filtro Coraza, o ingestor do audit log JSON mapeia as transações do mesmo jeito, sem URI, cabeçalhos, corpos, dado casado nem mensagens de regra. |
| BK-T74 | **Sensor e fence.** O ingestor lê as linhas JSON do coletor de referência (BK-N63): achados de bypass, alarmes, envelopes recusados, resultados e alarmes do fence. Endereços remotos são pseudonimizados. O conteúdo dos envelopes nunca é lido aqui. |
| BK-T75 | **Tetragon.** O ingestor segue o export JSON do Tetragon (`/var/run/cilium/tetragon/tetragon.log` por padrão) através de rotação e truncamento. Guarda eventos `process_exec` e `process_kprobe` cujo pod tem o rótulo `possessio.component`, que vira `component`; um `process_kprobe` precisa vir de política cujo nome começa com `possessio-`, e o resto do nome vira o motivo. Sem Kubernetes, BK-T86. Todo o resto é ignorado e contado. Nunca argumentos, ambiente nem diretório de trabalho. As políticas ficam em `deploy/hardening/tetragon/` (BK-H31). |
| BK-T76 | Toda linha ingerida é não confiável: lida com `jsonstrict`, no máximo 256 KiB por linha e profundidade 16; linha malformada é contada (`telemetry.ingest_error`) e nunca ecoada. Um arquivo seguido é lido no máximo 4 MiB por consulta, então um atraso grande nunca fica inteiro na memória. |
| BK-T77 | Trocas de bundle (BK-R15), decisões de atualização (BK-U44) e escritas no cadastro (BK-A32) usam a mesma exportação com os tipos `bundle.*`, `update.*` e `registry.*`, reservados aqui; os adaptadores vêm com esses módulos. |
| BK-T80 | **História do aparelho.** O ingestor lê o arquivo de eventos do `possessio-history` (`inputs.history`, S-0043): `history.freeze`, `history.freeze_capped`, `history.checkpoint`, `history.capacity`, `history.purge_failed` e `history.source_chain_broken`, motivo `history.<TIPO>`. Sujeitos e sessões já chegam pseudonimizados com a chave da história, que não é a da telemetria; passam como texto. |
| BK-T81 | **Conselheira LLM.** O ingestor lê o arquivo de eventos do `possessio-advisor` (`inputs.advisor`, S-0067): `advisor.call`, `advisor.call_failed`, `advisor.draft`, `advisor.draft_rejected` e `advisor.budget`, motivo `advisor.<TIPO>`. Os eventos levam só contagens, nomes de funcionalidade e de validador; perguntas e respostas nunca chegam à telemetria (BK-LLM23, BK-LLM40). |
| BK-T88 | **Guarda de saída.** O ingestor lê os achados do `possessio-egress` (`inputs.egress`, ou `-egress-log`, que o Compose passa para o `telemetry.json` seguir legível pela versão anterior): `egress.finding`, motivo `egress.<RELAÇÃO>` ou `egress.<RESULTADO>`. Resposta que a observação deixou passar é `monitor_allow`; a bloqueada, `deny`. Registro-isca de outro cliente entregue a usuário verificado é `alert`, porque o dado saiu de fato; resposta ilegível e pedido em quarentena são `notice`. Atributos `attack` e `cwe`: CWE-639, ou CWE-306 quando ninguém tinha entrado. Em OCSF é um Detection Finding. Guarda desligada, ou arquivo ausente, não gera nada e não é erro. |
| BK-T83 | **Ligada por padrão.** O Compose de produção sobe o `possessio-telemetry` com o endurecimento da suíte, os logs do gate, do WAF e do coletor montados só para leitura, e só os segredos dele. A API de gestão escuta numa rede interna dividida só com a console, com mTLS; a saída para o SIEM é outra rede. Nunca em `edge`, `core` ou `kms`. Sem destino configurado, nada sai do servidor. |
| BK-T84 | **A proteção nunca depende da telemetria.** A subida da pilha cria, uma vez e sem trocar o que já existe, a chave de pseudônimo, a chave de auditoria composta (com a própria imagem verificada), os certificados da CA interna e o `telemetry.json`. Se algo falta e não dá para criar, ou se `POSSESSIO_TELEMETRY=off` está no `host.env`, a pilha sobe sem o serviço, com aviso, e a console mostra o SIEM como não configurado. |
| BK-T85 | **Posição entre reinícios.** Para cada log seguido, o serviço guarda em `cursors.json`, ao lado do arquivo de destinos, a posição da primeira linha não lida, o tamanho e o SHA-256 dos primeiros bytes (no máximo 4 KiB) e o estado do leitor. Na partida, retoma dali. Arquivo com outro começo, ou menor que a posição, foi girado ou truncado: o resto do arquivo girado é lido antes, quando ainda está ao lado do log sem compressão, e depois o atual desde o começo. A posição é gravada no máximo a cada 5 s e no desligamento, e só quando todo evento lido foi enviado, foi ao spool ou entrou num contador de descarte: uma queda pode repetir os últimos segundos, nunca pular. Se as filas não esvaziam por 30 s, a leitura espera. |
| BK-T86 | **Tetragon no servidor.** Evento sem pod é aceito assim: `process_kprobe` de política `possessio-`, com `component` tirado do nome do binário sem o prefixo `possessio-`; `process_exec` só quando o pai é um serviço da pilha (`possessio-*`, `envoy`, `postgres`, `redis-server`) e executa outro binário, para que processos do servidor e healthchecks não cheguem ao SIEM. `container` leva o prefixo do ID do contêiner quando o Tetragon o informa. O serviço nunca monta o export, que tem a linha de comando de todo processo do servidor: uma unidade root do servidor copia só as linhas acima para um arquivo próprio. |
| BK-T87 | **Renovação dos certificados.** Os certificados do painel e do cliente da console são renovados pelo `certs.sh` com os dos outros serviços (BK-CR01, [entrega em contêiner](container-delivery.pt-BR.md)), escritos nos mesmos arquivos. O serviço (a cada minuto) e a console (a cada chamada) carregam o par novo sem reinício; par que não casa mantém o que está em uso. |

## 10. Testes

| ID | Teste | Regras |
|---|---|---|
| TT-01 | Evento fora do esquema (membro a mais, tipo errado, motivo inválido) é recusado; todo evento que as fontes emitem valida contra o JSON Schema | BK-T10, BK-T11 |
| TT-02 | Atributo não declarado para o tipo é descartado e contado | BK-T20 |
| TT-03 | Valores JWT, PEM, `Bearer` e JWK em campos permitidos são descartados e contados | BK-T21 |
| TT-04 | Pseudônimos estáveis por chave, diferentes entre chaves e tipos, e nunca iguais à entrada | BK-T22 |
| TT-05 | Segredos canário pelo gate, guard, Coraza, Tetragon, coletor e todo formato não chegam a destino nenhum | BK-T23 |
| TT-06 | `Emit` com destino travado volta em tempo limitado; o gate decide com o SIEM bloqueado; descartes contados e relatados | BK-T30, BK-T31, BK-T32 |
| TT-07 | Trilha: linha alterada, removida ou reordenada é encontrada pelo número; checkpoint com assinatura ou chave errada é recusado; a cadeia continua entre segmentos | BK-T40..T43 |
| TT-08 | Log de decisão do gate com linha editada gera `audit.chain_broken` e a leitura continua | BK-T44 |
| TT-09 | Golden do RFC 5424: PRI, campos do cabeçalho, escape de `"`, `\`, `]` no structured data, NILVALUE | BK-T50 |
| TT-10 | Golden files de JSON, CEF e LEEF; fuzz mostra que um evento é sempre um registro e que o escape volta ao original | BK-T51 |
| TT-11 | TLS para um receptor local: CA errada recusada, nome errado recusado, CA fixada aceita, certificado de cliente apresentado; contagem de octetos lida pelo receptor | BK-T52 |
| TT-12 | TCP e UDP recusados sem `allow_plaintext`; UDP corta no limite e conta | BK-T52 |
| TT-13 | Receptor fora: eventos vão ao spool, reconexão com recuo, spool sai primeiro e em ordem; spool cheio conta a perda | BK-T53 |
| TT-14 | Filtros por severidade, fonte e tipo; `deceive` só onde nomeado | BK-T54, BK-T71 |
| TT-15 | CRUD do painel com JSON estrito, membro desconhecido recusado, segredo em linha recusado, `If-Match` exigido, toda mudança auditada | BK-T60..T64 |
| TT-16 | Alertas de texto claro e de auditoria desligada; `validate` e `test` limitados a `allowed_hosts` e com limite de taxa | BK-T65, BK-T66 |
| TT-17 | Log do `possessio-waf`: casamentos, bloquearia em `monitor`, bloqueio em `enforce`, trocas de modo e alarmes recebem o tipo, o motivo e a severidade certos; o caminho nunca sai. Audit log JSON do Coraza: o mesmo, sem URI, cabeçalho, corpo ou dado casado | BK-T73 |
| TT-18 | Tetragon: só pods rotulados, só políticas `possessio-`, rotação seguida, nenhum argumento | BK-T75 |
| TT-19 | Linhas do coletor: bypass, fence e alarmes mapeados; remotos pseudonimizados | BK-T74 |
| TT-20 | Ingestores recusam linhas grandes demais, fundas demais e malformadas sem ecoá-las | BK-T76 |
| TT-21 | O evento da troca chega aos destinos antigos antes de a troca valer | BK-T67 |
| TT-22 | Linhas `cpsync.*` do log de decisão do gate saem como `bundle.sync` e não são copiadas para a trilha da telemetria | BK-T77, BK-R15 |
| TT-23 | Reinício: nenhum evento enviado duas vezes ou pulado; rotação e truncamento com o serviço parado; cadeia do gate e modo do WAF mantidos | BK-T85 |
| TT-24 | Tetragon do servidor sem campos de pod: componente pelo binário; processos do servidor, healthchecks e outras políticas ignorados; a cópia não deixa passar outra linha de comando | BK-T86 |
| TT-25 | Os dois lados recarregam e mantêm o par em uso quando os arquivos não casam | BK-T87 |
| TT-26 | Cada resultado da guarda de saída chega uma vez a um destino SIEM, com gravidade, CWE e só atributos do catálogo; o que está fora da lista é ignorado | BK-T88 |

## 11. Critérios de aceite

1. Com todo SIEM fora, a latência de decisão do gate não muda e os contadores de descarte dizem o que se perdeu (BK-T30, BK-T31).
2. Um evento em qualquer dos três formatos é lido por um receptor comum como um registro com a severidade certa (BK-T50, BK-T51).
3. Editar ou apagar uma linha da trilha é encontrado pelo `verify-audit`, e cortar a cauda é encontrado contra o último checkpoint no SIEM (BK-T40..T42).
4. Nenhum teste consegue fazer um token, prova, chave, cookie, corpo ou argumento de processo chegar a um destino (BK-T20..T23).
5. Mudar um destino para UDP exige `allow_plaintext`, mostra um alerta e é auditado com o autor (BK-T52, BK-T63, BK-T65).
