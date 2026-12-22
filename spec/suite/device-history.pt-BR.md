# História do aparelho

[English](device-history.md) · **Português (Brasil)**

Decisão: [S-0043](adr/S-0043-device-history.pt-BR.md). Código: `go/history`, `go/history/vault`, `go/cmd/possessio-history`, o feed de histórico do gate (`POSSESSIO_HISTORY_FEED_FILE`), o gravador da zona de engano (`zone.StartRecording`), a tela "História do aparelho" da console. Regras `BK-DH01..DH23` e `BK-EV01..EV10`, ameaças ST-400 a ST-419, casos em [`../contract/device-history-cases.json`](../contract/device-history-cases.json).

Quando um alerta dispara (sinal de caminho alto, interrupção do WAF, desvio para o engano, um operador), a pergunta é sempre a mesma: o que este aparelho fez antes? O log de decisão responde um pedido por vez, e só enquanto alguém ainda o tem. Este componente guarda uma linha do tempo curta e pseudonimizada por aparelho e por sessão, congela a parte que interessa num pacote de evidência assinado quando um alerta dispara e, só dentro da zona de engano, guarda a sessão inteira do atacante cifrada.

## 1. O que é registrado

Uma linha por pedido, montada com metadados que a suíte já produz. Nunca corpo, nunca valor de cabeçalho, nunca valor de query, nunca token, proof, certificado ou identificador cru.

| Campo | Conteúdo | Fonte |
|---|---|---|
| `at` | hora do pedido, UTC, milissegundos | `ts` do log de decisão; senão, chegada no access log |
| `method` | método HTTP, maiúsculo, `[A-Z]{1,16}` | `htm` do log de decisão |
| `route` | id da rota no gate | `route` do log de decisão |
| `path` | caminho normalizado e os nomes ordenados dos parâmetros da query (§1.1) | feed de histórico do gate |
| `status` | status HTTP que o cliente recebeu | `code` do access log; senão, `status` do log de decisão |
| `decision`, `reason`, `mode` | decisão do gate, motivo tipado e modo efetivo | log de decisão |
| `flow_level`, `flow_reason` | sinal de caminho (S-0030), quando não é `none` | log de decisão |
| `waf_rules`, `waf_mode`, `waf_block` | ids das regras casadas (no máximo 16, separados por vírgula), modo do motor, se uma regra de bloqueio casou | log do WAF |
| `divert` | o pedido foi desviado para a zona de engano | evento do engano |
| `latency_ms` | tempo total na borda, de 0 a 600000 | `duration` do access log |
| `req_size`, `resp_size` | faixa de tamanho (§1.2) | `bytes_in`, `bytes_out` do access log |
| `dev`, `cert`, `dkey`, `acct`, `ip` | pseudônimos (§3) do id do aparelho, da impressão do certificado, da impressão da chave DPoP, da conta (`sub_hash`) e do endereço do cliente | log de decisão, access log |
| `ses` | pseudônimo da sessão (§5) | calculado |
| `dl_seq`, `dl_hash` | sequência e hash da linha do log de decisão de onde veio a entrada | log de decisão |
| `sprev` | hash da entrada anterior do mesmo sujeito (§4) | calculado |

### 1.1 Normalização do caminho

`NormalizePath(caminho, nomes)`:

- O caminho é dividido em `/`. Um segmento só fica se casar `^[A-Za-z][A-Za-z0-9_.~-]{0,31}$`, não tiver 8 ou mais caracteres hexadecimais e não tiver ao mesmo tempo um dígito e 6 ou mais caracteres. Qualquer outro segmento não vazio vira `#`. Segmentos vazios continuam vazios. No máximo 32 segmentos; os demais viram um `#` final.
- Um caminho que não começa com `/` vira `/#`.
- Nomes de parâmetros da query (nunca valores) só ficam se casarem `^[A-Za-z0-9_.\[\]-]{1,64}$`, sem repetição, ordenados, no máximo 16; qualquer outro nome vira `#` (contado uma vez).
- Saída: o caminho e, se houver nomes, um espaço, `?` e os nomes unidos por `,`. No máximo 512 bytes: saem nomes do fim, depois segmentos do fim, e o último que fica vira `#`.
- `NormalizePath` é idempotente; o histórico a aplica de novo a tudo o que o feed disser.

### 1.2 Faixas de tamanho

`0`, `<1K` (abaixo de 1024), `<10K` (abaixo de 10240), `<100K` (abaixo de 102400), `<1M` (abaixo de 1048576), `>=1M`. Tamanho desconhecido ou negativo fica de fora.

## 2. Fontes e junção

| Fonte | Lida por | Chave |
|---|---|---|
| Log de decisão do gate (BK-X31) | tail; a cadeia é conferida linha a linha a partir da gênese configurada (o hash da configuração) ou da primeira linha vista | `rid` |
| Feed de histórico do gate: `{"v":1,"rid":…,"path":…,"params":[…]}` por decisão, escrito pelo gate só com `POSSESSIO_HISTORY_FEED_FILE`; o caminho já sai de `NormalizePath` | tail | `rid` |
| Log do `possessio-waf` (`possessio-waf rule=… tx="…"`) e as linhas de modo | tail, com `go/telemetry/ingest.WAF` | `tx` = `rid` |
| Access log do Envoy (formato JSON de referência, com `duration`, `bytes_in`, `bytes_out`, `peer_cert` acrescentados) | tail | `request_id` = `rid` |
| Eventos do engano: uma linha JSON `{"v":1,"rid":…,"divert":true}` por desvio, escrita por quem liga o desvio | tail | `rid` |
| Linhas do `possessio-collector -out`: só o `egress_blocked` de um sensor (S-0037, BK-N217) | tail | janela de tempo |

O id do pedido é gerado pelo Envoy e nunca aceito de fora (`preserve_external_request_id: false`), então um cliente não consegue fazer dois pedidos dividirem um id. As linhas são juntadas por `rid` por no máximo `join_seconds` (padrão 10, no máximo 60) e gravadas quando chega a linha do access log ou quando a janela fecha. Um pedido que o WAF interrompeu antes do gate não tem linha de decisão; a entrada leva o que o WAF e o access log viram, e o sujeito é o certificado (de `peer_cert`, convertido para a forma `x5t#S256` do gate) ou o endereço.

## 3. Pseudônimos

`h1.<kid>.<base64url(HMAC-SHA-256(chave, "possessio-history/1" ‖ 0x00 ‖ tipo ‖ 0x00 ‖ valor)[0:16])>` com os tipos `device`, `cert`, `key`, `account`, `ip`, `session`. A chave é do cliente: um arquivo de chaves (JSON, modo 0600 ou 0400, recusado se grupo ou outros puderem ler) com uma ou mais chaves de pelo menos 32 bytes, cada uma com um id `[A-Za-z0-9._-]{1,32}`, e o id da ativa. Entradas novas usam a chave ativa; uma consulta por valor cru é pseudonimizada com todas as chaves do arquivo, então a rotação não esconde entradas antigas. O domínio não é o da telemetria (BK-T22): um pseudônimo do histórico não se junta com um pseudônimo do SIEM sem a chave.

Reidentificação só por candidato: `possessio-history pseudonym -kind device -value X -reason "…"` calcula o pseudônimo com o arquivo de chaves e acrescenta uma linha `history.reidentify` (quem, tipo, pseudônimo, motivo) à trilha de acesso antes de imprimir. O histórico não guarda tabela de pseudônimo para valor.

## 4. Armazenamento, cadeia e retenção

A linha do tempo é uma trilha `go/audit` só de acréscimo (`history`) num diretório próprio: o mesmo formato de linha e a mesma cadeia do log de decisão, checkpoints Ed25519 a cada 1000 linhas ou 1 minuto, segmentos que fecham com 8 MiB ou 30 minutos. Cada checkpoint também vai para o arquivo de eventos como `history.checkpoint`, para o SIEM guardar âncoras que o host não reescreve. Toda entrada leva `sprev`, o hash da entrada anterior do mesmo sujeito (o primeiro presente entre `dev`, `cert`, `dkey`, `ip`): a linha do tempo de um sujeito é uma cadeia própria, verificável sem as linhas dos outros sujeitos.

Retenção máxima de 24 horas. A cada minuto o histórico tira da memória toda entrada mais velha que `retention_hours` (padrão e máximo 24), fecha o segmento atual se ele tiver mais de 30 minutos, grava um checkpoint e remove, por `audit.Trail.Retain`, todo segmento fechado cuja última linha seja mais velha que `retention_hours` menos 31 minutos. Nenhuma linha fica 24 horas no disco. A remoção é uma linha `audit.retention` coberta pelo checkpoint seguinte, então um buraco na trilha sempre tem explicação. Se o expurgo falhar, o histórico grava `history.purge_failed` no arquivo de eventos e para de aceitar entradas até um expurgo dar certo.

Tetos: no máximo `max_memory_entries` entradas na memória (padrão 500000), `max_pending` junções abertas (padrão 10000), `max_disk_bytes` para a trilha (padrão 1 GiB). Passado um teto, o segmento fechado mais antigo é removido antes da hora (uma linha `audit.retention` com o motivo) ou a entrada nova é contada como descartada; a contagem sai como `history.capacity`.

## 5. Sessões, alertas e congelamento

Uma sessão é uma sequência de entradas de um sujeito sem intervalo de `idle_minutes` (padrão 30, de 5 a 240). O pseudônimo dela é o pseudônimo `session` do pseudônimo do sujeito, um `|` e o `at` da primeira entrada.

Gatilhos:

| Tipo | Quando |
|---|---|
| `flow_high` | `flow_level` é `high` |
| `waf_block` | o WAF interrompeu o pedido (`waf_block` com `waf_mode` diferente de `monitor`; modo desconhecido conta como bloqueando) |
| `divert` | o pedido foi desviado para a zona de engano |
| `egress_block` | o sensor de um servidor legado bloqueou uma conexão de saída (`egress_blocked` na saída do coletor, S-0037): o evento não nomeia aparelho, então é congelada a sessão atual de cada sujeito cujo pedido pode ter chegado ao backend (`allow`, `monitor-allow` ou decisão desconhecida, inclusive pedidos ainda em andamento ou cujas linhas chegam atrasadas, congelados quando a junção fecha) nos `egress_window_minutes` anteriores (padrão 2, no máximo 10), do mais recente para o mais antigo; uma linha `history.trigger` registra o sensor e as contagens |
| hora do `egress_block` | a janela usa as horas reais dos bloqueios (`blocked[].last`), não a hora em que o coletor aceitou o evento; bloqueio aceito com sensor ou hora ilegíveis ainda dispara (sensor `unknown`, hora da leitura) e é contado. Bloqueio do WAF ou desvio que chega depois de a junção fechar ainda congela o pedido gravado (por 10 minutos) na sessão do próprio pedido. `blocked[].last` ilegível alarga a janela para 10 minutos antes da entrega e é contado. Toda contagem (linhas de fonte recusadas por fonte, órfãos, latências e congelamentos cortados, pedidos ruins) vai ao SIEM como `history.capacity`. |
| `manual` | um operador pediu: `possessio-history freeze`, ou um arquivo de pedido que a console grava em `requests/` |

Num gatilho o histórico congela a linha do tempo do sujeito desde o início da sessão atual (ou desde a entrada mais antiga ainda guardada, se a sessão começou há mais de 24 horas) até a entrada que disparou, num pacote de evidência, em `holds/`, modo 0600. O mesmo sujeito, sessão e tipo de gatilho congelam no máximo uma vez a cada `dedup_minutes` (padrão 10); no máximo `max_freezes_per_hour` (padrão 60) pacotes são gravados; passado isso, `history.freeze_capped` vai para o arquivo de eventos. Uma linha `history.freeze` (id, gatilho, sujeito, sessão, linhas, primeiro e último seq, resumo, data da retenção) entra na trilha e um evento `history.freeze` vai ao SIEM.

Pacote de evidência (`possessio-history-evidence/1`, JSON):

```json
{"format":"possessio-history-evidence/1","id":"ev-…","created":"…","trigger":{"kind":"flow_high","at":"…","reason":"…","by":"system"},
 "subject":"h1.…","session":"h1.…","hold_until":"…","key":"hist-1","lines":["{…}"],"sig":"…"}
```

`lines` são as linhas da trilha, sem mudança, em ordem. `sig` é Ed25519, base64url, sobre os campos unidos por quebra de linha: `format`, `id`, `created`, `trigger.kind`, `trigger.at`, `trigger.reason`, `trigger.by`, `subject`, `session`, `hold_until`, `key` e depois cada linha.

Verificação (`possessio-history verify -package`), vale a primeira falha: `format`, `unknown_key`, `signature`, `empty`, `line_hash` (o hash de uma linha não é `H(prev, corpo)`), `line_json`, `line_type` (só `history.request`), `order` (o `seq` precisa crescer), `subject` (toda linha tem o sujeito em `dev`, `cert`, `dkey` ou `ip`), `subject_chain` (o `sprev` de cada linha é o hash da linha anterior). Com `-trail DIR`, cada linha também precisa estar na trilha, cuja cadeia e checkpoints precisam conferir.

O pacote tem retenção própria: `hold_until` = hora do congelamento + `hold_days` (padrão 90, de 1 a 3650). O expurgo de 24 horas nunca mexe em `holds/`; o expurgo das retenções só remove um pacote depois do `hold_until`.

## 6. Consulta, exportação e acesso

Subcomandos do `possessio-history`:

| Comando | Faz |
|---|---|
| `run -config ARQ` | segue as fontes, mantém a trilha, expurga, congela, serve o endpoint administrativo |
| `query -config ARQ -subject P \| -session P \| -kind T -value V -reason M -by NOME [-since T]` | imprime a linha do tempo da trilha conferida, uma entrada JSON por linha; consulta por valor cru é reidentificação e é auditada como `pseudonym` |
| `freeze -config ARQ -subject P -reason M -by NOME` | grava um pedido manual em `requests/` (o processo em execução congela) |
| `verify -config ARQ \| -package ARQ -pub ARQ [-trail DIR]` | confere a trilha, ou um pacote |
| `export -package ARQ [-pub ARQ]` | imprime a linha do tempo do pacote em JSON (recusa se `-pub` vier e o pacote não conferir) |
| `pseudonym -config ARQ -kind T -value V -reason M -by NOME` | reidentificação por candidato, auditada na trilha da CLI (`<dir>/cli`) antes da resposta (§3) |
| `keygen -keyring ARQ -id ID` / `signkey -out ARQ` | chave de pseudônimo nova (vira a ativa) / chave Ed25519 de assinatura nova |
| `vault …` | §7 |

Configuração (campo desconhecido é recusado; arquivos de chave não podem ser legíveis por grupo ou outros):

```json
{"dir": "/var/lib/possessio-history", "keyring": "/etc/possessio/history-keys.json",
 "signing_key": "/etc/possessio/history-signing.pem", "signing_key_id": "hist-1",
 "events": "/var/log/possessio/history-events.jsonl",
 "inputs": {"decision_log": "/var/log/possessio/decisions.jsonl", "gate_feed": "/var/log/possessio/history-feed.jsonl",
            "waf": "/var/log/possessio/waf.log", "access": "/var/log/envoy/access.jsonl",
            "deceive": "/var/log/possessio/divert.jsonl", "collector": "/var/log/possessio/collector.jsonl"},
 "retention_hours": 24, "idle_minutes": 30, "join_seconds": 10, "hold_days": 90, "egress_window_minutes": 2,
 "admin": {"listen": "127.0.0.1:9451", "cert": "/etc/possessio/history.crt", "key": "/etc/possessio/history.key",
           "client_ca": "/etc/possessio/console-ca.crt", "allowed_clients": ["possessio-console"]},
 "vault": {"dir": "/var/lib/possessio-vault", "keyring": "/etc/possessio/vault-keys.json", "retention_days": 90}}
```

O endpoint administrativo é só leitura e escuta no loopback por padrão: TLS 1.2+, certificado de cliente exigido e conferido contra `admin.client_ca`, com o nome comum do certificado em `admin.allowed_clients`. Rotas: `GET /v1/timeline?subject=` ou `?session=` (no máximo 10000 entradas), `GET /v1/subjects` (sujeitos com gatilho nas últimas 24 horas, no máximo 200), `GET /v1/holds`, `GET /v1/holds/{id}`, `GET /v1/verify`. Qualquer outro método é 405. Todo acesso, recusado ou não, acrescenta `history.access` (cliente, rota, sujeito, contagem, status) à trilha de acesso (`history-access`) antes de responder.

Os eventos para o SIEM vão para `events` (linhas JSON, 0600), que o `possessio-telemetry` segue (`inputs.history`): `history.freeze`, `history.freeze_capped`, `history.checkpoint`, `history.capacity`, `history.purge_failed`, `history.source_chain_broken`.

## 7. Cofre de evidências do engano

Dentro da zona de engano tudo é tráfego do atacante contra dados falsos, então aqui o corpo pode ficar. Um pedido desviado ainda pode levar a credencial de um usuário real (token roubado, falso positivo), então valor de credencial nunca chega ao cofre. `zone.StartRecording` entrega cada pedido e resposta a um `vault.Vault`:

- Cada registro: método, caminho e query, cabeçalhos do pedido, corpo do pedido (no máximo 64 KiB, marca `truncated`), status, cabeçalhos e corpo da resposta (no máximo 64 KiB). No máximo 4 MiB e 2000 registros por sessão e `max_bytes` (padrão 2 GiB) para o cofre; passado um teto, a sessão deixa de ser gravada e `vault.capacity` é registrado.
- Máscara, antes de cifrar (`vault.Redact`, BK-EV09): o valor de um cabeçalho de credencial do pedido é sempre trocado por `[redacted]` e só o nome fica: `authorization`, `proxy-authorization`, `dpop`, `cookie`, `set-cookie`, `possessio-context`, `x-possessio-user`, `x-possessio-device`, `possessio-pow`, `possessio-challenge-response`, `possessio-pass`, `secure-session-response`, `sec-secure-session-id`, `sec-session-response`, `sec-session-id`, `x-forwarded-client-cert`, `x-client-cert`, `client-cert`, `client-cert-chain`, `x-api-key`, `x-csrf-token`, `x-xsrf-token`. Todo outro valor de cabeçalho, cada segmento do caminho, cada par da query e o corpo passam pela heurística de segredo da telemetria (`telemetry.LooksSecret`, BK-T21: token JOSE, PEM, prefixo `Bearer`/`DPoP`/`Basic`, JWK privada, cabeçalho de credencial, nome de cookie de sessão ou de senha), crus e desescapados; quando ela acusa, o valor sai mascarado: valor de cabeçalho vira `[redacted]`, segmento do caminho ou valor da query vira `%5Bredacted%5D` (par cujo nome acusa sozinho é trocado inteiro), corpo JSON é mascarado campo a campo (também campos cujo nome acusa, como `password` ou `d`), corpo de formulário (`application/x-www-form-urlencoded`) par a par, e qualquer outro corpo que acuse vira `[redacted]`. Se o que sobrou ainda acusar junto, todos os valores são mascarados. Pedido sem nada que acuse é gravado sem mudança, byte a byte. A resposta é o dado falso da zona e é gravada como está. A heurística é uma segunda linha: credencial sob um nome que ela não conhece, num corpo que não é JSON nem formulário, ainda pode ser gravada (§10, ST-418).
- Cifra: uma chave de dados aleatória de 256 bits por sessão, envelopada com a chave do cliente (AES-256-GCM, nonce de 96 bits aleatório, dados adicionais `possessio-vault/1` ‖ 0x00 ‖ kid ‖ 0x00 ‖ sessão). Cada registro é selado com a chave de dados (dados adicionais `possessio-vault-record/1` ‖ 0x00 ‖ sessão ‖ 0x00 ‖ seq ‖ 0x00 ‖ prev). Um arquivo por sessão: uma linha de cabeçalho com a chave envelopada e o kid, depois uma linha por registro com `seq`, `ts`, `ct` (nonce ‖ texto cifrado, base64url), `prev`, `hash` = `H(prev, corpo)`. A cadeia confere sem decifrar. O arquivo de chaves do cofre tem a mesma forma e as mesmas checagens do de pseudônimos.
- Acesso na hora (JIT): `possessio-history vault grant -to NOME -by NOME -session ID|* -hours N -reason M` acrescenta uma linha `vault.grant` (no máximo 8 horas, quem recebe não é quem concede) à trilha de acesso do cofre. `vault read` e `vault export` só decifram com o id de uma concessão vigente, que nomeie o leitor e cubra a sessão, e acrescentam `vault.read` ou `vault.export` antes de imprimir qualquer coisa.
- Retenção: `retention_days` (padrão 90, de 1 a 365). `vault purge` (rodado também a cada hora por quem hospeda a zona) remove as sessões cujo último registro é mais velho e registra `vault.purge`.
- Exportação: `vault export` imprime um resumo do ataque (`possessio-deceive-summary/1`: sessão, primeira e última hora, contagem de pedidos, métodos e modelos de caminho com contagens, nomes de parâmetros, status) e, com `-contracts ARQ`, um candidato por modelo de caminho no formato de patch virtual do guard (`action: block_route`, `mode: monitor`, validade de 14 dias, o pedido do atacante como `evidence`). Os candidatos só são impressos: alguém precisa revisar, assinar e carregar (BK-G30). A evidência sai em texto claro, então o pedido passa de novo por `vault.Redact` antes de ser usado, também para registros gravados antes de a máscara existir (BK-EV10): só o cabeçalho `content-type`, o alvo com segmentos e valores da query mascarados, e o corpo, a menos que tenha sido mascarado inteiro. Pedido cujo caminho mascarado não casa mais com a rota não vira candidato. O resumo lê cada registro com o parser estrito (`jsonstrict`): registro com membro duplicado, desconhecido ou faltando, tipo errado ou dado depois do objeto é pulado.

## 8. Console

A tela "História do aparelho" (BK-CO27) lê o diretório da trilha só para leitura (`-history-dir`, `-history-pub`): sujeitos com alerta nas últimas 24 horas, a linha do tempo de um sujeito ou sessão (decisão, sinais, regras do WAF, desvio), a verificação da cadeia e um botão de congelar para admins, que grava um pedido em `-history-requests` e registra o congelamento na trilha da console. A console não guarda chave de pseudônimo nem de assinatura.

Ao lado dos sujeitos com alerta, a tela lista os últimos sujeitos vistos: em observação nada é bloqueado, então poucos pedidos geram alerta, e a tela pareceria vazia com uma trilha cheia por trás.

### 8.1 Instalação padrão

O Compose de produção sobe o `possessio-history` (serviço `history`, mesma imagem da telemetria) com o endurecimento da suíte, sem rede nenhuma, 128 MiB e só os dois segredos dele. Toda fonte é um arquivo montado só para leitura: o log de decisão e o feed de história do gate, o log do WAF, as linhas do coletor e a linha por pedido da borda. O `service-setup.sh ensure history`, que o `start.sh` chama a cada subida, cria uma vez o que falta: o chaveiro dos pseudônimos e a chave de assinatura híbrida (feitos pela própria imagem verificada, sem rede), a chave pública com que a console confere, o `history.json` e as pastas. Nunca troca chave que já existe.

- **Desligar.** `POSSESSIO_HISTORY=off` no `host.env` e `start.sh`: o serviço vai a zero réplicas, o gate para de escrever o feed, a console diz que não está conectada, a cópia da borda para, o `systemd-tmpfiles` limpa a cópia em até um dia e, a cada `start.sh`, o `service-setup.sh` apaga o feed do gate com o giro guardado e os segmentos da trilha parados há mais de um dia, do mais antigo para o mais novo, nunca do meio. Os pacotes congelados seguem o prazo deles. A trilha nunca fica sob o `systemd-tmpfiles`: remoção sem linha `audit.retention` impediria a história de subir. Quando ela volta e acha os segmentos mais antigos removidos sem registro, grava o registro (checkpoint assinado, `history.capacity` com `what=unrecorded_removal`) só se o segmento mais antigo que ficou abriu antes da retenção e o resto confere; senão recusa.
- **Tamanho.** `max_disk_bytes` de 32 MiB e `max_memory_entries` de 20000 cabem nos 128 MiB do serviço e da console, que lê a trilha inteira. São perto de 45 mil pedidos; acima disso os mais antigos saem antes de 24 horas e o SIEM recebe `history.capacity`. Num site mais movimentado, aumente os dois no `history.json` junto com a memória de `history` e `console`.
- **Configuração antiga da borda.** Um `envoy.yaml` gerado antes dos quatro campos segue funcionando; as entradas ficam sem latência, tamanhos e certificado até o próximo `apps.sh apply`.
- **Chave de assinatura perdida.** A trilha antiga não continua com outra chave, então a pasta inteira vai para `history.<hora>` ao lado e começa uma trilha nova. Nada é apagado.
- **Fim cortado.** Uma trilha que termina antes do último checkpoint conhecido (BK-DH23) aparece quebrada na console e no `verify`, o SIEM recebe `history.source_chain_broken` com `source=history_trail`, e o serviço recusa subir sobre ela. Depois de guardar o que existe para a investigação, mova a pasta `history` inteira do diretório de dados para o lado e rode o `start.sh`: começa uma trilha nova, e a testemunha da console sobre a antiga sai (BK-DH24). Nada mais da proteção depende dela.
- **Fora do padrão:** a entrada `deceive`, o endpoint de administração e o cofre.

## 9. Regras

| Regra | Texto |
|---|---|
| BK-DH01 | Uma entrada só tem os campos do §1, com gramáticas fixas; entrada com qualquer outro campo, ou valor fora da gramática, é recusada antes de ser gravada. |
| BK-DH02 | Nunca se grava corpo, valor de cabeçalho, valor de query, token, proof, certificado ou identificador cru. Caminhos passam por `NormalizePath` (§1.1) no gate e de novo no histórico; tamanhos são faixas (§1.2). |
| BK-DH03 | Identificadores viram pseudônimos `h1` com o arquivo de chaves do cliente (§3); o arquivo não pode ser legível por grupo ou outros; chaves têm pelo menos 32 bytes; a rotação mantém as chaves antigas para consulta. |
| BK-DH04 | Reidentificação só por candidato, exige o arquivo de chaves e um motivo, e é gravada na trilha de acesso antes da resposta. Não existe tabela reversa. |
| BK-DH05 | A linha do tempo é uma trilha `go/audit` com checkpoints assinados a cada 1000 linhas ou 1 minuto, cada um também enviado ao SIEM. |
| BK-DH06 | Cada entrada se ancora na linha do log de decisão (`dl_seq`, `dl_hash`); a cadeia do log de decisão é conferida durante a leitura, e uma quebra vai ao SIEM. |
| BK-DH07 | Cada entrada leva `sprev`, o hash da entrada anterior do mesmo sujeito. |
| BK-DH08 | Nenhuma entrada fica mais de `retention_hours` (no máximo 24) na memória nem 24 horas no disco; o expurgo fica registrado na cadeia; expurgo que falha para a entrada e alerta. |
| BK-DH09 | Memória, junções abertas e disco têm teto; remoção antecipada e descartes são registrados e contados. |
| BK-DH10 | As fontes só se juntam pelo id de pedido gerado pela borda, dentro de `join_seconds`; toda linha é lida com parser estrito e tamanho limitado; linha que não confere é contada, nunca ecoada. Valor presente com tipo errado ou fora da gramática recusa a linha inteira (nunca vira zero, texto vazio ou hora da ingestão); campo que o escritor sempre grava (`v`, `seq`, `ts` em UTC, e `rid`, `decision`, `status` nas linhas de decisão) é obrigatório; lista acima do teto é recusada, não cortada; casamento do WAF que não entra inteiro conta como recusado. Método ou rota do gate fora da forma curta da entrada, e decisão, motivo ou motivo de fluxo fora da gramática (as extensões do gate os escrevem sem conferir), ficam vazios e são contados (decisão vazia é desconhecida) (`history.capacity` `fields_blanked`); o resto da linha segue. Linha recusada ainda conta quebra de cadeia (`history.source_chain_broken`) e o aviso do gate de linhas perdidas (`dropped_before`) dela ainda sai como `history.source_lines_lost` (aviso ilegível conta como perda de tamanho desconhecido); linha do WAF ou do coletor de outra gramática é contada (a linha de modo do WAF é lida, não contada), latência acima do teto é contada, `"-"` é lido como ausente, e o gatilho de saída bloqueada congela também pedidos de decisão desconhecida, não só os encaminhados. |
| BK-DH11 | Uma sessão é uma sequência de entradas de um sujeito sem intervalo de `idle_minutes`. |
| BK-DH12 | Os gatilhos são `flow_high`, `waf_block`, `divert`, `egress_block` e `manual`; cada um congela desde o início da sessão; com deduplicação por sujeito, sessão e tipo, e teto por hora. |
| BK-DH13 | Um pacote de evidência guarda as linhas da trilha sem mudança e é assinado com Ed25519 sobre os campos do §5. |
| BK-DH14 | A verificação falha na primeira de: formato, chave desconhecida, assinatura, vazio, hash da linha, JSON da linha, tipo da linha, ordem, sujeito, cadeia do sujeito. |
| BK-DH15 | O expurgo de 24 horas nunca remove pacote; um pacote só é removido depois do `hold_until`. |
| BK-DH16 | O endpoint administrativo é só leitura, exige certificado de cliente da CA configurada com nome comum permitido e registra todo acesso antes de responder. |
| BK-DH17 | Congelamentos manuais vêm da CLI ou de arquivos de pedido em `requests/` (diretório 0700); o pedido nomeia o operador, que vai para o pacote (`trigger.by`). |
| BK-DH18 | Congelamentos, tetos, checkpoints, capacidade e falhas de expurgo vão ao SIEM pelo `possessio-telemetry`. |
| BK-DH19 | O gate só grava o feed de histórico quando configurado, fora do caminho do pedido (fila limitada, descartes contados), e nunca muda a decisão por causa dele. |
| BK-DH20 | A console lê o histórico só para leitura, mostra apenas pseudônimos e pede congelamentos por `requests/`; só admins podem pedir. |
| BK-DH21 | **Ligada por padrão.** A instalação de produção sobe a história sem rede, com toda fonte só para leitura e com chaves criadas uma vez pela imagem verificada; falha no preparo nunca para a proteção, e `POSSESSIO_HISTORY=off` desliga (§8.1). |
| BK-DH22 | A linha por pedido da borda chega à história por uma cópia feita por uma unidade sem rede, com a conta do contêiner; a cópia leva o endereço do cliente em claro, fica no máximo dois giros e nunca vai à console nem ao SIEM. Linha com o campo do certificado `null` é pedido sem certificado, nunca linha recusada. |
| BK-DH23 | **O fim também conta.** O último checkpoint assinado fica em `anchor.json`, ao lado da pasta da trilha e não dentro dela, gravado depois de o checkpoint estar no disco. Quem lê a trilha (serviço, console, `verify`) recusa a que não contém esse checkpoint, e o serviço no ar compara também com o último que ele mesmo assinou. Toda subida grava uma linha `history.start` e assina na hora: o disco e o SIEM têm um checkpoint desde a primeira subida. Trilha sem âncora sobe, e o SIEM recebe `history.capacity` com `what=anchor_missing`. |
| BK-DH24 | **Uma testemunha fora do alcance de quem escreve.** A âncora fica no volume do contêiner da história, e esse contêiner tem a chave que assina os checkpoints: ele, ou quem grava na pasta dele, apaga a âncora junto com o fim ou põe de volta uma mais velha. A console guarda a cópia dela do último checkpoint que leu, `history-witness.json` na pasta de estado dela, que o contêiner da história não monta (um teste do Compose de produção confere). A cópia só aceita checkpoint que confere com a chave pública fixada e só anda para a frente; trilha que não chega até ela aparece quebrada, e cópia ilegível também. Cópia que não confere com a chave fixada é da chave anterior e é substituída. O `service-setup.sh` só a apaga quando uma trilha nova começa no host: a pasta `history` não existe (instalação, chave nova, pasta tirada do caminho pelo operador), ou o desligamento da história podou o último segmento. |
| BK-EV01 | O cofre só grava sessões desviadas na zona de engano, com os tetos do §7. |
| BK-EV02 | Cada sessão tem a própria chave de dados, envelopada com a chave do cliente; os registros são selados com AES-256-GCM com dados adicionais que prendem sessão, seq e o hash anterior. |
| BK-EV03 | Os registros são encadeados por hash sobre o texto cifrado; qualquer mudança, remoção ou reordenação falha na verificação sem a chave. |
| BK-EV04 | Ler ou exportar exige uma concessão vigente que nomeie o leitor e cubra a sessão; concessões duram no máximo 8 horas e ninguém concede a si mesmo. |
| BK-EV05 | Concessões, leituras, exportações e expurgos são acrescentados à trilha de acesso do cofre antes de qualquer coisa ser mostrada. |
| BK-EV06 | Sessões são removidas depois de `retention_days` (padrão 90, no máximo 365). |
| BK-EV07 | A exportação gera um resumo do ataque e, com um conjunto de contratos, candidatos a patch virtual só em monitor; nada é carregado automaticamente. |
| BK-EV08 | O arquivo de chaves do cofre segue a BK-DH03. |
| BK-EV09 | O valor de um cabeçalho de credencial do pedido (lista do §7) nunca chega ao cofre, nem cifrado; valores de cabeçalho, segmentos do caminho, valores da query e o corpo que acusam na heurística de segredo da BK-T21 são mascarados antes de cifrar; pedido sem nada que acuse é gravado sem mudança. |
| BK-EV10 | A exportação nunca imprime query nem corpo crus: a evidência do candidato passa pela máscara da BK-EV09, corpo mascarado inteiro fica de fora, e pedido cujo caminho mascarado não casa mais com a rota não vira candidato. |

## 10. Ameaças

| ID | Ameaça | Mitigação | Regras | Risco |
|---|---|---|---|---|
| ST-400 | O histórico vira um depósito de dados pessoais: corpos, valores de cabeçalho ou de query, tokens | Lista fechada de campos com gramáticas, normalização no gate e de novo no histórico, recusa antes de gravar; propriedade provada em Lean; parsers com fuzzing | BK-DH01, BK-DH02 | Alto → Baixo |
| ST-401 | Pseudônimos revertidos por enumeração (endereços, ids de aparelho) | HMAC com a chave do cliente, domínio próprio, arquivo de chave não legível por outros; reidentificação só com a chave e auditada | BK-DH03, BK-DH04 | Alto → Médio |
| ST-402 | Dado fica além de 24 horas (expurgo parado, segmento que nunca fecha) | Expurgo a cada minuto, segmentos fechados por tempo, expurgo exato da memória, entrada para quando o expurgo falha; residual: backups e snapshots do host | BK-DH08 | Médio |
| ST-403 | Alguém com acesso ao host altera, apaga ou reordena entradas para esconder um ataque | Cadeia de hash, cadeia por sujeito, checkpoints assinados enviados ao SIEM, âncora no log de decisão | BK-DH05, BK-DH06, BK-DH07 | Alto → Baixo |
| ST-404 | Um pacote de evidência é forjado ou alterado depois do congelamento | Assinatura Ed25519, hashes das linhas, cadeia do sujeito, conferência opcional contra a trilha | BK-DH13, BK-DH14 | Médio → Baixo |
| ST-405 | Um atacante dispara alertas em massa para lotar o disco de pacotes | Deduplicação por sujeito, sessão e tipo, teto por hora, teto de disco, alarme | BK-DH09, BK-DH12 | Médio → Baixo |
| ST-406 | Um atacante espalha o ataque por aparelhos e endereços, ou espera, para o início da sessão sumir | 24 horas guardadas, vários gatilhos, congelamento manual por sujeito, pseudônimos de conta e endereço em cada entrada; residual: ataque mais lento que 24 horas | BK-DH11, BK-DH12 | Médio |
| ST-407 | O histórico é lido sem autorização pelo endpoint ou pela console | Certificado de cliente com nome permitido, só leitura, todo acesso auditado; sessão da console e papel admin para congelar | BK-DH16, BK-DH20 | Médio → Baixo |
| ST-408 | Uma linha de fonte forjada prende eventos a outro aparelho | Junção só pelo id de pedido gerado na borda, parser estrito, cadeia do log de decisão conferida, arquivos das fontes de posse dos componentes | BK-DH06, BK-DH10 | Médio → Baixo |
| ST-409 | Tráfego alto esgota a memória ou o disco do histórico | Tetos de memória, junções e disco, remoção antecipada registrada | BK-DH09 | Médio → Baixo |
| ST-410 | O conteúdo do cofre vaza (cargas do atacante podem levar dados roubados ou malware) | Chave por sessão envelopada pela chave do cliente, arquivos 0600, leitura só na hora | BK-EV02, BK-EV04 | Alto → Médio |
| ST-411 | Alguém de dentro lê o cofre sem necessidade | Concessões com prazo e escopo, nunca a si mesmo, toda leitura auditada; residual: quem tem o arquivo da chave do cofre | BK-EV04, BK-EV05 | Médio |
| ST-412 | Registros do cofre são alterados ou apagados | Cadeia sobre o texto cifrado, dados adicionais que prendem seq e hash anterior | BK-EV02, BK-EV03 | Médio → Baixo |
| ST-413 | Um atacante lota o cofre com corpos grandes | Tetos por registro, por sessão e total, limites de capacidade da zona | BK-EV01 | Médio → Baixo |
| ST-414 | Um candidato exportado quebra ou afrouxa a produção | Candidatos são ações do guard que só restringem, em monitor, compiladas pelo guard, nunca carregadas automaticamente | BK-EV07 | Baixo |
| ST-415 | Sessões do cofre ficam além da retenção | Expurgo pela data do último registro, testado, registrado | BK-EV06 | Baixo |
| ST-416 | Uma chave de pseudônimo rotacionada ou vazada expõe entradas antigas ou as esconde das consultas | Id da chave em todo pseudônimo, todas as chaves tentadas na consulta, rotação documentada; chave vazada importa só para as 24 horas guardadas e para os pacotes | BK-DH03 | Médio |
| ST-417 | Quem escreve em `requests/` forja congelamentos manuais | Diretório 0700 compartilhado só com a conta da console; congelar só preserva dado, nunca mostra; o pedido nomeia o operador | BK-DH17 | Baixo |
| ST-418 | A credencial de um usuário real chega ao cofre (token roubado reusado pelo atacante, falso positivo desviado) e fica 90 dias | Valores de cabeçalho de credencial trocados antes de cifrar; valores de cabeçalho, caminho, query e corpo mascarados pela heurística de segredo; fuzzing de idempotência; residual: credencial sob nome que a heurística não conhece, em corpo que não é JSON nem formulário | BK-EV09 | Alto → Médio |
| ST-419 | A exportação imprime o pedido do atacante em texto claro e vaza uma credencial na query ou no corpo | Evidência mascarada de novo na exportação, também para registros antigos; corpo mascarado inteiro fica de fora; só `content-type` entre os cabeçalhos | BK-EV10 | Médio → Baixo |
| ST-1151 | O serviço da história, ligado por padrão e que lê todos os logs, é comprometido por uma linha que o atacante controla e usado para exfiltrar ou para mudar um log | Sem rede nenhuma, fontes montadas só para leitura, leitor estrito que recusa em vez de adivinhar, só os segredos dele, sem capability, raiz só leitura | BK-DH21 | Médio → Baixo |
| ST-1152 | O preparo da história falha (segredos em memória, imagem não verificada, disco cheio) e a pilha não sobe, ou sobe com uma história que não assina nada | Arquivos vazios, zero réplicas e a console dizendo que não está conectada; a proteção sobe; o erro nomeia o que falta; o serviço só sobe com os quatro arquivos | BK-DH21 | Médio → Baixo |
| ST-1153 | A cópia da linha da borda guarda endereços de clientes no disco depois de a história ser desligada ou parar | Giro diário ou a 100 MiB com uma cópia antiga; `systemd-tmpfiles` limpa a cópia parada há um dia, e o `service-setup.sh` o feed do gate e a trilha velha com a história desligada; pasta 0700 da conta do contêiner; a unidade é desligada junto | BK-DH22 | Médio → Baixo |
| ST-1192 | Alguém com acesso ao host apaga o segmento mais novo ou corta as últimas linhas, e o que sobra da cadeia ainda confere | Âncora fora da pasta da trilha, conferida por todo leitor, um checkpoint a cada subida, o último checkpoint do próprio serviço no ar, a testemunha da console, alerta no SIEM; residual: linhas mais novas que o último checkpoint (até 1 minuto) | BK-DH23, BK-DH24, BK-DH05 | Alto → Baixo |
| ST-1201 | Quem escreve a trilha (o contêiner da história, que tem a chave de assinatura, ou quem grava só na pasta dele) corta o fim e apaga a âncora, ou põe de volta uma âncora mais velha com a trilha daquele momento | Testemunha do último checkpoint lido guardada pela console na pasta de estado dela, que o contêiner da história não monta; só checkpoint que confere com a chave fixada, só para a frente; apagada só pelo host quando começa trilha nova; residual: a chave de assinatura está no contêiner da história, que pode assinar uma trilha forjada que começa depois de um registro de retenção além da testemunha, e pode tirar linhas que a console ainda não leu (o SIEM continua com os checkpoints) | BK-DH24, BK-DH23 | Alto → Médio |

## 11. Decisões

Ambiguidades resolvidas por quem implementou, do jeito mais conservador, enquanto o mantenedor não decide:

1. O log de decisão continua sem caminho (BK-S4, flow-path.pt-BR.md). O caminho normalizado vem de um feed separado que o gate só escreve quando configurado, e o histórico normaliza de novo.
2. Latência e tamanhos vêm de quatro campos acrescentados ao access log de referência do Envoy (`duration`, `bytes_in`, `bytes_out`, `peer_cert`); sem eles a entrada fica sem esses campos.
3. Os pseudônimos do histórico têm domínio e chave próprios, não os da telemetria: juntar com o SIEM exige a chave (§3).
4. Sessão é definida por intervalo de inatividade, porque o log de decisão não leva identificador de sessão.
5. Reidentificação só por candidato; nenhuma tabela reversa, nem cifrada.
6. Congelar é um retrato no momento do gatilho; um alerta depois, na mesma sessão, gera outro pacote (depois da deduplicação).
7. Retenções não têm liberação antecipada: o pacote fica até o `hold_until`.
8. Concessões do cofre exigem duas pessoas (quem recebe não é quem concede) e duram no máximo 8 horas.
9. Os candidatos a patch são `block_route` em `monitor`: a ação mais restritiva que não exige padrão de campo, para uma pessoa estreitar.
10. O cofre só grava quando quem implanta liga `zone.StartRecording`; o desvio não está ligado no gate da `main`, então o gatilho `divert` lê um arquivo de eventos escrito por quem implanta.
11. O bloqueio de saída do sensor chegou à `main` enquanto isto era escrito (S-0037). Ele nomeia um servidor, não um aparelho, então `egress_block` congela todo sujeito que chegou ao backend numa janela curta antes dele, sob os mesmos tetos: mais pacotes que o estritamente necessário, em vez de perder o que importa.
12. Ao subir, as fontes são seguidas do fim: linhas gravadas com o processo parado não são juntadas, em vez de arriscar contar um pedido duas vezes na cadeia.
13. O cofre mascara em vez de descartar o pedido cujo cabeçalho, query ou corpo tem cara de segredo: o ataque continua legível e só o valor sai. Corpo JSON ou de formulário é mascarado campo a campo para manter a carga do atacante nos outros campos; qualquer outro, inteiro. A heurística é a da telemetria (BK-T21), então o cofre e o SIEM recusam os mesmos valores.

## 12. Pendências

- Ligar o desvio para o engano no gate (aí o gate escreve os eventos `divert`).
- Chaves do cofre e de pseudônimo num KMS em vez de arquivo.
- Pacote que cubra os pedidos depois do gatilho (congelamento de acompanhamento).
- Lembrar a posição de leitura entre reinícios: hoje as fontes são lidas do fim quando o processo sobe, então linhas gravadas com ele parado não entram (sem duplicar, mas com um buraco).
