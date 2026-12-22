# Telemetria, trilha de auditoria e exportação para o SIEM

[English](../telemetry.md) · **Português (Brasil)** · [Español](../es/telemetry.md) · [简体中文](../zh-Hans/telemetry.md)

O `possessio-telemetry` pega o que a suíte registra (decisões do gate, eventos do guard, auditoria da deception, casamentos do WAF Coraza, resultados do sensor e do fence, alertas de tempo de execução do Tetragon, trocas de bundle do plano de controle), transforma tudo num formato único de evento sem segredos, mantém uma trilha de auditoria à prova de adulteração e manda para o seu SIEM por syslog. As regras estão em [spec/suite/telemetry.pt-BR.md](../../spec/suite/telemetry.pt-BR.md); a decisão é o [S-0019](../../spec/suite/adr/S-0019-telemetry-and-siem-export.pt-BR.md).

## O que sai, e o que nunca sai

Todo evento segue o esquema [`possessio.telemetry/1`](../../spec/suite/telemetry-event.v1.schema.json): id, hora, tenant, fonte, tipo, severidade, resultado, um motivo tipado (`proof.MISSING`, `waf.INTERRUPTED`, `tetragon.egress`) e uma lista curta de atributos declarados por tipo. O que não está declarado é descartado e contado.

Nunca saem: tokens, provas DPoP, chaves, cookies, `Authorization`, corpos de requisição e resposta, query strings, caminhos crus, certificados, argumentos de processo, ambiente, dado casado do Coraza. IDs de aparelho, thumbprints de chave e de certificado, subjects e endereços de cliente saem como pseudônimos (`p1:…`), um HMAC com a chave do seu tenant: o SOC consegue correlacionar, e sem a chave ninguém reverte.

O gate nunca espera o SIEM. Se um SIEM está lento ou fora, os eventos esperam numa fila limitada e num spool em disco por destino; o que se perde é contado e relatado (`telemetry.dropped`), e os eventos de auditoria ficam na trilha local.

## Instalação padrão: ligada desde o início

O instalador sobe o `possessio-telemetry` junto com o resto da pilha: cria as chaves e os certificados dele, lê os logs do gate, do WAF e do coletor de sensores (só leitura) e guarda a trilha de auditoria assinada em `/srv/possessio/telemetry`. **Nada sai do servidor até você cadastrar um destino.** Uma instalação mais antiga ganha o mesmo na próxima atualização, sem nenhum comando a rodar.

Para apontar para o seu SIEM:

1. Libere no firewall a saída do servidor da proteção para o endereço e a porta do SIEM ([regras de saída](../network-egress.md)).
2. Se o certificado do SIEM vem de uma CA própria, ponha essa CA (PEM) no arquivo vazio que o instalador deixou e reinicie só a telemetria:

```bash
sudo install -m 0400 -o 65532 -g 65532 siem-ca.pem /etc/possessio/secrets/siem-ca
```

```bash
sudo docker restart $(sudo docker ps -q --filter label=possessio.component=telemetry)
```

   Para um SIEM que pede certificado de cliente, faça o mesmo com `siem-client-cert` e `siem-client-key`.
3. Na console, abra **SIEM**, **Adicionar destino**, e preencha transporte (`tls`, a não ser que o SIEM não tenha TLS), host, porta e formato. Com CA própria, escreva `secret:siem-ca` em "CA (referência)"; o certificado de cliente vai como `secret:siem-client-cert` e `secret:siem-client-key`. Certificado de CA pública não precisa de nada disso.
4. Use **Validar** (conecta e completa o handshake) e **Enviar teste**, e procure o evento `telemetry.test` no SIEM.

Bom saber:

- Para limitar os hosts que um destino pode usar, preencha `allowed_hosts` em `/etc/possessio/telemetry.json` (por exemplo `[".siem.example.com"]`) e reinicie a telemetria. Vem vazio: o operador escolhe na console.
- Para desligar, acrescente `POSSESSIO_TELEMETRY=off` ao `/etc/possessio/host.env` e rode `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. A proteção segue funcionando sem ela, e a tela SIEM diz que não está conectada. Tire a linha para religar; chaves, destinos e trilha ficam guardados.
- Se não der para criar as chaves ou os certificados (por exemplo, certificados internos do SPIRE em vez da CA do instalador), a pilha sobe sem a telemetria e o `start.sh` diz o que falta.
- Depois de um reinício a telemetria continua cada log de onde parou, mesmo que o arquivo tenha sido girado nesse meio-tempo. Só uma queda pode repetir os últimos segundos.
- Os alertas do Tetragon instalado no servidor também vão ao SIEM, com o serviço tirado do nome do binário. Só os eventos das políticas do Possessio, e de programas executados pelos serviços dele, são copiados para a telemetria; as linhas de comando do resto do servidor ficam onde estão.
- Os certificados entre a console e a telemetria se renovam sozinhos, junto com os dos outros serviços ([certificados internos](self-install.md#certificados-internos)).

Para conferir a trilha de auditoria da instalação padrão:

```bash
sudo sh -c 'docker run --rm --network none --user 65532:65532 --entrypoint /possessio-telemetry \
  -v /srv/possessio/telemetry/audit:/audit:ro -v /etc/possessio/telemetry/audit.pub.pem:/audit.pub.pem:ro \
  "$(docker inspect -f "{{.Config.Image}}" "$(docker ps -q --filter label=possessio.component=telemetry)")" \
  verify-audit -dir /audit -id telemetry -key "$(sed -n "s/.*\"key_id\": \"\([^\"]*\)\".*/\1/p" /etc/possessio/telemetry.json)=/audit.pub.pem"'
```

## Implantação fora da instalação padrão

1. Faça o gate gravar o log de decisão num arquivo que o serviço consiga ler: `POSSESSIO_DECISION_LOG_FILE=/var/log/possessio/gate-decisions.log` (o padrão é stdout).
2. Mantenha o export JSON do Tetragon no padrão `/var/run/cilium/tetragon/tetragon.log`; as políticas do BK-H31 ficam em `deploy/hardening/tetragon/`, e os pods levam o rótulo `possessio.component`.
3. Mande o stdout do `possessio-waf serve` (S-0021) e a saída do coletor de referência para arquivos. Outro filtro Coraza pode escrever o seu audit log JSON no lugar (entrada `coraza`).
4. Escreva a configuração local. Segredos são referências: `secret:<nome>` (o arquivo `/run/secrets/<nome>` do contêiner, sem leitura para grupo nem outros), `vault:<caminho>#<campo>` e `kms:<id>` em produção, `file:<caminho absoluto>` só com `"lab": true`.

```json
{
  "tenant": "acme",
  "host": "telemetry-1.example.com",
  "lab": false,
  "pseudonym_key_ref": "vault:secret/data/possessio/telemetry#pseudonym_key",
  "audit": { "dir": "/var/lib/possessio-telemetry/audit", "id": "tel-1", "key_id": "audit-2027",
             "signing_key_ref": "kms:possessio-audit-2027", "retention_days": 400 },
  "store": "/var/lib/possessio-telemetry/siem.json",
  "spool_dir": "/var/lib/possessio-telemetry/spool",
  "panel": { "listen": "10.0.10.5:8443", "cert_ref": "vault:secret/data/possessio/telemetry#tls_cert",
             "key_ref": "vault:secret/data/possessio/telemetry#tls_key",
             "client_ca_ref": "vault:secret/data/possessio/telemetry#panel_ca",
             "allowed_hosts": [".siem.example.com"] },
  "inputs": { "gate_log": "/var/log/possessio/gate-decisions.log", "waf": "/var/log/possessio/waf.log",
              "collector": "/var/log/possessio/collector.jsonl", "tetragon": "/var/run/cilium/tetragon/tetragon.log" }
}
```

5. Rode `possessio-telemetry run -config /etc/possessio/telemetry.json`. A API do painel escuta só no endereço de gestão, com mTLS; o operador é o subject do certificado do cliente.

Os resolvedores de Vault e KMS são ligados pelo deploy (nesta release são interfaces). No laboratório, `possessio-telemetry gen-audit-key -out audit.key > audit.pub` cria a chave Ed25519 dos checkpoints.

## Configurar destinos SIEM pelo painel

```bash
curl --cert operator.pem --key operator.key --cacert panel-ca.pem \
  -H 'Content-Type: application/json' -X POST https://10.0.10.5:8443/v1/siem/destinations \
  -d '{"id":"splunk","enabled":true,"transport":"tls","host":"sc4s.siem.example.com","port":6514,"format":"json","ca_ref":"vault:secret/data/possessio/siem#ca"}'
```

- `GET /v1/siem/destinations` lista os destinos com os alertas; `GET`, `PUT` e `DELETE /v1/siem/destinations/{id}` pedem `If-Match` com a versão devolvida no `ETag`.
- `POST …/{id}/validate` confere a configuração e, para TCP e TLS, conecta e completa o handshake. `POST …/{id}/test` manda um evento `telemetry.test` só para esse destino. Os dois têm limite de uma chamada por segundo por operador e respeitam `allowed_hosts`.
- TLS é o padrão. `tcp` e `udp` pedem `"allow_plaintext": true`; o painel mostra `plaintext_transport` e um evento de aviso se repete a cada hora.
- Remover o último destino que recebe auditoria mostra `audit_export_off`.
- Toda mudança é evento de auditoria com o operador, os campos alterados e os digests de antes e depois, e é entregue aos destinos ainda em vigor **antes** de a troca valer. A troca só pede a credencial do painel; quem a tiver pode mover os logs, que é o risco ST-154.

Por destino você escolhe `format` (`json`, `cef`, `leef`, `ocsf`), `facility` (padrão 20, `local4`), `min_severity`, `sources` (vazio quer dizer todas menos `deceive`; eventos de deception só vão onde `deceive` está listado), `types` (prefixos como `waf.`), `server_name`, `ca_ref` (CA fixada), `client_cert_ref` e `client_key_ref` (mTLS), `max_message`, `queue_size`, `spool_bytes`.

## Trilha de auditoria

Eventos da classe auditoria (mudanças no painel, mudanças de modo da deception, comandos do fence, achados de bypass, alertas kprobe do Tetragon, cadeias quebradas) entram numa trilha local antes de ser exportados. Cada linha encadeia o hash anterior, no mesmo formato do log de decisão do gate; a cada 1000 linhas ou 5 minutos sai um checkpoint Ed25519, também mandado ao SIEM como `audit.checkpoint`.

```bash
possessio-telemetry verify-audit -dir /var/lib/possessio-telemetry/audit -id tel-1 -key audit-2027=audit.pub
```

Ele aponta a primeira linha quebrada. Um corte depois do último checkpoint local se descobre comparando com o último `audit.checkpoint` que o seu SIEM guarda. Crie um alarme no SIEM para quando `telemetry.heartbeat` (a cada minuto) ou `audit.checkpoint` (pelo menos a cada 5 minutos enquanto houver atividade) pararem de chegar.

## Exemplos de SIEM

São pontos de partida. Nenhum foi testado contra uma instância real do produto; confirme o mapeamento de campos com o time do SIEM antes de um piloto.

### Splunk (JSON por TLS)

Receba com o Splunk Connect for Syslog (SC4S) ou com um heavy forwarder com entrada TCP em TLS, e leia o MSG como JSON.

```ini
# inputs.conf on a heavy forwarder
[tcp-ssl:6514]
sourcetype = possessio:telemetry
[SSL]
serverCert = /opt/splunk/etc/auth/siem.pem
requireClientCert = false
# props.conf
[possessio:telemetry]
KV_MODE = json
TIME_PREFIX = "ts":"
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3NZ
```

Destino: `{"id":"splunk","transport":"tls","host":"hf.siem.example.com","port":6514,"format":"json"}`.

### Consumidores de OCSF (Amazon Security Lake, Splunk, Elastic, Google SecOps e outros)

`format: "ocsf"` manda cada evento como um objeto OCSF 1.10.0 em JSON dentro do mesmo quadro RFC 5424. A decisão do gate chega como HTTP Activity (4002), os alarmes do WAF, do sensor, do fence, do tempo de execução e da cadeia de auditoria como Detection Finding (2004), e o resto como Base Event (0); o mapeamento completo está em [spec/suite/telemetry.pt-BR.md §7.1](../../spec/suite/telemetry.pt-BR.md). Tire o cabeçalho syslog no relay (ou pegue a parte da mensagem) e entregue o JSON como está à entrada OCSF. Campos sem lugar no OCSF ficam em `unmapped` com o nome do catálogo, e uma busca que funcionava no formato JSON continua achando lá.

### IBM QRadar (LEEF 2.0)

Crie uma fonte de log do tipo *Universal LEEF* com protocolo *TLS Syslog* na porta 6514. O ID do evento é o `type`, a categoria o atributo `cat`, a hora `devTime` com o `devTimeFormat` declarado.

Se um rsyslog repassar o LEEF no caminho, ponha `global(parser.escapeControlCharacterTab="off")` nele: por padrão o rsyslog grava o tab delimitador como `#011` (visto no teste de integração).

Destino: `{"id":"qradar","transport":"tls","host":"qradar.siem.example.com","port":6514,"format":"leef"}`.

### Micro Focus ArcSight (CEF)

Use um SmartConnector *Syslog Daemon* com TLS (TCP cru sobre TLS). Cabeçalho: vendor `Possessio`, produto `Possessio <fonte>`, signature id = tipo do evento, nome = motivo, severidade de 0 a 10. Os atributos chegam como chaves de fornecedor, como `possessioRoute`.

Destino: `{"id":"arcsight","transport":"tls","host":"arcsight.siem.example.com","port":6514,"format":"cef"}`.

### Elastic (JSON)

Elastic Agent ou Filebeat com a entrada syslog em TLS, e depois decodifique a mensagem como JSON.

```yaml
filebeat.inputs:
  - type: syslog
    format: rfc5424
    protocol.tcp:
      host: "0.0.0.0:6514"
      ssl.enabled: true
      ssl.certificate: /etc/filebeat/siem.pem
      ssl.key: /etc/filebeat/siem.key
    processors:
      - decode_json_fields: { fields: ["message"], target: "possessio" }
```

### Microsoft Sentinel

O Sentinel recebe syslog pelo Azure Monitor Agent num encaminhador Linux. Rode lá um rsyslog com escuta TLS (`imtcp` com `gtls`, moldura por contagem de octetos) e mande `format: cef` para o conector *Common Event Format via AMA*, ou `format: json` para uma tabela própria por uma regra de coleta de dados.

```text
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.Authmode="anon")
global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/ca.pem" DefaultNetstreamDriverCertFile="/etc/rsyslog.d/fwd.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/fwd.key")
input(type="imtcp" port="6514")
```

Destino: `{"id":"sentinel","transport":"tls","host":"fwd.siem.example.com","port":6514,"format":"cef"}`.

## Resolução de problemas

- `GET /v1/health` mostra os contadores de descarte e, por destino, o que foi enviado, o que está no spool e na fila, e se está conectado.
- `validate` devolvendo `failed` com TLS: confira o `server_name` contra o certificado do SIEM e o `ca_ref`.
- Nenhum evento do Tetragon: o pod está sem o rótulo `possessio.component`, ou o nome da política não começa com `possessio-`.
- `audit.chain_broken` vindo do `gate`: uma linha do log de decisão do gate foi editada ou removida; investigue isso antes de qualquer outra coisa.

Para ver o formato OCSF antes de cadastrar um destino, abra **SIEM e syslog →
Prévia de exemplo OCSF** na console. Os exemplos sintéticos de atividade HTTP,
achado de detecção e evento base usam o mesmo formatador do envio. A prévia
funciona sem destino configurado e não grava, envia ou lê eventos reais. Ela
mostra o corpo JSON, não o envelope de transporte syslog.
