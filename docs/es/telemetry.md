# Telemetría, pista de auditoría y exportación a SIEM

[English](../telemetry.md) · [Português (Brasil)](../pt-BR/telemetry.md) · **Español** · [简体中文](../zh-Hans/telemetry.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../telemetry.md).

`possessio-telemetry` toma lo que registra la suite (decisiones del gate, eventos del guard, auditoría de engaño, coincidencias del WAF Coraza, resultados de sensores y fences, alertas de runtime de Tetragon, cambios en los paquetes del plano de control), los convierte en una sola forma de evento sin secretos, mantiene una pista de auditoría a prueba de manipulación y la envía a su SIEM por syslog. Las reglas están en [spec/suite/telemetry.md](../../spec/suite/telemetry.md); la decisión es [S-0019](../../spec/suite/adr/S-0019-telemetry-and-siem-export.md).

## Qué sale y qué nunca sale

Cada evento tiene el esquema [`possessio.telemetry/1`](../../spec/suite/telemetry-event.v1.schema.json): id, hora, tenant, fuente, tipo, severidad, resultado, un motivo tipado (`proof.MISSING`, `waf.INTERRUPTED`, `tetragon.egress`) y una lista corta de atributos declarados por tipo. Todo lo que no esté declarado se descarta y se contabiliza.

Nunca se envían: tokens, pruebas DPoP, claves, cookies, `Authorization`, cuerpos de solicitud o respuesta, query strings, rutas sin procesar, certificados, argumentos de procesos, entorno, datos coincidentes de Coraza. Los ids de dispositivo, las huellas de claves, las huellas de certificados, los sujetos y las direcciones de clientes salen como seudónimos (`p1:…`), un HMAC con la clave de su tenant: el SOC puede correlacionarlos, y nadie sin la clave puede revertirlos.

El gate nunca espera al SIEM. Si un SIEM está lento o caído, los eventos esperan en una cola acotada y en un spool en disco por destino; lo que se pierde se contabiliza y se informa (`telemetry.dropped`), y los eventos de auditoría permanecen en la pista local.

## Instalación predeterminada: activada desde el inicio

El instalador inicia `possessio-telemetry` junto con el resto de la pila: crea sus claves y certificados, lee los logs del gate, del WAF y del recolector de sensores (solo lectura) y guarda la pista de auditoría firmada en `/srv/possessio/telemetry`. **Nada sale del servidor hasta que usted agregue un destino.** Una instalación más antigua recibe lo mismo en su próxima actualización, sin ejecutar ningún comando.

Para apuntar a su SIEM:

1. Permita en el firewall la salida del servidor de protección hacia la dirección y el puerto del SIEM ([reglas de salida](../network-egress.md)).
2. Si el certificado del SIEM viene de una CA privada, ponga esa CA (PEM) en el archivo vacío que dejó el instalador y reinicie solo la telemetría:

```bash
sudo install -m 0400 -o 65532 -g 65532 siem-ca.pem /etc/possessio/secrets/siem-ca
```

```bash
sudo docker restart $(sudo docker ps -q --filter label=possessio.component=telemetry)
```

   Para un SIEM que pide certificado de cliente, haga lo mismo con `siem-client-cert` y `siem-client-key`.
3. En la consola, abra **SIEM**, **Agregar destino**, y complete transporte (`tls`, salvo que el SIEM no tenga TLS), host, puerto y formato. Con CA privada, escriba `secret:siem-ca` en la referencia de la CA; el certificado de cliente va como `secret:siem-client-cert` y `secret:siem-client-key`. Un certificado de una CA pública no necesita nada de esto.
4. Use **Validar** (se conecta y completa el handshake) y **Enviar prueba**, y busque el evento `telemetry.test` en el SIEM.

Conviene saber:

- Para limitar los hosts que un destino puede usar, complete `allowed_hosts` en `/etc/possessio/telemetry.json` (por ejemplo `[".siem.example.com"]`) y reinicie la telemetría. Viene vacío: el operador elige en la consola.
- Para desactivarla, agregue `POSSESSIO_TELEMETRY=off` a `/etc/possessio/host.env` y ejecute `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. La protección sigue funcionando sin ella, y la pantalla SIEM dice que no está conectada. Quite la línea para volver a activarla; las claves, los destinos y la pista se conservan.
- Si no se pueden crear las claves o los certificados (por ejemplo, certificados internos de SPIRE en lugar de la CA del instalador), la pila arranca sin la telemetría y `start.sh` dice qué falta.
- Después de un reinicio la telemetría continúa cada log desde donde se detuvo, aunque el archivo se haya rotado mientras tanto. Solo una caída puede repetir los últimos segundos.
- Las alertas del Tetragon instalado en el servidor también van al SIEM, con el servicio tomado del nombre del binario. Solo los eventos de las políticas de Possessio, y de programas ejecutados por sus servicios, se copian a la telemetría; las líneas de comando del resto del servidor se quedan donde están.
- Los certificados entre la consola y la telemetría se renuevan solos, junto con los de los demás servicios ([certificados internos](self-install.md#certificados-internos)).

Para verificar la pista de auditoría de la instalación predeterminada:

```bash
sudo sh -c 'docker run --rm --network none --user 65532:65532 --entrypoint /possessio-telemetry \
  -v /srv/possessio/telemetry/audit:/audit:ro -v /etc/possessio/telemetry/audit.pub.pem:/audit.pub.pem:ro \
  "$(docker inspect -f "{{.Config.Image}}" "$(docker ps -q --filter label=possessio.component=telemetry)")" \
  verify-audit -dir /audit -id telemetry -key "$(sed -n "s/.*\"key_id\": \"\([^\"]*\)\".*/\1/p" /etc/possessio/telemetry.json)=/audit.pub.pem"'
```

## Despliegue fuera de la instalación predeterminada

1. Haga que el gate escriba su registro de decisiones en un archivo que el servicio pueda leer: `POSSESSIO_DECISION_LOG_FILE=/var/log/possessio/gate-decisions.log` (el valor predeterminado es stdout).
2. Mantenga la exportación JSON de Tetragon en su ruta predeterminada `/var/run/cilium/tetragon/tetragon.log`; las políticas de BK-H31 están en `deploy/hardening/tetragon/`, y los pods llevan la etiqueta `possessio.component`.
3. Envíe la salida estándar de `possessio-waf serve` (S-0021) y la salida del recolector de referencia a archivos. Otro filtro Coraza puede escribir su registro de auditoría JSON en su lugar (entrada `coraza`).
4. Escriba la configuración local. Los secretos son referencias: `secret:<name>` (el archivo `/run/secrets/<name>` del contenedor, no legible por grupo ni por otros), `vault:<path>#<field>` y `kms:<id>` en producción, `file:<absolute path>` solo con `"lab": true`.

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

5. Ejecute `possessio-telemetry run -config /etc/possessio/telemetry.json`. La API del panel escucha solo en la dirección de gestión, con mTLS; el operador es el sujeto del certificado de cliente.

Los resolvedores de Vault y KMS los conecta el despliegue (en esta versión son interfaces). Para un laboratorio, `possessio-telemetry gen-audit-key -out audit.key > audit.pub` crea la clave Ed25519 de los checkpoints.

## Configurar los destinos SIEM desde el panel

```bash
curl --cert operator.pem --key operator.key --cacert panel-ca.pem \
  -H 'Content-Type: application/json' -X POST https://10.0.10.5:8443/v1/siem/destinations \
  -d '{"id":"splunk","enabled":true,"transport":"tls","host":"sc4s.siem.example.com","port":6514,"format":"json","ca_ref":"vault:secret/data/possessio/siem#ca"}'
```

- `GET /v1/siem/destinations` los lista con sus alertas; `GET`, `PUT` y `DELETE /v1/siem/destinations/{id}` requieren `If-Match` con la versión devuelta en `ETag`.
- `POST …/{id}/validate` verifica la configuración y, para TCP y TLS, se conecta y completa el handshake. `POST …/{id}/test` envía un evento `telemetry.test` solo a ese destino. Ambos están limitados a una llamada por segundo por operador y a `allowed_hosts`.
- TLS es el valor predeterminado. `tcp` y `udp` requieren `"allow_plaintext": true`; el panel muestra `plaintext_transport` y un evento de advertencia se repite cada hora.
- Quitar el último destino que recibe eventos de auditoría muestra `audit_export_off`.
- Cada cambio es un evento de auditoría con el operador, los campos modificados y los resúmenes (digests) anterior y posterior, y se entrega a los destinos que siguen vigentes **antes** de que el cambio surta efecto. Un cambio solo requiere la credencial del panel; quien la tenga puede desviar los logs, lo cual es el riesgo ST-154.

Por destino usted elige `format` (`json`, `cef`, `leef`), `facility` (predeterminado 20, `local4`), `min_severity`, `sources` (vacío significa todas excepto `deceive`; los eventos de engaño van solo donde `deceive` esté listado), `types` (prefijos como `waf.`), `server_name`, `ca_ref` (CA fijada), `client_cert_ref` y `client_key_ref` (mTLS), `max_message`, `queue_size`, `spool_bytes`.

## Pista de auditoría

Los eventos de clase auditoría (cambios del panel, cambios del modo de engaño, comandos de fence, hallazgos de bypass, alertas kprobe de Tetragon, cadenas rotas) se agregan a una pista local antes de exportarse. Cada línea encadena el hash anterior, en el mismo formato que el registro de decisiones del gate; cada 1000 líneas o 5 minutos se escribe un checkpoint Ed25519 y se envía al SIEM como `audit.checkpoint`.

```bash
possessio-telemetry verify-audit -dir /var/lib/possessio-telemetry/audit -id tel-1 -key audit-2027=audit.pub
```

Informa la primera línea rota. El truncamiento posterior al último checkpoint local se detecta comparando con el último `audit.checkpoint` que tenga su SIEM. Configure una alarma en el SIEM cuando dejen de llegar `telemetry.heartbeat` (cada minuto) o `audit.checkpoint` (al menos cada 5 minutos mientras haya actividad).

## Ejemplos de SIEM

Son puntos de partida. Ninguno se probó contra una instancia en ejecución del producto; confirme el mapeo de campos con su equipo de SIEM antes de un piloto.

### Splunk (JSON sobre TLS)

Reciba con Splunk Connect for Syslog (SC4S) o con un heavy forwarder con una entrada TCP TLS, y analice MSG como JSON.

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

### IBM QRadar (LEEF 2.0)

Cree un origen de log de tipo *Universal LEEF* con el protocolo *TLS Syslog* en el puerto 6514. El id del evento es el `type`, la categoría es el atributo `cat`, la hora es `devTime` con el `devTimeFormat` declarado.

Si un rsyslog retransmite el LEEF en el camino, configure `global(parser.escapeControlCharacterTab="off")` en él: por defecto rsyslog guarda el tabulador delimitador como `#011` (visto en la prueba de integración).

Destino: `{"id":"qradar","transport":"tls","host":"qradar.siem.example.com","port":6514,"format":"leef"}`.

### Micro Focus ArcSight (CEF)

Use un SmartConnector *Syslog Daemon* con TLS (TCP sin procesar sobre TLS). Encabezado: vendor `Possessio`, product `Possessio <source>`, id de firma = tipo de evento, nombre = motivo, severidad de 0 a 10. Los atributos llegan como claves de proveedor, por ejemplo `possessioRoute`.

Destino: `{"id":"arcsight","transport":"tls","host":"arcsight.siem.example.com","port":6514,"format":"cef"}`.

### Elastic (JSON)

Elastic Agent o Filebeat con la entrada syslog sobre TLS, y luego decodifique el mensaje como JSON.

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

Sentinel recibe syslog mediante el Azure Monitor Agent en un reenviador Linux. Ejecute allí rsyslog con un listener TLS (`imtcp` con `gtls`, enmarcado con conteo de octetos), y envíe `format: cef` al conector *Common Event Format via AMA*, o `format: json` a una tabla personalizada mediante una regla de recolección de datos.

```text
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.Authmode="anon")
global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/ca.pem" DefaultNetstreamDriverCertFile="/etc/rsyslog.d/fwd.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/fwd.key")
input(type="imtcp" port="6514")
```

Destino: `{"id":"sentinel","transport":"tls","host":"fwd.siem.example.com","port":6514,"format":"cef"}`.

## Solución de problemas

- `GET /v1/health` muestra los contadores de descarte y, por destino, las cantidades enviadas, en spool y en cola, y si está conectado.
- `validate` devuelve `failed` con TLS: compare `server_name` con el certificado del SIEM y revise `ca_ref`.
- Sin eventos de Tetragon: el pod no tiene la etiqueta `possessio.component`, o el nombre de la política no empieza con `possessio-`.
- `audit.chain_broken` desde `gate`: se editó o se eliminó una línea del registro de decisiones del gate; investigue antes que cualquier otra cosa.
