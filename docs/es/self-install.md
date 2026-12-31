<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Instalación propia

[English](../self-install.md) · [Português (Brasil)](../pt-BR/self-install.md) · **Español** · [简体中文](../zh-Hans/self-install.md)

Esta guía es para equipos que instalan la máquina de protección **sin acceso del proveedor**. Dice qué VM pedir, qué preparar, el orden de los comandos, cómo empezar en observación y pasar a bloqueo, cómo deshacer y qué hacer cuando algo se detiene. La referencia técnica completa está en [deploy/container/README.md](../../deploy/container/README.md).

## 1. La máquina

La protección corre en **su propia VM nueva, delante del servidor web**. Nunca la instale en el propio servidor de la aplicación y nunca reutilice un servidor que pueda estar comprometido.

### Sistema recomendado

| Opción | Cuándo |
|---|---|
| **Ubuntu Server 24.04 LTS, amd64** (recomendado) | Por defecto. AppArmor activado de fábrica, kernel reciente con eBPF y BTF. |
| RHEL 9, Rocky Linux 9 o AlmaLinux 9, amd64 | Cuando el equipo ya opera la familia Red Hat. SELinux debe estar en `enforcing`. |
| Ubuntu 22.04/26.04, Debian 12/13, RHEL/Rocky/Alma/Oracle 8 a 10, CentOS Stream 9/10, Amazon Linux 2023, openSUSE Leap 16.0, SLES 15 SP7 y 16 | Aceptados mientras el proveedor los mantenga. Docker se instala solo en todos, salvo Amazon Linux, openSUSE y SLES, donde el instalador indica los paquetes de la distribución que hay que instalar antes. Una derivada (Linux Mint, Pop!_OS, EuroLinux y similares) se trata como su base cuando la base está en la lista, con un aviso. Cualquier otro sistema se rechaza y no hay opción para forzarlo. |

Use la imagen mínima oficial del proveedor o del hipervisor, sin paneles de control ni agentes extra. CPU `amd64` o `arm64`; `armv7` e `i386` se rechazan.

### Tamaño

| | Mínimo (el instalador rechaza por debajo) | Producción |
|---|---|---|
| vCPU | 3 (4 con el engaño activo encendido) | **4** |
| Memoria | 8 GB | **16 GB** |
| Disco | 80 GB SSD | **120 GB SSD** |
| Red | 1 IP pública alcanzable solo por la CDN, o detrás del balanceador | igual, IPv4 fija |

Por qué el disco es grande: el instalador reserva espacio para cuatro versiones de las imágenes (la actual, dos anteriores y el canario de actualización), cuotas para la pista de auditoría (retención mínima de 400 días), transacciones, logs del WAF, capturas, base de datos y colector, y una reserva final para que el disco nunca se llene. Para la memoria suma el límite de cada servicio, la copia que corre durante el canario y 2 GB para el sistema. El Keycloak opcional necesita 4 GiB más. `install.sh check` muestra los números exactos y cuánto falta.

## 2. Qué preparar

1. **Docker Engine 20.10 o más nuevo con el plugin Compose 2.20 o más nuevo.** Si la VM no tiene Docker, el instalador instala Docker Engine y el plugin Compose desde el repositorio oficial de Docker (`download.docker.com`) en Ubuntu 22.04, 24.04 y 26.04, Debian 12 y 13 y Enterprise Linux 8, 9 y 10 (RHEL, Rocky, AlmaLinux, Oracle Linux, CentOS Stream y derivadas), después de comprobar la clave de firma del repositorio contra una huella fijada; nunca ejecuta un script descargado. En Amazon Linux y SUSE, instale antes el paquete Docker de la distribución; el instalador dice cuál. Un Docker existente nunca se actualiza ni se reemplaza: si es demasiado viejo, el instalador se detiene y dice qué actualizar; si su servicio está detenido, el instalador lo inicia una vez. Después el instalador endurece el `daemon.json` de Docker. Podman y Docker rootless se rechazan. Para desactivar la instalación automática (por ejemplo, con un espejo propio en una red aislada), use `POSSESSIO_DOCKER_INSTALL=no`.
2. **Base protegida, obligatoria:** Tetragon (base provisional) o Shirudo (base completa) instalado y en ejecución antes de Possessio. Sin ninguno de los dos, el instalador se detiene y no hay opción para omitirlo. En Ubuntu 24.04, Tetragon viene del paquete oficial de su release (tarball con `install.sh`). Compruebe que el agente está en ejecución (`systemctl is-active tetragon`): un directorio `/etc/tetragon` que quedó de antes no cuenta. El instalador empieza las políticas de la suite en Tetragon en modo de observación por sí solo. Tetragon v1.8.0 era la release más nueva cuando se escribió esta guía; los SHA-256 de abajo vienen de la página de esa release. Esta guía todavía no dice cómo obtener Shirudo.

   ```bash
   V=1.8.0; A=amd64   # o arm64
   curl -fsSL --proto =https -O https://github.com/cilium/tetragon/releases/download/v$V/tetragon-v$V-$A.tar.gz
   case $A in amd64) S=e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59 ;;
              arm64) S=f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af ;; esac
   echo "$S  tetragon-v$V-$A.tar.gz" | sha256sum -c
   tar -xzf tetragon-v$V-$A.tar.gz && (cd tetragon-v$V-$A && sudo ./install.sh)
   systemctl is-active tetragon   # debe responder active
   ```
3. **Salida de red** de la VM hacia: los repositorios del sistema, `download.docker.com`, la URL de la release de Possessio, el registro de imágenes de Possessio, `cgr.dev` (Redis, PostgreSQL), `registry-1.docker.io` (Envoy), `quay.io` (solo con el Keycloak opcional), `github.com` (cosign y Tetragon) y los servicios públicos de Sigstore (`fulcio.sigstore.dev`, `rekor.sigstore.dev`, `tuf-repo-cdn.sigstore.dev`) para verificar las firmas. La instalación sin internet todavía no está soportada en esta versión.
4. **Entrada de red**: el borde escucha en **8443** (apunte el origen de la CDN al puerto 8443; Cloudflare lo admite) y los sensores de los servidores heredados se conectan en **9443**. El instalador activa el firewall de la VM permitiendo solo SSH, 8443 y 9443. Restrinja 8443 a los rangos de la CDN en el firewall de la nube y SSH a la red de administración.
   **Indique el puerto SSH real** cuando el asistente lo pregunte (sugiere el puerto en el que `sshd` escucha ahora): el firewall niega todo lo demás y usted pierde el acceso si el puerto está mal.
   **¿Aplicación en este mismo servidor?** El firewall también descarta lo que los contenedores le envían, y el borde respondería 502. El asistente y `apps.sh apply` detectan ese caso y abren solo ese puerto, solo desde la red de los contenedores, e indican qué regla aplicaron (`ufw` o `firewalld`). `POSSESSIO_HOST_FW=off` en `/etc/possessio/host.env` solo muestra la regla; `sudo deploy/container/apps.sh host-fw /etc/possessio/apps.env` la muestra en cualquier momento. Un destino `127.0.0.1` apunta al propio contenedor: use la dirección de este servidor en la red de los contenedores.
   **Entre con un usuario que tenga sudo y clave SSH**, no como root: el endurecimiento desactiva el inicio de sesión SSH como root. Si ninguna cuenta con sudo pudiera entrar después (con clave propia siempre que alguna cuenta de la máquina tenga clave, porque entonces también se desactiva la contraseña), el asistente se detiene antes de cambiar nada y lo dice.
5. **Reloj sincronizado** (chrony o systemd-timesyncd).
6. **Del servidor de la aplicación**: dirección interna y puerto de cada aplicación, y su plataforma (use `iis-aspnet` para IIS/ASP.NET). Una vez en producción, el servidor de la aplicación debe aceptar HTTP **solo** desde la VM de protección.
7. **DNS y certificado** para el nombre público, o la CDN delante (Cloudflare es el valor por defecto soportado).
8. Un **correo del administrador** para el enlace de un solo uso que registra la passkey de la consola.

## 3. Instalación

Ejecute con sudo, desde una terminal (el asistente es interactivo y muestra el progreso de cada paso).

```bash
# 1. descargar el comando de entrada y su firma, y verificarlo ANTES de ejecutarlo
curl -fsSL --proto =https -O https://<release>/possessio-install.sh -O https://<release>/possessio-install.sh.sigstore.json
# cosign fijado en la v2.6.5 y su SHA-256 (en arm64: cosign-linux-arm64, 426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7)
curl -fsSL --proto =https -o cosign https://github.com/sigstore/cosign/releases/download/v2.6.5/cosign-linux-amd64
echo 'c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644  cosign' | sha256sum -c && chmod +x cosign
./cosign verify-blob --bundle possessio-install.sh.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/possessiosec/possessio/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com possessio-install.sh
less possessio-install.sh   # corto a propósito: léalo antes de ejecutarlo como root

# 2. instalar (verifica la firma del paquete antes de extraer nada)
sudo sh possessio-install.sh --version <versión> --release-url https://<release> \
     --identity '<identidad de la CI publicada en la página de la release>' \
     --issuer https://token.actions.githubusercontent.com
```

El asistente hace, en orden: comprueba host y paquete → actualiza el sistema → **reinicia si hace falta** (salida 3: reinicie y ejecute el mismo comando; retoma donde quedó) → instala Docker Engine si falta → endurece el sistema → pregunta qué proteger → prepara Docker → genera PKI, secretos y configuración → verifica cada imagen y arranca → muestra el resumen y el enlace de la passkey del primer administrador.

Nunca ejecute `curl ... | sh`: nada verificaría el propio script.

**Sin internet:** todavía no está soportado en esta versión. La release todavía no publica la clave pública ni un paquete con las imágenes.

**Sin Vault en la empresa:** el asistente ofrece un Vault local (`vault-local.sh`). Es para entornos pequeños: la clave de apertura vive en el disco de la VM, así que quien es root en la VM tiene la clave de aserción del gate. Para producción más grande, use el Vault o el KMS de la empresa.

### Archivo de respuestas (instalación sin preguntas)

Sin terminal, o con `--answers ARCH` (pasado al asistente después de `--`: `sudo sh possessio-install.sh ... -- --answers answers.env`), el asistente no pregunta nada: cada pregunta toma el valor del archivo o, si falta la clave, su valor por defecto. El archivo se lee como datos, nunca se ejecuta: un `CLAVE=valor` por línea, sin comillas, sin `export`; las líneas vacías y las que empiezan por `#` se ignoran, y las claves desconocidas se ignoran con un aviso. Una variable ya definida en el entorno tiene prioridad sobre el archivo. Después del paso 5 el asistente guarda las respuestas usadas en `/var/lib/possessio-install/answers.env` (sin la aceptación del riesgo), listas para otra máquina.

Antes de cambiar nada en el host, el asistente revisa el archivo: un valor fuera de las opciones de `POSSESSIO_TLS`, `POSSESSIO_KMS`, `POSSESSIO_IDP` o `POSSESSIO_EDGE_CLIENT_IP` muestra un aviso, y con el Vault local (el valor por defecto `POSSESSIO_KMS=local`) la instalación se detiene de inmediato, con salida 2, si faltan `POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO` o `POSSESSIO_RISK_BY` (o la misma aceptación ya registrada en esta máquina).

Con `POSSESSIO_ENROLL_DEVICES=on`, también ejecuta `devices.sh check` sobre las respuestas de la matrícula de dispositivos de abajo (emisor y JWKS en https, formato del Team ID, al menos una plataforma) y se detiene, con salida 2, antes de tocar el host si alguna no es válida; un valor distinto de `on` u `off` se rechaza.

| Clave | Valores aceptados | Por defecto |
|---|---|---|
| `POSSESSIO_SSH_PORT` | puerto en el que escuchará `sshd`; el firewall cierra todos los demás | el puerto en el que `sshd` escucha ahora (`sshd -T`), si no 22 |
| `POSSESSIO_AUTO_REBOOT` | `yes` deja que el asistente reinicie solo cuando la actualización lo pide (igual que `--reboot`) | vacío: se detiene con salida 3 y le espera |
| `POSSESSIO_APPS` | número de aplicaciones detrás de este borde, `1` a `128` | `1` |
| `POSSESSIO_APP_<n>_NAME` | nombre corto, `[a-z][a-z0-9-]{0,30}` | `app<n>` |
| `POSSESSIO_APP_<n>_HOST` | nombre DNS público que usan los clientes | `app<n>.example.com` |
| `POSSESSIO_APP_<n>_UPSTREAM` | destino interno, `http[s]://host[:puerto]` | `http://10.0.0.10:80` |
| `POSSESSIO_APP_<n>_PREFIX` | ruta que protege el gate, empezando por `/` | `/` |
| `POSSESSIO_APP_<n>_WEBSOCKET` | `on` si la aplicación usa WebSocket (socket.io, SignalR); el handshake pasa por el WAF y el gate, los mensajes posteriores no | `off` |
| `POSSESSIO_APP_<n>_EXTRA_METHODS` | métodos además de `GET`, `HEAD`, `POST` y `OPTIONS` que usa la aplicación: `PUT`, `PATCH`, `DELETE`, separados por comas | vacío |
| `POSSESSIO_EDGE_CLIENT_IP` | `direct` (los clientes conectan a este borde), `cloudflare` (solo conectan los rangos de Cloudflare; el cliente viene de `X-Forwarded-For`), `proxies` (otro proxy o balanceador) | `direct` |
| `POSSESSIO_EDGE_PROXY_CIDRS` | con `proxies`: rangos IPv4 del proxy, separados por comas | vacío |
| `POSSESSIO_EDGE_PROXY_HOPS` | con `proxies`: saltos de `X-Forwarded-For` contados desde la derecha, `1` a `3` | `1` |
| `POSSESSIO_EDGE_PROVIDER` | con `proxies`: `cloudflare` si Cloudflare está detrás de esos proxies (túnel, balanceador) | vacío |
| `POSSESSIO_TLS` | `files` (su cadena y clave PEM) o `selfsigned` (solo pruebas, los clientes verán un aviso) | `selfsigned` |
| `POSSESSIO_TLS_CERT`, `POSSESSIO_TLS_KEY` | con `files`: rutas absolutas de la cadena y la clave PEM | `/root/edge.crt`, `/root/edge.key` |
| `POSSESSIO_MODE_OWNER` | correo del responsable del periodo en monitor | `seguranca@example.com` |
| `POSSESSIO_MODE_DAYS` | días en monitor antes de exigir una decisión, `1` a `30` | `14` |
| `POSSESSIO_KMS` | `cloud` (KMS o HSM en la nube, recomendado), `local` (Vault local: KMS virtual, clave en software en esta máquina), `vault` (Vault de la empresa; se configura a mano, el asistente se detiene y dice qué hacer) | `local` |
| `POSSESSIO_KMS_REF` | con `cloud`: referencia de la clave, `awskms:...`, `gcpkms:...`, `azurekv:...` u `ocikms:...` | ninguno (obligatorio) |
| `POSSESSIO_ACCEPT_SOFTWARE_KEY` | con `local` y sin terminal: exactamente `DE_ACORDO` (la aceptación del riesgo; no se guarda en las respuestas reutilizables) | ninguno (obligatorio) |
| `POSSESSIO_RISK_BY` | con `local` y sin terminal: quién acepta el riesgo, `[A-Za-z0-9._@+-]{1,128}`; va al registro de auditoría | ninguno (obligatorio) |
| `POSSESSIO_IDP` | `none` (passkey verificada por el gate) o `keycloak` (unos 2 GiB más) | `none` |
| `POSSESSIO_DECEIVE_LANGS` | `auto` o una lista separada por comas de `en pt es zh fr ru id de ja tr vi it pl` | `auto` |
| `POSSESSIO_SIGNER_ISSUER`, `POSSESSIO_SIGNER_IDENTITY` | emisor OIDC y regex de la identidad del CI que firma las imágenes; el comando de entrada ya los pasa | los del comando de entrada |
| `POSSESSIO_TRUST_POLICY` | ruta de una política propia de confianza en las imágenes | el `trust-policy.txt` del paquete |
| `POSSESSIO_ACCEPT_NO_LSM` | cualquier valor no vacío acepta un host sin AppArmor ni SELinux aplicado por Docker (queda en `host.env`) | vacío: se rechaza |
| `POSSESSIO_COLLECTOR_URL` | dirección del colector vista desde los servidores heredados, `https://...` | la IP de esta máquina en el puerto 9443 |
| `POSSESSIO_OPENAI_KEY_FILE` | ruta de un archivo que contiene solo la clave de la API de OpenAI, para activar la consejera de IA opcional; la clave nunca va en el archivo de respuestas (borre el archivo después de la instalación; la ruta no se guarda en las respuestas reutilizables) | vacío: consejera desactivada |
| `POSSESSIO_ENROLL_DEVICES` | `off` u `on`: matrícula de dispositivos (app móvil con la clave atada al dispositivo); vea Matrícula de dispositivos abajo | `off` |
| `POSSESSIO_ENROLL_DEVICES_HOST` | con `on`: nombre DNS público de la matrícula, distinto de toda aplicación y del subdominio señuelo | ninguno (obligatorio) |
| `POSSESSIO_ENROLL_TOKEN_ISSUER` | con `on`: `iss` del token de su proveedor de identidad, `https://...` | ninguno (obligatorio) |
| `POSSESSIO_ENROLL_TOKEN_AUDIENCE` | con `on`: `aud` que el token debe traer | ninguno (obligatorio) |
| `POSSESSIO_ENROLL_JWKS_URI` | con `on`: JWKS de su proveedor de identidad, `https://...` | ninguno (obligatorio) |
| `POSSESSIO_ENROLL_APPATTEST_TEAM_ID`, `POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID` | con `on` y app iOS: Team ID de Apple (`[A-Z0-9]{10}`) y bundle id de su app, los dos o ninguno | vacío: sin iOS |
| `POSSESSIO_ENROLL_ANDROID_KEY` | con `on`: `true` acepta la Key Attestation de Android | `false` |
| `POSSESSIO_ENROLL_STEP_UP_VALUES` | con `on`: valores de `acr` que cuentan como paso adicional, separados por comas; vacío rechaza el primer dispositivo de cada usuario | vacío |

Ejemplo completo, certificado autofirmado y Vault local:

```bash
# answers.env
POSSESSIO_SSH_PORT=22
POSSESSIO_AUTO_REBOOT=yes
POSSESSIO_APPS=1
POSSESSIO_APP_1_NAME=portal
POSSESSIO_APP_1_HOST=portal.example.com
POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10:80
POSSESSIO_APP_1_PREFIX=/
POSSESSIO_EDGE_CLIENT_IP=direct
POSSESSIO_TLS=selfsigned
POSSESSIO_MODE_OWNER=security@example.com
POSSESSIO_MODE_DAYS=14
POSSESSIO_KMS=local
POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO
POSSESSIO_RISK_BY=jane.admin
POSSESSIO_IDP=none
POSSESSIO_DECEIVE_LANGS=auto
```

```bash
sudo sh possessio-install.sh --version <version> --release-url https://<release> \
     --identity '<CI identity published on the release page>' \
     --issuer https://token.actions.githubusercontent.com -- --answers answers.env
```

## 4. Observación y bloqueo

Todo empieza en **observación**, excepto lo que siempre se rechaza (solicitudes malformadas, límites de tráfico, rechazos de la plataforma IIS/ASP.NET). Límites de tráfico: una dirección de cliente puede enviar 200 solicitudes de una vez y 100 por segundo después; por encima, el borde responde 429, también en observación. La pantalla "Traffic limits" de la consola muestra cuántas se rechazaron.

| Parte | Empieza a bloquear |
|---|---|
| WAF (Coraza con OWASP CRS) | Sola, después de 72 h con al menos 10.000 solicitudes de 50 orígenes y como máximo 0,1 % de falsos positivos. |
| Reglas aprendidas por ruta | Solas, y solo para restringir: después de 14 días (mínimo 7), 1.000 muestras de 50 usuarios y dos ciclos de la aplicación. Vuelven atrás solas si los rechazos se disparan. Aflojar siempre necesita una persona. |
| Cualquier ruta en observación | La observación tiene dueño y vence en 30 días como máximo. Al vencer pasa a bloqueo, con avisos 7 días y 1 día antes. |
| Firma del navegador (cookie ligada al navegador) | Cuando el operador lo decide, después de ver que los navegadores de los usuarios registran su clave. |

**Bloquear ahora.** No hace falta esperar: `sudo /opt/possessio/current/deploy/container/apps.sh promote <aplicación>` pone una aplicación en bloqueo y `sudo /opt/possessio/current/deploy/container/waf-promote.sh now` hace lo mismo con el WAF. Ambos muestran antes lo que la observación habría rechazado, y preguntan. Las pantallas "Protected applications" y "WAF" tienen un botón que prepara los mismos comandos.

**SIEM.** La telemetría está activa desde el primer arranque y no envía nada hasta que usted agregue un destino en la consola ([cómo hacerlo](telemetry.md)).

**Historial del dispositivo.** La pantalla "Device history" de la consola funciona desde el primer arranque: lo que hizo cada dispositivo en las últimas 24 horas, con seudónimo, en una cadena firmada que la propia pantalla verifica. Para desactivarlo, agregue `POSSESSIO_HISTORY=off` a `/etc/possessio/host.env` y ejecute `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. Por encima de unas 45.000 peticiones al día, las más antiguas salen antes; [device-history.md §8.1](../../spec/suite/device-history.md#81-default-installation) explica cómo subir el límite.

**Política del navegador (CSP).** La pantalla "Browser policy (CSP)" empieza en observación: el borde agrega dos cabeceras que solo informan (`Content-Security-Policy-Report-Only` y `Reporting-Endpoints`, con los informes del navegador enviados a `/__possessio/csp-report` en el mismo host), aprende lo que carga cada aplicación y no bloquea nada. Después cada ruta pasa a bloquear sola (`POSSESSIO_CSP_PROMOTE=attack`, el valor por defecto): tras la ventana limpia (14 días de aprendizaje, los últimos 7 sin cambios) y, mientras el borde esté bajo ataque, en el acto. Para aprobar a mano, ponga `POSSESSIO_CSP_PROMOTE=off` en `/etc/possessio/host.env`: la ruta aparece como "ready" y espera que usted la revise y la apruebe con `/opt/possessio/current/deploy/container/csp.sh`, como explica [csp.md §12](../../spec/suite/csp.md#12-default-installation-bk-cp55-bk-cp57-bk-cp73-bk-cp74); `csp.sh rollback` deshace una versión automática, y esa ruta pasa a esperarle. `POSSESSIO_CSP=off` lo desactiva todo. Después de cualquier cambio, ejecute `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`.

**Contratos por aplicación.** La pantalla "Contracts (guard)" empieza sin contratos. Un contrato enumera lo que acepta cada ruta de una aplicación; pegue uno ahí y la consola lo comprueba y da el comando para ejecutar en este servidor: `sudo /opt/possessio/current/deploy/container/guard.sh apply ARCHIVO`. Se firma con una clave creada en la instalación (`guard-operator.key`, en la carpeta de secretos y en la copia de seguridad de la configuración), y un archivo cambiado sin esa firma se rechaza. El contrato solo registra lo que rechazaría, hasta `sudo /opt/possessio/current/deploy/container/guard.sh promote APP`; `demote APP` y `undo` vuelven atrás, sin reiniciar. `POSSESSIO_GUARD=off` en `/etc/possessio/host.env` lo desactiva, tras ejecutar `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. Límites: [guard.md §17](../../spec/suite/guard.md#17-installed-gate-the-signed-local-file).

**Guardia de salida (opcional).** Viene desactivada. Lee las respuestas de las rutas que usted elige y registra cuándo una lleva a un cliente los datos de otro. Reconoce registros señuelo que usted planta en las cuentas y campos de propietario que declara en respuestas JSON; otros datos pasan sin registro. La pantalla "Egress guard" muestra un archivo de ejemplo y los pasos: `sudo /opt/possessio/current/deploy/container/egress.sh apply APP ARCHIVO`, `canary CLIENTE`, `owners APP ARCHIVO` y `on`. No bloquea nada hasta `sudo /opt/possessio/current/deploy/container/egress.sh promote APP`, que muestra lo que se bloquearía y pide 1.000 respuestas leídas; `demote APP` vuelve atrás. En modo de bloqueo, una página cubierta de más de 64 KiB se rechaza. `sudo /opt/possessio/current/deploy/container/egress.sh off` la desactiva. Añade menos de 1 ms a la petición mediana de las aplicaciones cubiertas y nada a las demás. Los hallazgos también van a los destinos SIEM que usted registró. Necesita 192 MiB más de memoria. Límites: [output-content.md §10](../../spec/suite/output-content.md#10-in-the-installation).

**Operación.** Las pantallas Start, Storage y Updates se alimentan de `possessio-ops`, que corre en el servidor como servicio de systemd y solo mide: no borra nada. Para activar la actualización automática después, ejecute `sudo /opt/possessio/current/deploy/container/units.sh auto-update`. `POSSESSIO_OPS=off` en `/etc/possessio/host.env`, seguido de `start.sh`, detiene el agente y también la guardia que cambia de versión. Detalles en [operations.md §12](../../spec/suite/operations.md#12-default-installation-bk-op55-to-bk-op59).

**Engaño activo.** Con un nombre señuelo definido en "Attacker blocking", la búsqueda de `.env`, `.git`, copias de seguridad y volcados de la base en sus aplicaciones también va a un servicio aislado que responde despacio con archivos falsos, incluso en observación. Solo van nombres que ninguna página real usa: un `/static/.env.js` o un `/datasets/data.zip` siguen con su aplicación. Usa hasta 512 MiB de memoria. La pantalla "Active deception" muestra qué va allí y prepara el cambio; `POSSESSIO_EDGE_SECRET_FILES=off` en `apps.env` lo desactiva y `notfound` responde 404 sin el servicio. Una instalación que ya tiene un nombre señuelo lo recibe en el próximo `apps.sh apply`. La inyección de SQL y el inicio de sesión forzado no se desvían: de ellos se ocupan el WAF y los límites. Detalles en [edge-secret-files.md](../../spec/suite/edge-secret-files.md).

**Modelo positivo del WAF (apagado por defecto).** Además de rechazar lo que parece un ataque, el WAF puede aprender lo que acepta cada ruta de cada sitio y rechazar lo que nunca vio ([positive-model.md](../../spec/suite/positive-model.md)). Para encenderlo, agregue `POSSESSIO_POSITIVE=learn` a `/etc/possessio/host.env` y ejecute `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`: se crea una clave una sola vez (nunca cambia, y una clave nueva significa aprender de nuevo), el WAF registra la forma de cada pedido, también después del primer modelo, y el temporizador `possessio-positive-promote` arma un modelo cada hora cuando hay 10 000 pedidos permitidos de 50 orígenes, y lo reemplaza cuando el tráfico trae algo nuevo. Mientras aprende no se rechaza nada. Cuando el modelo parezca correcto, cambie a `POSSESSIO_POSITIVE=observe` y ejecute `start.sh` otra vez: el WAF deja de registrar formas, el modelo deja de cambiar y registra lo que rechazaría, y empieza a bloquear solo después de 72 h de ese mismo modelo con como máximo 0,1 % de rechazos hipotéticos entre 10 000 pedidos de 50 orígenes. Para promover sin esperar al temporizador: `sudo /opt/possessio/current/deploy/container/positive-promote.sh now --reason "por qué"` muestra los números y pregunta; se niega por debajo de esos pisos, `--force` solo pasa por encima del techo de rechazos falsos, y quién y por qué quedan en `/var/lib/possessio-positive-eval/history.log`. Para volver a observar: `sudo /opt/possessio/current/deploy/container/positive-promote.sh demote --reason "por qué"`, que reinicia el reloj y retiene la promoción automática durante 7 días; `positive-promote.sh undo` deshace el último `now` o `demote`, si nadie cambió el estado después. `POSSESSIO_POSITIVE=off` y `start.sh` sacan el modelo del WAF.

**Soporte remoto.** La pantalla "Remote support" de la consola está lista y no hay nada abierto: el puente se ejecuta como root, así que solo se instala cuando un administrador genera el enlace en la pantalla y ejecuta el comando ([cómo hacerlo](../remote-support.md)). `POSSESSIO_REMOTE_SUPPORT=off` en `host.env` lo quita.

**Durante un incidente**, antes de activar el bloqueo de la firma del navegador, invalide todas las sesiones de la aplicación y rote sus secretos (en IIS/ASP.NET, la `machineKey`). En modo de bloqueo, el primer navegador que presenta una cookie se queda con ella.

## 5. Cómo deshacer

- **Sacar la protección del camino:** vuelva a apuntar el DNS o el origen de la CDN al servidor antiguo. Tarda el TTL del DNS; segundos con el proxy de Cloudflare.
- **Detener la pila:** `sudo /opt/possessio/current/deploy/hardening/compose/start.sh --down`.
- **Volver una aplicación a observación:** `sudo /opt/possessio/current/deploy/container/apps.sh demote <aplicación>` (14 días; `--days N`, como máximo 30). Muestra la diferencia y guarda la versión anterior.
- **Volver el WAF a observación:** `sudo /opt/possessio/current/deploy/container/waf-promote.sh demote`; la promoción automática espera 7 días.
- **Deshacer exactamente el último promote o demote:** `sudo /opt/possessio/current/deploy/container/apps.sh undo` devuelve `apps.env` byte a byte (modo, responsable y plazo de cada aplicación), y `sudo /opt/possessio/current/deploy/container/waf-promote.sh undo` hace lo mismo con el modo del WAF y el reloj de la observación.
- **Volver el modelo positivo a observación:** `sudo /opt/possessio/current/deploy/container/positive-promote.sh demote --reason "por qué"`; la promoción automática espera 7 días. `sudo /opt/possessio/current/deploy/container/positive-promote.sh undo` devuelve el estado exacto de antes del último `now` o `demote`, y se niega si el estado cambió desde entonces.
- Guarde los logs de la VM antes de reinstalar.

No hay comando de desinstalación. Para empezar de cero, cree una VM nueva.

### Copia de seguridad

La máquina hace copia de la configuración, la base de datos (dispositivos registrados), el Vault local, el registro de auditoría y los registros: cada hora, sin detener nada, guarda copias cifradas en `/srv/possessio/backup` si algo cambió o si pasaron 24 horas. La instalación crea las claves, y el asistente muestra la clave de recuperación al final. Si la dejó para después, sáquela del servidor, porque sin ella ninguna copia se abre:

```bash
sudo cat /root/possessio-recovery.key                                     # guárdela en un gestor de contraseñas, fuera de aquí
sudo /opt/possessio/current/deploy/container/backup.sh key-saved          # pegue la clave: la comprueba y borra el archivo
sudo /opt/possessio/current/deploy/container/backup.sh settings COPY_DIR=/mnt/backup   # opcional: segunda carpeta, en otro disco
sudo /opt/possessio/current/deploy/container/backup.sh restore ARCHIVO_DE_CLAVE ARCHIVO_DE_COPIA   # muestra qué cambia y pregunta
sudo /opt/possessio/current/deploy/container/backup.sh restore ARCHIVO_DE_CLAVE ARCHIVO_DE_COPIA --with-data   # también la base de datos y el Vault, en este mismo servidor
sudo /opt/possessio/current/deploy/container/backup.sh logs ARCHIVO_DE_CLAVE /root/audit audit   # une el registro de auditoría copiado en una carpeta nueva
sudo /opt/possessio/current/deploy/container/backup.sh settings LOGS_DAYS=30 LOGS_MAX_MB=2048 AUDIT_DAYS=400   # cuánto se guardan los registros y la auditoría (valores por defecto); DATABASE, VAULT, AUDIT y LOGS aceptan on u off
```

La pantalla Backup de la consola muestra la situación de cada parte y descarga copias. En este mismo servidor la restauración mantiene la base de datos y el Vault en uso, porque los antiguos deshacen registros de dispositivos y revocaciones; en un servidor nuevo vuelven junto con la configuración. Tenga una segunda carpeta en otro disco o descargue copias: un disco perdido se lleva las copias que contiene.

Para guardar también una imagen de todas las carpetas, por ejemplo antes de volver a ejecutar el asistente, copie el estado de la máquina. Detenga la pila primero para que PostgreSQL se copie de forma consistente:

```bash
sudo systemctl stop possessio-stack.service possessio-waf-log.service possessio-tetragon-log.service
sudo test -d /srv/possessio/vault && sudo docker stop possessio-vault   # solo con el Vault local
sudo sh -c 'umask 077; set --
  for d in /etc/possessio /srv/possessio /var/lib/possessio /var/lib/possessio-install; do
    [ -e "$d" ] && set -- "$@" "$d"
  done
  exec tar -czf possessio-backup-$(date -u +%Y%m%d).tar.gz "$@"'
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh up   # solo con el Vault local: lo arranca y lo abre
sudo systemctl start possessio-stack.service possessio-waf-log.service possessio-tetragon-log.service
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh connect   # solo con el Vault local
```

| Ruta | Qué guarda |
|---|---|
| `/etc/possessio` | configuración (`host.env`, `apps.env`, WAF, gate), PKI interna y CA, secretos |
| `/srv/possessio` | datos: PostgreSQL, log de decisiones del gate (pista de auditoría), colector, consola, log del WAF, historial del dispositivo, telemetría (pista de auditoría firmada y destinos SIEM); con el Vault local, sus datos y la clave de apertura |
| `/var/lib/possessio` | estado de actualización y operación |
| `/var/lib/possessio-install` | respuestas guardadas del asistente y estado de la instalación |

El comando copia solo las rutas que existen en la máquina.

El archivo lleva los secretos y, con el Vault local, la clave que abre la clave de aserción del gate: guárdelo cifrado y fuera de la VM. Para restaurar en una VM nueva de la misma versión, instale la misma release, detenga la pila, extraiga el archivo en `/` y arranque la pila. Restaurar entre versiones todavía no se ha probado.

## 6. Cuando se detiene

Códigos de salida: `0` bien, `1` algo bloquea o una acción falló, `2` uso incorrecto, `3` reinicie la máquina.

| Mensaje | Qué hacer |
|---|---|
| sistema fuera de la lista / kernel por debajo de 4.18 | Use un sistema de §1. No se puede forzar. |
| sin Compose v2 / Compose por debajo de 2.20 / Docker Engine por debajo de 20.10 | Actualice Docker Engine y `docker-compose-plugin` desde el repositorio oficial de Docker; el instalador no reemplaza un Docker existente. |
| la huella de la clave de Docker no coincide | Deténgase: la clave servida para `download.docker.com` no es la de Docker. Revise el camino de red (proxy, DNS) antes de intentarlo de nuevo. |
| paquetes de la distribución que Docker reemplazaría (`containerd`, `runc`, `podman`, `docker.io`) | En una máquina dedicada a la protección, quítelos y ejecute de nuevo; el instalador no los quita. |
| runtime rootless / Podman | Use Docker Engine con el daemon de root. |
| SELinux permissive / sin LSM | Familia RHEL: `setenforce 1` y `SELINUX=enforcing` en `/etc/selinux/config`. Ubuntu/Debian: compruebe que AppArmor está activo (`aa-status`). |
| faltan N núcleos / memoria / disco | Aumente la VM en la cantidad del mensaje. Sin espacio para el engaño activo, queda apagado y la instalación sigue. |
| sin base protegida | Instale Tetragon (paquete oficial) o Shirudo, compruebe que el agente está en ejecución y vuelva a ejecutar el mismo comando. |
| reinicio pendiente (salida 3) | Reinicie y ejecute el mismo comando de nuevo. |
| sin cosign / cosign distinto del fijado | El asistente instala la versión fijada y comprueba su SHA-256. Si la salida a `github.com` está bloqueada, permítala. |
| la firma de la imagen o del paquete no coincide | **Deténgase.** No fuerce. Descargue de nuevo desde la página oficial y compruebe la identidad de la CI. Si persiste, abra un ticket. |
| reloj no sincronizado | Active chrony o systemd-timesyncd y ejecute de nuevo. |

Para pedir ayuda sin dar acceso a la máquina, envíe la salida de `sudo deploy/container/install.sh check --json`. Describe el host (sistema, kernel, runtime, LSM, capacidad) y no lleva secretos; revísela antes de enviarla.

### Matrícula de dispositivos (opcional)

Desactivada por defecto. Con `POSSESSIO_ENROLL_DEVICES=on` (paso 5 del asistente, archivo de respuestas, o después `sudo /opt/possessio/current/deploy/container/devices.sh setup --host ... --issuer https://... --audience ... --jwks https://... [--team-id ... --bundle-id ...] [--android yes]`), la pila también levanta `possessio-enroll`, único escritor del registro de dispositivos: verifica el token de su proveedor de identidad, la prueba DPoP y la atestación de la plataforma, y emite el certificado del dispositivo que el borde pasa a exigir. Nada de su proveedor de identidad ni de sus apps tiene valor por defecto: el asistente pregunta, `devices.sh check` valida.

- **CA de dispositivos en archivo:** una CA P-384 de esta máquina en `/etc/possessio/ca/devices/`; la clave llega al servicio solo como secreto 0400, y el servicio la rechaza si es un enlace, si la pueden leer el grupo u otros, o si no corresponde al certificado. Dura 5 años y se extiende con la misma clave al arrancar cuando faltan menos de 30 días. El borde deja de aceptar la CA interna como CA de dispositivos y confía en esta; una CA de dispositivos propia ya presente en `/etc/possessio/pki/envoy/device-ca.crt` se deja como está, con un aviso.
- **Red:** los clientes llegan solo por el borde, en `https://<POSSESSIO_ENROLL_DEVICES_HOST>/v1/`, con el WAF y los límites de tasa, sin el gate. El borde borra el `X-Possessio-Device-Cert` que envíe el cliente y escribe el certificado que él mismo validó; el servicio solo acepta esa cabecera del certificado interno del borde. El listener del operador (revocación) queda en loopback dentro del contenedor y nunca se publica. El servicio habla con PostgreSQL por mTLS en una red interna en la que el borde no está, como el rol `possessio_enroll`, cuya contraseña va a `psql` por la entrada estándar, nunca en la línea de comandos.
- **Certificado público:** con `POSSESSIO_TLS=files`, su certificado debe cubrir también el nombre de la matrícula.
- **Todavía no:** sin lista de revocación (CRL) de los certificados de dispositivo; un dispositivo revocado se rechaza porque el gate lee el registro, no por el certificado. step-ca como CA de dispositivos es la próxima fase.

`devices.sh status` muestra el estado; `devices.sh off` la desactiva (después `apps.sh apply` para quitar la ruta).

Para actuar sobre un dispositivo, copie su id en la pantalla de dispositivos y ejecute, en el servidor, `sudo devices.sh suspend ID` (rechazado hasta `resume ID`) o `sudo devices.sh revoke ID` (definitivo, pregunta antes). Cada cambio queda en el registro de auditoría con su usuario del servidor; repetir el comando no cambia nada. El gate lee el estado del dispositivo en cada petición, así que desde la siguiente un dispositivo suspendido o revocado se rechaza en las rutas que exigen dispositivo. El revoke no cierra las sesiones del usuario en el proveedor de identidad ni el acceso a rutas que no exigen dispositivo: eso solo ocurre con Shared Signals configurado (`POSSESSIO_SSF_CONFIG`, que envía `session-revoked`); sin él, cierre las sesiones en el proveedor de identidad.

### Certificados internos

Los servicios de la pila se comunican con certificados de una CA interna, creada por el asistente. Cada día a las 04:00 y en cada arranque, los que tienen menos de 30 días se renuevan por 365 días con la misma clave, por lo que los sensores siguen reconociendo el colector. PostgreSQL y el Vault local recargan; Redis, el colector, Keycloak, el gate y el borde se reinician, el borde al final. Ocurre cerca de una vez al año y deja la aplicación fuera de servicio unos segundos; el reinicio de Redis cierra las sesiones de aplicación abiertas.

La CA de una instalación nueva dura 10 años. Desde 90 días antes del fin, la consola y `install.sh check` avisan. Por debajo de 30 días se extiende sola, con la misma clave, para que la pila no se detenga.

```sh
sudo /opt/possessio/current/deploy/container/certs.sh check                   # hasta cuándo vale cada uno
sudo /opt/possessio/current/deploy/container/certs.sh renew                   # renueva y aplica ahora
sudo /opt/possessio/current/deploy/container/certs.sh rotate-ca --yes         # CA nueva, con clave nueva, y todos los certificados emitidos de nuevo
```

Ejecute `rotate-ca` en una ventana de mantenimiento: todos los servicios se reinician. Si alguno no vuelve, la CA anterior regresa sola; queda en `/etc/possessio/ca/old-<fecha>`. Los sensores inscritos por la consola no necesitan nada. Si la clave de la CA se filtró, use `rotate-ca --yes --drop-old`: el colector también rechaza los sensores con certificado emitido a mano por la CA antigua. Los certificados de SPIRE o de la CA de su empresa no se tocan.

## 7. Límites conocidos

- **Ensayo en una VM Ubuntu 24.04 amd64 (4 vCPU, 16 GB):** `check` reconoció el sistema, el kernel, Docker, Compose y la memoria y mostró cada bloqueo con su motivo; el disco pedido fue de 73 GiB (de ahí el mínimo de 80 GB); `prepare --dry-run` listó actualizaciones, sysctl, auditd, chrony, ufw y el endurecimiento de Docker. Las pruebas offline del instalador pasaron. El ensayo no reinició la máquina, no cargó AppArmor ni arrancó las imágenes.
- El instalador tiene pruebas automáticas contra hosts simulados (en `sh` y `dash`) y se validó en una VM real Ubuntu arm64. Los hosts SELinux y `dnf` solo tienen las pruebas simuladas; en amd64, solo corrió el ensayo de `check` y `prepare --dry-run` de arriba. La verificación keyless de las imágenes de la release todavía no corrió en un host real. Ensaye en una VM descartable igual a la de producción antes de la primera instalación.
- El inicio de sesión con passkey y DBSC delante de la aplicación heredada existe como módulo, pero el gate todavía no lo monta en la instalación por defecto.
