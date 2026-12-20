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

Por qué el disco es grande: el instalador reserva espacio para cuatro versiones de las imágenes (la actual, dos anteriores y el canario de actualización), cuotas para la pista de auditoría (retención mínima de 400 días), transacciones, logs del WAF, capturas, base de datos y colector, y una reserva final para que el disco nunca se llene. Para la memoria suma el límite de cada servicio, la copia que corre durante el canario y 2 GB para el sistema. El Keycloak opcional necesita 2 GB más. `install.sh check` muestra los números exactos y cuánto falta.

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

| Clave | Valores aceptados | Por defecto |
|---|---|---|
| `POSSESSIO_SSH_PORT` | puerto en el que escuchará `sshd`; el firewall cierra todos los demás | el puerto en el que `sshd` escucha ahora (`sshd -T`), si no 22 |
| `POSSESSIO_AUTO_REBOOT` | `yes` deja que el asistente reinicie solo cuando la actualización lo pide (igual que `--reboot`) | vacío: se detiene con salida 3 y le espera |
| `POSSESSIO_APPS` | número de aplicaciones detrás de este borde, `1` a `9` | `1` |
| `POSSESSIO_APP_<n>_NAME` | nombre corto, `[a-z][a-z0-9-]{0,30}` | `app<n>` |
| `POSSESSIO_APP_<n>_HOST` | nombre DNS público que usan los clientes | `app<n>.example.com` |
| `POSSESSIO_APP_<n>_UPSTREAM` | destino interno, `http[s]://host[:puerto]` | `http://10.0.0.10:80` |
| `POSSESSIO_APP_<n>_PREFIX` | ruta que protege el gate, empezando por `/` | `/` |
| `POSSESSIO_EDGE_CLIENT_IP` | `direct` (los clientes conectan a este borde), `cloudflare` (solo conectan los rangos de Cloudflare; el cliente viene de `X-Forwarded-For`), `proxies` (otro proxy o balanceador) | `direct` |
| `POSSESSIO_EDGE_PROXY_CIDRS` | con `proxies`: rangos IPv4 del proxy, separados por comas | vacío |
| `POSSESSIO_EDGE_PROXY_HOPS` | con `proxies`: saltos de `X-Forwarded-For` contados desde la derecha, `1` a `3` | `1` |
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

Todo empieza en **observación**, excepto lo que siempre se rechaza (solicitudes malformadas, límites de tráfico, rechazos de la plataforma IIS/ASP.NET).

| Parte | Empieza a bloquear |
|---|---|
| WAF (Coraza con OWASP CRS) | Sola, después de 72 h con al menos 10.000 solicitudes de 50 orígenes y como máximo 0,1 % de falsos positivos. |
| Reglas aprendidas por ruta | Solas, y solo para restringir: después de 14 días (mínimo 7), 1.000 muestras de 50 usuarios y dos ciclos de la aplicación. Vuelven atrás solas si los rechazos se disparan. Aflojar siempre necesita una persona. |
| Cualquier ruta en observación | La observación tiene dueño y vence en 30 días como máximo. Al vencer pasa a bloqueo, con avisos 7 días y 1 día antes. |
| Firma del navegador (cookie ligada al navegador) | Cuando el operador lo decide, después de ver que los navegadores de los usuarios registran su clave. |

**Durante un incidente**, antes de activar el bloqueo de la firma del navegador, invalide todas las sesiones de la aplicación y rote sus secretos (en IIS/ASP.NET, la `machineKey`). En modo de bloqueo, el primer navegador que presenta una cookie se queda con ella.

## 5. Cómo deshacer

- **Sacar la protección del camino:** vuelva a apuntar el DNS o el origen de la CDN al servidor antiguo. Tarda el TTL del DNS; segundos con el proxy de Cloudflare.
- **Detener la pila:** `sudo /opt/possessio/current/deploy/hardening/compose/start.sh --down`.
- **Volver una aplicación a observación:** edite `/etc/possessio/apps.env` (la consola prepara el archivo) y ejecute `sudo deploy/container/apps.sh apply` en la VM; muestra la diferencia y guarda la versión anterior.
- Guarde los logs de la VM antes de reinstalar.

No hay comando de desinstalación. Para empezar de cero, cree una VM nueva.

### Copia de seguridad

Antes de una actualización a mano, antes de volver a ejecutar el asistente y de forma periódica, copie el estado de la máquina. Detenga la pila primero para que PostgreSQL se copie de forma consistente:

```bash
sudo systemctl stop possessio-stack.service possessio-waf-log.service
sudo test -d /srv/possessio/vault && sudo docker stop possessio-vault   # solo con el Vault local
sudo sh -c 'umask 077; set --
  for d in /etc/possessio /srv/possessio /var/lib/possessio /var/lib/possessio-install; do
    [ -e "$d" ] && set -- "$@" "$d"
  done
  exec tar -czf possessio-backup-$(date -u +%Y%m%d).tar.gz "$@"'
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh up   # solo con el Vault local: lo arranca y lo abre
sudo systemctl start possessio-stack.service possessio-waf-log.service
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh connect   # solo con el Vault local
```

| Ruta | Qué guarda |
|---|---|
| `/etc/possessio` | configuración (`host.env`, `apps.env`, WAF, gate), PKI interna y CA, secretos |
| `/srv/possessio` | datos: PostgreSQL, log de decisiones del gate (pista de auditoría), colector, consola, log del WAF; con el Vault local, sus datos y la clave de apertura |
| `/var/lib/possessio` | estado de actualización y operación; solo existe cuando se instala con actualización automática (`--auto-update`) |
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

## 7. Límites conocidos

- **Ensayo en una VM Ubuntu 24.04 amd64 (4 vCPU, 16 GB):** `check` reconoció el sistema, el kernel, Docker, Compose y la memoria y mostró cada bloqueo con su motivo; el disco pedido fue de 73 GiB (de ahí el mínimo de 80 GB); `prepare --dry-run` listó actualizaciones, sysctl, auditd, chrony, ufw y el endurecimiento de Docker. Las pruebas offline del instalador pasaron. El ensayo no reinició la máquina, no cargó AppArmor ni arrancó las imágenes.
- El instalador tiene pruebas automáticas contra hosts simulados (en `sh` y `dash`) y se validó en una VM real Ubuntu arm64. Los hosts SELinux y `dnf` solo tienen las pruebas simuladas; en amd64, solo corrió el ensayo de `check` y `prepare --dry-run` de arriba. La verificación keyless de las imágenes de la release todavía no corrió en un host real. Ensaye en una VM descartable igual a la de producción antes de la primera instalación.
- El inicio de sesión con passkey y DBSC delante de la aplicación heredada existe como módulo, pero el gate todavía no lo monta en la instalación por defecto.
