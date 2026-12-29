# Estado y hoja de ruta

[English](../roadmap.md) · [Português (Brasil)](../pt-BR/roadmap.md) · **Español** · [简体中文](../zh-Hans/roadmap.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../roadmap.md).

Esta página separa lo que Possessio **entrega** de lo que está **solo especificado**. Si un componente no está en "Implementado", todavía no existe como código, diga lo que diga otra página.

> Las tablas de componentes e hitos de esta traducción están por detrás de la [versión en inglés](../roadmap.md): use aquella para saber qué ya existe y qué viene activado.

## Implementado (0.1.0, prelanzamiento)

### Bibliotecas

| Área | Qué existe | Dónde |
|---|---|---|
| Cliente Apple | Claves en Secure Enclave, pruebas DPoP, manejo de nonce y reloj, identidad mTLS en el Keychain, CSR, cliente `URLSession`, pinning SPKI, clasificación explícita de la fecha del certificado, política de renovación, `ReinstallGuard` | `swift/` |
| Cliente JVM y Android | Núcleo Kotlin, integración con OkHttp (interceptores DPoP, `KeyManager` mTLS, pinning, `DateAwareTrustManager`), claves en Android Keystore (StrongBox, luego TEE), política de renovación | `kotlin/` |
| Servidor | Validador de pruebas DPoP, anti-downgrade (`TokenBinding`), vínculo al dispositivo en el servidor (`DeviceBinding`), verificación del token de acceso contra un JWKS con varias claves, nonces sin estado con `kid`, parser de XFCC, `x5t#S256`, modos por ruta y firmante de la aserción de contexto | `go/server/` (integración JVM: `java/server/`) |
| Suite de contrato | Casos neutros de lenguaje: validador (62, más 118 del orden de las comprobaciones), gate (131), deception (155), puente nativo (15) y sincronización del plano de control (81), re-onboarding (33) y parches virtuales (84), con runners | [`spec/contract/`](../../spec/contract/README.es.md) |
| Vectores compartidos | Generados por una implementación independiente (WebCrypto + OpenSSL) y usados por todos los lenguajes | [`spec/vectors/`](../../spec/vectors/vectors.json) |
| Verificación formal | Modelos en Lean 4 de la biblioteca (43 teoremas) y de la suite (228): modos, aserción de contexto, registro, política firmada, actualización, passkey, DBSC, sensor de host, fence, guard y deception; 269 teoremas, ningún `sorry` | [`formal/`](../../formal/README.es.md) |

### Suite de adopción

| Componente | Qué existe | Dónde | Todavía no |
|---|---|---|---|
| `possessio-gate` | Servicio de decisión delante de una API o aplicación web heredada: orden BK-E21, modos por ruta con responsable y vencimiento, anti-downgrade, falla cerrada, `ext_authz` de Envoy por gRPC, API HTTP de comprobación, caché de replay en Redis, lectura de PostgreSQL, Envoy de referencia y laboratorio perfil A; anti-downgrade por el registro y por la sesión DBSC, listeners de `ext_authz` y de comprobación HTTP sobre mTLS en el perfil de producción, Redis y PostgreSQL sobre mTLS, log de decisión encadenado por hash, módulos de prueba y extensiones de decisión; pasa el contrato del gate y la matriz de vínculo al dispositivo decidida por el modelo formal | `go/gate/`, `go/cmd/possessio-gate/`, [`deploy/`](../../deploy/) | Recarga de la configuración en ejecución, nonce sin estado, módulo de step-up, `/v1/device-binding` para Keycloak, SNTP, perfil D |
| `possessio-context` | Verificador de la aserción `Possessio-Context` en el backend | `go/pcontext/`, `java/context/` (integración JVM) | — |
| `possessio-pki` | CRL sin IDP firmada por la intermedia, comprobación de CRL, perfil del dispositivo, dos intermedias solapadas, inventario con alarmas de vencimiento, cliente step-ca; probado contra un step-ca real | `go/pki/` | EJBCA |
| `possessio-enroll` | Único escritor del registro de dispositivos: desafío ligado al `jkt`, CSR, atestación enchufable, renovación, suspensión, revocación, auditoría solo de anexado | `go/enroll/`, `go/cmd/possessio-enroll/` | Desafíos en Redis (el servicio corre como una sola instancia), Play Integrity, evidencia de atestación de dispositivos físicos |
| `possessio-keycloak` | Certificado solo dentro de una aserción firmada del borde, política de vínculo al dispositivo en `/token`, alcance `enroll` para claves desconocidas, webhook de revocación firmado | `java/keycloak/` | Autenticador de passkey |
| CLI `possessio` | `init --profile lab`, comprobaciones pasivas de `doctor` | `java/cli/` | Descubrimiento, adaptadores nginx y Kong, canal firmado, `upgrade`, espejo offline |
| `possessio-updater` | Núcleo de decisión de la actualización continua: admisión del candidato, canario con puertas de métricas, observación, rollback a N, N-1 o N-2 | `java/updater/` | Ejecutores reales (detrás de puertos) |
| `possessio-passkey` | Reglas del cliente (Swift, Kotlin) y del servidor (gate e integración JVM): PKCE, `dpop_jkt`, canje del código, hash de la operación, desafíos de un solo uso, cuarentena | `swift/`, `kotlin/passkey/`, `java/passkey/`, `go/passkey/` | La verificación WebAuthn queda en el IdP; step-up del gate |
| `possessio-dbsc` | DBSC terminado en el servidor: desafío de registro de un solo uso, renovación solo con la clave registrada, cookie corta `__Host-` | `go/dbsc/` | Parte del gate (BK-D10..D42); versión del draft aún sin fijar |
| `possessio-guard` | Contratos positivos, rechazo de ambigüedad reenviando los bytes originales, parches virtuales que solo restringen, vínculo con la release, aprendizaje como propuesta con promoción automática de ajustes | `go/guard/`, `deploy/container/guard.sh`, `java/guard/` | En el gate instalado, contratos firmados en observación; faltan ahí los parches virtuales, CEL, multipart, YAML, flujos y presupuestos |
| `possessio-deceive` | Desvío en el gate por señales de alta confianza, modos según preparación, zona aislada con datos sintéticos con semilla, canarios, etapas y cortacircuitos de costo; apagado por defecto. Las sesiones desviadas se convierten en hallazgos para la fábrica de parches del guard (solo formas repetidas, sin credenciales) | `go/deceive/` | Manifiestos de aislamiento de red |
| `possessio-sensor` | Sensor de solo lectura para servidores heredados: FIM, lectura de logs con redacción, mapa archivo → ruta, indicadores en el host con caída registrada, sobres firmados y encadenados, actualización firmada, detección de bypass; tres niveles de build hasta CentOS 6 | `go/sensor/` | Windows y `nft` en un host real |
| `possessio-fence` | Componente opcional y privilegiado: comandos firmados, simulación antes del apply, rechazo de bloquear al gate, ventana de confirmación, rollback por salud, deriva reaplicada, `clear` local; probado en `iptables` 1.4.7 real | `go/sensor/cmd/possessio-fence/` | `netsh` y `nft` en hosts reales |
| Sincronización del plano de control | El gate obtiene por mTLS un bundle firmado (organización tomada de su certificado), lo verifica contra una raíz fijada y un piso local (regla de dos partes para aflojar, anti-downgrade fijo), aplica la política sin reiniciar, guarda el último válido en disco y falla cerrado en las rutas `enforce` después de `nextUpdate`, con alarma; `possessio sync sign`, `verify` y chequeos de `doctor`; bundle por el canario del updater | `go/cpsync/`, `java/cli/`, `java/updater/` | Aplicar el delta del registro, la CRL y la CA de dispositivos en Envoy (SDS), el servidor del plano de control |
| Adaptadores de gateway | Un núcleo de traducción que nunca decide; Envoy `ext_authz` (gRPC y HTTP), `/v1/check` para callouts, `/v1/auth-request` para nginx, plugin de Kong y callout HTTP; configuración del borde generada por `possessio edge render` | `go/adapter/`, `deploy/adapters/`, `java/cli/` | Otros gateways comerciales |
| Claves de la aserción | Clave de firma de la aserción detrás de una interfaz: archivo (solo laboratorio), AWS KMS, Vault Transit; secretos en archivo montado | `go/keys/` | PKCS#11 (requiere cgo, rechazado) |
| `possessio-waf` | Coraza con el OWASP Core Rule Set como servidor `ext_proc` de Envoy antes del gate; evaluador de preparación de `monitor` a `enforce` | `go/waf/`, `go/cmd/possessio-waf/`, `deploy/waf/` | — |
| Telemetría y auditoría | Un evento versionado, lista de permitidos y seudónimos, bus que no bloquea, exportación por syslog (JSON, CEF, LEEF), ingestores, registro encadenado por hash con checkpoints firmados | `go/telemetry/`, `go/audit/`, `go/cmd/possessio-telemetry/` | — |
| Desafío y puntuación de riesgo | Desafío nativo de prueba de trabajo ligado a la clave DPoP o a la dirección del par, pase corto, postura por la configuración o por la capa de runtime; puntuación de riesgo a partir de señales del borde | `go/challenge/` | las decisiones (S-0032, S-0033) siguen registradas como propuestas |
| `possessio-egress` | Guarda de salida por cuenta como servidor `ext_proc` después del gate: canarios y campos de propietario en respuestas cubiertas | `go/egress/`, `go/cmd/possessio-egress/` | Opcional en la instalación, desactivada por defecto; empieza en observación. Los hallazgos van al SIEM |
| Señal de camino aprendido | Aprende los predecesores de cada acción en el tráfico permitido; el gate la ejecuta solo en `monitor` | `go/flow/`, `go/cmd/possessio-flow/` | Uso en una decisión |
| Límites de DoS en la capa 7 | Perfiles `normal` y `paranoia` renderizados en la configuración de Envoy, comprobación de deriva, capa de runtime de la postura, laboratorio de carga | `go/l7/`, `go/cmd/possessio-l7/` | Techo compartido de la ruta cara; las mediciones son solo de laboratorio |
| Re-onboarding con passkey | Postura, endpoints de onboarding y de passkey, vínculo de sesión, correlación, verificador WebAuthn propio; conectado al gate | `go/reonboard/` | Decisión S-0018 aún registrada como propuesta |
| Consola | Consola de gestión como proceso separado que lee el log del colector: inicio de sesión con passkey, sensores, comandos del fence, auditoría, operadores, destinos de SIEM, postura, mapa, alta de agentes | `go/console/`, `go/cmd/possessio-console/` | Pantallas de gate, WAF, protecciones y parámetros; decisión S-0041 aún registrada como propuesta |
| Entrega en contenedor y endurecimiento | Imágenes de la suite, instalador que prepara y endurece el host, perfiles seccomp y AppArmor, imágenes firmadas por digest, perfil de producción en Compose sin Keycloak por defecto | `deploy/container/`, `deploy/hardening/` | Podman y SELinux en un host real, amd64 en hardware real |
| Conformidad | Catálogo de requisitos de normas ligado a pruebas | `go/conformance/` | Decisión S-0039 aún registrada como propuesta |

### Capas de los SDK

| Plataforma | Qué existe | Dónde |
|---|---|---|
| React Native | Paquete JS sobre el puente nativo; la clave y la prueba nunca llegan a JavaScript | `bindings/react-native/`, `kotlin/bridge/`, `kotlin/android-bridge/`, `swift/Sources/PossessioBridge/` |
| Flutter | Paquete Dart sobre el mismo puente | `bindings/flutter/` |
| Web | DPoP en el navegador con una clave WebCrypto no extraíble; sin dependencias de runtime | `web/` |

Cada fila de arriba tiene pruebas que corren con `swift test`, `./gradlew test`, `go test ./...` (en `go/`, `go/sensor` y `go/passkey`), `bun test`, `flutter test` o `bun formal/check.ts`.

## Especificado, no implementado

| Elemento | Spec |
|---|---|
| Otros adaptadores de gateways comerciales (M7) | [edge.md](../../spec/suite/edge.md), [adapters.md](../../spec/suite/adapters.md) |
| Coste de ataque, techos de salida, inserción de página, contención de host (S-0034 a S-0037) | [attack-cost.md](../../spec/suite/attack-cost.md), [output-ceilings.md](../../spec/suite/output-ceilings.md), [page-insertion.md](../../spec/suite/page-insertion.md), [host-containment.md](../../spec/suite/host-containment.md) |
| Flujos y presupuestos del guard (M11) | [guard.md](../../spec/suite/guard.md) |
| Autenticador de passkey de Keycloak y step-up del gate (BK-I30..I33, BK-W12) | [idp.md](../../spec/suite/idp.md), [passkey-and-dbsc.md](../../spec/passkey-and-dbsc.md) |

## Planificado, aún sin especificación

Estos elementos dependen de piezas que todavía no existen. Cada uno recibe spec, amenazas y pruebas antes de cualquier código, como todo lo demás.

| Elemento | Depende de |
|---|---|
| Inventario de componentes (SBOM) de la aplicación protegida, es decir, del backend y de la app del propio cliente, en CycloneDX o SPDX, cruzado con vulnerabilidades conocidas para que el guard proponga parches virtuales en las rutas afectadas | Servidor central del plano de control y consola gestionada, que forman parte del servicio comercial ([S-0008](../../spec/suite/adr/S-0008-open-core-boundary.md)). Todo parche que salga de ahí sigue siendo una propuesta del guard en el código abierto, con las mismas reglas de firma humana |
| Contrainteligencia del engaño: la zona mantiene un mundo coherente para cada atacante, conserva lo que este cambia dentro de ella, responde con el formato y el idioma aprendidos de la aplicación y avisa al equipo y al SIEM cuando alguien prueba si es una imitación. Un detector independiente mide desde fuera si la imitación se puede distinguir ([diagrama](visual-tour.md#contrainteligencia-del-engaño)) | Que la instalación cargue el desvío en el gate. Los límites de la zona se mantienen: sin contraataque, sin contenido que haga ejecutar algo al agente del atacante y sin datos reales |

## Hitos

Tabla completa con IDs de requisitos y criterios: [spec/suite/roadmap.md](../../spec/suite/roadmap.md).

| # | Alcance | Estado |
|---|---|---|
| M0 | Contrato extendido a modos, anti-downgrade, aserción de contexto, eliminación de cabeceras y timeouts; firmante de la aserción; verificador de contexto | Implementado |
| M1 | `possessio-gate` con Envoy como proxy de referencia; Redis y PostgreSQL; `init --profile lab`; `doctor` pasivo; imágenes endurecidas | Gate implementado, pasa el contrato del gate; firma con KMS implementada; recarga de la configuración, SNTP y perfil D pendientes |
| M2 | `possessio-enroll`, registro y auditoría; `possessio-pki` con step-ca | Implementado, con el servicio HTTP, el registro en PostgreSQL y los verificadores de App Attest y Key Attestation; falta evidencia de dispositivos físicos |
| M3 | Extensiones `possessio-keycloak` | Implementado; autenticador de passkey especificado |
| M4 | Asistente y descubrimiento; nginx y Kong; más layouts; `doctor --probe`; canal firmado, lock, `upgrade`, espejo | Núcleo de la CLI implementado; el resto especificado |
| M5 | `possessio-passkey` | Reglas del módulo implementadas (Swift, Kotlin, gate e integración JVM) |
| M6 | `possessio-dbsc` delante de aplicaciones web heredadas | Módulo del servidor implementado; parte del gate especificada |
| M7 | Adaptadores de gateways comerciales; sincronización abierta del plano de control | Sincronización del plano de control implementada (gate, CLI y updater); adaptadores para Envoy, nginx, Kong y callout HTTP implementados; otros adaptadores comerciales especificados |
| M8 | `possessio-updater` | Núcleo de decisión implementado |
| M9 | `possessio-deceive` (opcional) | Implementado en Go, apagado por defecto |
| M10 | Contratos y parches virtuales de `possessio-guard` (opcional) | Implementado; CEL, multipart y YAML pendientes |
| M11 | Flujos y presupuestos del guard | Especificado |
| M12 | `possessio-sensor` (opcional) | Implementado |
| M13 | `possessio-fence` (opcional) | Implementado |
| M15 | Telemetría, pista de auditoría y exportación a SIEM por syslog (S-0019 propuesto) | Implementado en `feat/telemetry`, sin merge |

```mermaid
flowchart LR
    M0 --> M1
    M1 --> M2
    M1 --> M3
    M2 --> M4
    M3 --> M4
    M3 --> M5
    M4 --> M6
    M5 --> M6
    M4 --> M7
    M4 --> M8
    M4 --> M9
    M7 --> M10
    M10 --> M11
    M10 --> M12
    M12 --> M13
    M6 --> R["Suite 1.0"]
    M7 --> R
    M8 --> R
```

Los tamaños y fechas de la hoja de ruta de la suite son estimaciones relativas, no compromisos.

## Principios que valen para todo lo planificado

- **Una sola implementación.** Toda decisión de seguridad la toma código de `possessio-server` que pasa el contrato abierto. Los adaptadores traducen, nunca deciden.
- **Rechazar por defecto.** `enforce` es el valor por defecto; `monitor` es explícito, por ruta, y vence.
- **Anti-downgrade en todas partes.** Un token o sesión vinculado nunca se acepta sin su prueba, en ningún modo ni fase.
- **El backend no cambia.** Recibe la misma solicitud más una aserción de contexto verificable.
- **Empaquetar, no reinventar.** Envoy, nginx, Kong, Keycloak, step-ca y EJBCA, sin criptografía nueva.
- **La seguridad nunca queda detrás de un pago.** Todo el código es abierto (AGPL-3.0 en el servidor, Apache-2.0 en los SDK de cliente); lo que se paga es el servicio, y una licencia vencida o ausente nunca debilita la protección (ADR [S-0049](../../spec/suite/adr/S-0049-agpl-and-activation.md)).

## Cómo un elemento especificado pasa a implementado

1. Primero los casos de contrato y los vectores, luego pruebas que fallan, luego el código (vea [Cómo contribuir](../../CONTRIBUTING.es.md)).
2. Las amenazas que cubre (`ST-nn` en el [modelo de amenazas de la suite](../../spec/suite/threat-model.md)) reciben una prueba cada una.
3. Si la regla está en el modelo formal, se actualizan el modelo y las pruebas.
4. Esta página mueve el elemento a "Implementado", en los cuatro idiomas.
