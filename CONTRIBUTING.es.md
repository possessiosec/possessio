# Cómo contribuir

[English](CONTRIBUTING.md) · [Português (Brasil)](CONTRIBUTING.pt-BR.md) · **Español** · [简体中文](CONTRIBUTING.zh-Hans.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](CONTRIBUTING.md).

Gracias por ayudar. Possessio es código sensible para la seguridad, compartido entre tres lenguajes, así que el proceso es más estricto de lo habitual. En resumen: la especificación primero, la prueba primero, las tres implementaciones juntas y nada específico de una empresa.

## Principios

1. **La especificación va primero.** Un cambio de comportamiento empieza en [`spec/README.md`](spec/README.md) y, cuando sea posible, con un vector nuevo en `spec/vectors/`.
2. **Pruebas primero (TDD).** Escriba la prueba, véala fallar, implemente. El historial muestra pares de commits `test:` / `feat:`.
3. **Las implementaciones avanzan juntas.** Una regla de formato (`htu`, `ath`, `jkt`, CSR) cambia en Swift, Kotlin, el servidor (`go/`) y la integración JVM en el mismo cambio, contra el mismo vector.
4. **Nada específico de una empresa o cliente** en código, ejemplos, pruebas o commits: ni hosts, ni nombres, ni identificadores, ni URNs, ni topología. Use `example.com` y `urn:example:`.
5. **Sin dependencias en tiempo de ejecución** en `core`, `server` y el paquete Swift, salvo decisión registrada en el CHANGELOG.
6. **Modelo formal al día.** Si cambia una regla cubierta por `formal/`, actualice el modelo y las pruebas; `bun formal/check.ts` debe pasar.
7. **Documentación en varios idiomas.** El inglés es la fuente y prevalece. Un cambio en una página en inglés actualiza su versión pt-BR en el mismo cambio. Las versiones en español (`*.es.md`, `docs/es/`) y chino simplificado (`*.zh-Hans.md`, `docs/zh-Hans/`) se actualizan en el mismo cambio cuando sea posible; si no, registre la página pendiente en el CHANGELOG.

## Licencia de las contribuciones (DCO)

El lado servidor es AGPL-3.0-only y los SDK de cliente (`swift/`, `Package.swift`, `kotlin/`, `web/`, `bindings/`) son Apache 2.0, con copyright de Under Protection Consultoria em Informática LTDA ("Under Protection"); vea [LICENSING.md](LICENSING.md). Toda contribución se acepta bajo la licencia del archivo o carpeta que cambia (entra como sale; en Apache 2.0, sección 5) y requiere el [Developer Certificate of Origin 1.1](https://developercertificate.org/): al firmar el commit usted declara que tiene derecho a enviar ese código bajo esta licencia.

```bash
git commit -s   # agrega "Signed-off-by: Nombre <email>"
```

No se aceptan commits sin `Signed-off-by`. El código de terceros solo se acepta con una licencia compatible a la vez con Apache 2.0 y AGPL-3.0 (Apache 2.0, MIT, BSD, ISC y similares), registrada en `NOTICE` cuando la licencia lo exija. Los archivos nuevos empiezan con el encabezado (en las rutas de SDK de cliente, `Apache-2.0` en lugar de `AGPL-3.0-only`):

```
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
```

con la sintaxis de comentario del lenguaje (`//` en Swift, Kotlin, Go y la integración JVM, `--` en Lean).

## Estructura del repositorio

| Ruta | Contenido |
|---|---|
| `spec/` | Especificación, vectores compartidos y suite de contrato del servidor (fuente de verdad) |
| `swift/` | Fuentes y pruebas del paquete Swift `Possessio` (manifiesto en la raíz, `Package.swift`) |
| `kotlin/core`, `kotlin/okhttp`, `kotlin/android` | Módulos Kotlin |
| `go/` | Lado servidor: validador, gate y módulos de la suite ([`go/README.md`](go/README.md)) |
| `java/` | Integración JVM: biblioteca de validación, `possessio-context`, Keycloak, y la CLI, el updater y las herramientas de autoría del guard |
| `formal/` | Modelos y pruebas en Lean 4 |
| `tools/vectors/`, `tools/contract/` | Generadores de vectores y del contrato (WebCrypto + OpenSSL, independientes de las bibliotecas) |
| `docs/` | Documentación (`docs/pt-BR/`, `docs/es/`, `docs/zh-Hans/` para las traducciones); `docs/brand/` para el logotipo |

## Entorno

- Xcode 26+ (Swift 6, modo de lenguaje 6, concurrencia estricta)
- Go (versión en `tools/ci/versions.env`) para el lado servidor
- JDK 17 para el cliente Android y la integración JVM
- Android SDK (opcional: sin él, el módulo Android queda fuera del build)
- Bun (vectores, contrato y verificación formal)
- Lean 4 vía `elan` (solo para trabajar en `formal/`)

```bash
swift test
./gradlew test
./gradlew :possessio-android:assembleRelease
./gradlew :possessio-android:connectedDebugAndroidTest   # emulador o dispositivo
bun formal/check.ts
```

## Vectores

`bun tools/vectors/generate.ts` regenera `spec/vectors/vectors.json` manteniendo las claves; `--rotate` crea claves nuevas. Los vectores vienen de WebCrypto y OpenSSL, nunca de las propias bibliotecas. Nunca edite `vectors.json` a mano.

## Commits y versiones

- [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), ámbitos `swift`, `jvm`, `server`, `android`, `spec`, `formal`.
- [Versionado semántico](https://semver.org/). Registre todo cambio visible en `CHANGELOG.md`, sección *Unreleased*. Antes de la 1.0, las versiones menores pueden romper la API.
- El comportamiento esperado en la comunidad sigue el [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Problemas de seguridad

No abra issues ni pull requests públicos para vulnerabilidades. Siga [SECURITY.es.md](SECURITY.es.md).

## Publicación

La CI tiene un único punto de entrada, `tools/ci/ci.sh` ([docs/ci.md](docs/ci.md), [S-0020](spec/suite/adr/S-0020-ci-merge-gate.md)): los hooks de git, la cola de merge local y `.github/workflows/` ejecutan las mismas lanes. Ejecute `tools/ci/ci.sh hooks install` una vez y termine cada rama con `tools/ci/ci.sh merge-check <rama>`. `main` solo recibe merges de la cola. Los workflows del forge no hacen nada hasta que el repositorio tenga un remoto.

**Maven Central** (plugin `com.vanniktech.maven.publish`):

1. Verifique el namespace del `GROUP` (en `gradle.properties`) en el Central Portal. `dev.possessio` exige poseer el dominio `possessio.dev` (sin DNS el 2026-11-27; confírmelo con el registrador). `io.github.possessio` no sirve: la cuenta `Possessio` de GitHub es de otra persona. Alternativa: `io.github.<su-usuario>`.
2. Complete `POM_URL` y `POM_SCM_*` con la dirección real del repositorio.
3. Las credenciales y la clave de firma quedan **fuera del repositorio**, en `~/.gradle/gradle.properties` o variables de entorno: `mavenCentralUsername`, `mavenCentralPassword`, `signingInMemoryKey`, `signingInMemoryKeyPassword` (o `ORG_GRADLE_PROJECT_*`).
4. `VERSION_NAME` sin `-SNAPSHOT`, y luego `./gradlew publishToMavenCentral`.

**Swift Package Manager**: tag `vX.Y.Z` en el mismo commit que la publicación Maven.

## Lista de verificación del pull request

- [ ] Especificación actualizada (y un vector, si la regla se puede probar).
- [ ] Pruebas escritas antes, ahora en verde: `swift test`, `./gradlew test`.
- [ ] El módulo Android compila, si tiene el SDK.
- [ ] `bun formal/check.ts` en verde, si el cambio toca una regla modelada.
- [ ] Entrada en el CHANGELOG en *Unreleased*.
- [ ] Documentación actualizada en inglés y pt-BR (y en es y zh-Hans, o registrada como pendiente).
- [ ] Ningún dato de empresa o cliente en el diff ni en los mensajes de commit.
- [ ] Encabezado de licencia en los archivos nuevos; commits firmados.
