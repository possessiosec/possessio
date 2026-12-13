// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Lado servidor do possessio-passkey em Java puro (JDK 17, sem dependências): código preso ao
// dpop_jkt, escopo de matrícula, desafios de step-up ligados à chave e à operação, cadastro de passkey.
// A verificação WebAuthn em si fica com o IdP ou com uma biblioteca dedicada (spec/passkey-and-dbsc.md §2).
plugins {
    `java-library`
    alias(libs.plugins.maven.publish)
}

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(17)) }
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
    options.encoding = "UTF-8"
}

dependencies {
    testImplementation(project(":possessio-server")) // só o parser JSON estrito, para ler os vetores
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
    systemProperty("possessio.passkeyVectors", rootProject.file("spec/vectors/passkey.json").absolutePath)
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-passkey-server")
    pom { description.set("Possessio passkey (server): binds passkey login and step-up to the session's DPoP key and to the operation.") }
}
