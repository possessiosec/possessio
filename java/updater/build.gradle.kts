// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// possessio-updater: orquestrador da atualização contínua (S-0012, BK-U10..U51).
// Java 21 puro, sem dependências de runtime; os efeitos (canal, verificação,
// rollout, métricas, SIEM) entram por portas em Ports.
plugins {
    `java-library`
}

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(21)) }
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
    options.encoding = "UTF-8"
}

dependencies {
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
}
