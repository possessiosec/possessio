// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Verificador do Possessio-Context para o backend (BK-X11), em Java puro (JDK 17), só com possessio-server.
plugins {
    `java-library`
}

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(17)) }
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
    options.encoding = "UTF-8"
}

dependencies {
    api(project(":possessio-server"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
    systemProperty("possessio.gateContract", rootProject.file("spec/contract/gate-cases.json").absolutePath)
}
