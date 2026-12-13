// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// CLI `possessio` (init e doctor) em Java puro (JDK 17, sem dependências de runtime além do possessio-server).
plugins {
    application
}

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(17)) }
}

application {
    mainClass.set("dev.possessio.cli.Main")
    applicationName = "possessio"
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
    options.encoding = "UTF-8"
}

dependencies {
    implementation(project(":possessio-server"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
    systemProperty("possessio.syncContract", rootProject.file("spec/contract/control-plane-sync-cases.json").absolutePath)
    // regenera os golden de `possessio edge render`: ./gradlew :possessio-cli:test -Dpossessio.golden.update=true
    systemProperty("possessio.golden.update", System.getProperty("possessio.golden.update") ?: "false")
}
