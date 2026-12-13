// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// possessio-guard: contratos positivos, recusa de ambiguidade e patches virtuais que só restringem
// (spec/suite/guard.md, S-0014). Java puro, JDK 17, sem dependências de runtime.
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
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-guard")
    pom { description.set("Possessio guard: positive request contracts, ambiguity refusal and restrict-only virtual patches for the Possessio gate.") }
}
