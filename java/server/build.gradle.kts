// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Validador de servidor em Java puro (JDK 17, sem dependências): DPoP, XFCC e cnf.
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
    systemProperty("possessio.vectors", rootProject.file("spec/vectors/vectors.json").absolutePath)
    systemProperty("possessio.contract", rootProject.file("spec/contract/validator-cases.json").absolutePath)
    systemProperty("possessio.attestation", rootProject.file("spec/vectors/attestation.json").absolutePath)
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-server")
    pom { description.set("Possessio server: RFC 9449 DPoP proof validation and RFC 8705 certificate binding for Java.") }
}
