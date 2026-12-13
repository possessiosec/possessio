// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Núcleo JVM sem dependências: JOSE mínimo, proof DPoP, relógio, nonce, mTLS (KeyManager), CSR.
plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.maven.publish)
}

kotlin {
    explicitApi()
    // Metadados e API na 2.2 para consumidores com Kotlin/AGP mais antigos (AGP 9.5 lê até a 2.3; a 2.1 já é obsoleta no compilador).
    compilerOptions {
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
    }
    coreLibrariesVersion = "2.2.0"
    jvmToolchain(17)
}

dependencies {
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.kotlinx.serialization.json)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
    systemProperty("possessio.vectors", rootProject.file("spec/vectors/vectors.json").absolutePath)
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-core")
    pom { description.set("Possessio core: DPoP proofs, JWK thumbprints and mTLS helpers for the JVM and Android.") }
}
