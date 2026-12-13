// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Núcleo da ponte nativa para React Native e Flutter (spec/bindings.md, BK-B1..B13).
// JVM puro: as partes do Android (Keystore, atestação, passkey) entram por interfaces.
plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.maven.publish)
}

kotlin {
    explicitApi()
    compilerOptions {
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
    }
    coreLibrariesVersion = "2.2.0"
    jvmToolchain(17)
}

dependencies {
    api(project(":possessio-okhttp"))
    testImplementation(project(":possessio-server"))
    testImplementation(libs.okhttp.tls)
    testImplementation(libs.kotlinx.serialization.json)
    testImplementation(libs.mockwebserver)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
    systemProperty("possessio.vectors", rootProject.file("spec/vectors/vectors.json").absolutePath)
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-bridge")
    pom { description.set("Possessio bridge core for React Native and Flutter: the key and the proof stay native.") }
}
