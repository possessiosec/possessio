// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Integração OkHttp: interceptors DPoP e certificado de cliente no SSLContext.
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
    api(project(":possessio-core"))
    api(libs.okhttp)
    testImplementation(project(":possessio-server"))
    testImplementation(libs.okhttp.tls)
    testImplementation(libs.mockwebserver)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test { useJUnitPlatform() }

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-okhttp")
    pom { description.set("Possessio for OkHttp: DPoP interceptors and client-certificate mTLS.") }
}
