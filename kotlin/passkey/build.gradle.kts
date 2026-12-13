// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Lado cliente do possessio-passkey (JVM/Android): login pelo navegador do sistema com PKCE e
// dpop_jkt, leitura do retorno e corpo do pedido de token (spec/passkey-and-dbsc.md §2.1).
// Depende só do possessio-core (base64url e thumbprint da chave DPoP).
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
    api(project(":possessio-core"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.kotlinx.serialization.json)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
    systemProperty("possessio.passkeyVectors", rootProject.file("spec/vectors/passkey.json").absolutePath)
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-passkey")
    pom { description.set("Possessio passkey (client): system-browser login with PKCE and dpop_jkt bound to the session's DPoP key.") }
}
