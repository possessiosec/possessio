// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Android: chaves no Android Keystore (StrongBox -> TEE) para DPoP e mTLS.
plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.maven.publish)
}

android {
    namespace = "dev.possessio.android"
    compileSdk = 36
    defaultConfig {
        minSdk = 23
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    explicitApi()
    // Metadados e API na 2.2 para consumidores com Kotlin/AGP mais antigos (AGP 9.5 lê até a 2.3; a 2.1 já é obsoleta no compilador).
    compilerOptions {
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
    }
    coreLibrariesVersion = "2.2.0"
}

dependencies {
    api(project(":possessio-core"))
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(libs.androidx.test.runner)
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-android")
    pom { description.set("Possessio for Android: hardware-backed DPoP and mTLS keys in the Android Keystore.") }
}
