// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Partes Android da ponte (spec/bindings.md): Keystore, Key Attestation e passkey pelo Credential Manager.
// Usado pelos módulos de React Native e Flutter. Só entra no build com SDK Android.
plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.maven.publish)
}

android {
    namespace = "dev.possessio.android.bridge"
    compileSdk = 37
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
    compilerOptions {
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
    }
    coreLibrariesVersion = "2.2.0"
}

dependencies {
    api(project(":possessio-android"))
    api(project(":possessio-bridge"))
    implementation(libs.androidx.credentials)
    implementation(libs.androidx.credentials.play.services)
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(libs.androidx.test.runner)
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-android-bridge")
    pom { description.set("Possessio bridge for Android: Keystore keys, Key Attestation and passkeys for React Native and Flutter.") }
}
