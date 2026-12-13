// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "possessio"

include(
    ":possessio-core",
    ":possessio-okhttp",
    ":possessio-server",
    ":possessio-context",
    ":possessio-keycloak",
    ":possessio-passkey",
    ":possessio-passkey-server",
    ":possessio-updater",
    ":possessio-cli",
    ":possessio-guard",
    ":possessio-bridge",
)
project(":possessio-core").projectDir = file("kotlin/core")
project(":possessio-okhttp").projectDir = file("kotlin/okhttp")
project(":possessio-server").projectDir = file("java/server")
project(":possessio-context").projectDir = file("java/context")
project(":possessio-keycloak").projectDir = file("java/keycloak")
project(":possessio-passkey").projectDir = file("kotlin/passkey")
project(":possessio-passkey-server").projectDir = file("java/passkey")
project(":possessio-updater").projectDir = file("java/updater")
project(":possessio-cli").projectDir = file("java/cli")
project(":possessio-guard").projectDir = file("java/guard")
project(":possessio-bridge").projectDir = file("kotlin/bridge")

// O módulo Android só entra quando há SDK (ANDROID_HOME ou local.properties),
// para que core, okhttp e server compilem e testem em qualquer JDK 17.
val hasAndroidSdk = System.getenv("ANDROID_HOME") != null || file("local.properties").exists()
if (hasAndroidSdk) {
    include(":possessio-android")
    project(":possessio-android").projectDir = file("kotlin/android")
    include(":possessio-android-bridge")
    project(":possessio-android-bridge").projectDir = file("kotlin/android-bridge")
}

