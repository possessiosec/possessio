// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Extensões do Keycloak 26.x (S-0004): certificado só por asserção assinada da borda, vínculo do aparelho
// no /token com escopo de matrícula, eventos de revogação nos dois sentidos. Um JAR para providers/.
plugins {
    `java-library`
    alias(libs.plugins.maven.publish)
}

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(17)) }
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-Xlint:all,-processing,-serial", "-Werror"))
    options.encoding = "UTF-8"
}

dependencies {
    // Única dependência de runtime além do próprio Keycloak (BK-I50); vai junto no JAR de providers.
    implementation(project(":possessio-server"))
    // Só as APIs usadas, sem transitivas: o Keycloak fornece tudo em runtime e o build não puxa o servidor inteiro.
    compileOnly(libs.keycloak.services) { isTransitive = false }
    compileOnly(libs.keycloak.server.spi) { isTransitive = false }
    compileOnly(libs.keycloak.server.spi.private) { isTransitive = false }
    compileOnly(libs.keycloak.core) { isTransitive = false }
    compileOnly(libs.keycloak.common) { isTransitive = false }
    compileOnly(libs.jakarta.ws.rs) { isTransitive = false }
    compileOnly(libs.jboss.logging) { isTransitive = false }
    compileOnly(libs.jackson.annotations) { isTransitive = false }
    compileOnly(libs.jackson.databind) { isTransitive = false }

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
}

// JAR para providers/: as classes deste módulo mais as do possessio-server (sem dependências próprias).
tasks.register<Jar>("providerJar") {
    group = "build"
    description = "JAR para a pasta providers/ do Keycloak, com o possessio-server embutido."
    archiveClassifier.set("provider")
    from(sourceSets.main.get().output)
    from(project(":possessio-server").sourceSets.main.get().output)
    dependsOn(tasks.classes, ":possessio-server:classes")
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) signAllPublications()
    coordinates(artifactId = "possessio-keycloak")
    pom { description.set("Possessio extensions for Keycloak 26: certificate from a signed edge assertion, device binding at /token, revocation events.") }
}
