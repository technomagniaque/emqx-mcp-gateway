import ca.technomagniaque.agentbus.verification.ControleProduitNeutre

plugins {
    id("com.android.application")
    id("com.google.devtools.ksp")
}

android {
    namespace = "ca.technomagniaque.agentbus"
    compileSdk = 37

    defaultConfig {
        applicationId = "ca.technomagniaque.agentbus"
        minSdk = 35
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    fun readPasswordFile(path: String?): String? {
        if (path.isNullOrBlank()) return null
        val f = file(path)
        require(f.isFile) { "fichier de mot de passe de signature introuvable : $path" }
        val value = f.readText(Charsets.UTF_8).trimEnd('\r', '\n')
        require(value.isNotEmpty() && !value.contains('\n') && !value.contains('\r')) {
            "fichier de mot de passe de signature invalide : $path"
        }
        return value
    }

    val signingStoreFile = System.getenv("AGENTBUS_SIGNING_STORE_FILE")
    val signingStorePassword = readPasswordFile(System.getenv("AGENTBUS_SIGNING_STORE_PASSWORD_FILE"))
    val signingKeyAlias = System.getenv("AGENTBUS_SIGNING_KEY_ALIAS") ?: "agentbus-debug"
    val signingKeyPassword = readPasswordFile(System.getenv("AGENTBUS_SIGNING_KEY_PASSWORD_FILE")) ?: signingStorePassword

    // Signature de publication Google Play (AAB / upload key), toujours lue depuis des fichiers
    // montés hors Git (clé chiffrée GPG dans pve/cles/android/, jamais de mot de passe en env).
    val releaseStoreFile = System.getenv("AGENTBUS_RELEASE_SIGNING_STORE_FILE")
    val releaseStorePassword = readPasswordFile(System.getenv("AGENTBUS_RELEASE_SIGNING_STORE_PASSWORD_FILE"))
    val releaseKeyAlias = System.getenv("AGENTBUS_RELEASE_SIGNING_KEY_ALIAS") ?: "agentbus-upload"
    val releaseKeyPassword = readPasswordFile(System.getenv("AGENTBUS_RELEASE_SIGNING_KEY_PASSWORD_FILE")) ?: releaseStorePassword

    // Variante « essai » : application à part, installable à côté de l'application publiée. Clé jetable, hors Git.
    val essaiStoreFile = System.getenv("AGENTBUS_ESSAI_SIGNING_STORE_FILE")
    val essaiStorePassword = readPasswordFile(System.getenv("AGENTBUS_ESSAI_SIGNING_STORE_PASSWORD_FILE"))
    val essaiKeyAlias = System.getenv("AGENTBUS_ESSAI_SIGNING_KEY_ALIAS") ?: "agentbus-essai"
    val essaiKeyPassword = readPasswordFile(System.getenv("AGENTBUS_ESSAI_SIGNING_KEY_PASSWORD_FILE")) ?: essaiStorePassword

    // Variante « essaiQt » : preuve Qt Quick for Android installable à côté des autres. Clé jetable, hors Git.
    val essaiQtStoreFile = System.getenv("AGENTBUS_ESSAI_QT_SIGNING_STORE_FILE")
    val essaiQtStorePassword = readPasswordFile(System.getenv("AGENTBUS_ESSAI_QT_SIGNING_STORE_PASSWORD_FILE"))
    val essaiQtKeyAlias = System.getenv("AGENTBUS_ESSAI_QT_SIGNING_KEY_ALIAS") ?: "agentbus-essaiqt"
    val essaiQtKeyPassword = readPasswordFile(System.getenv("AGENTBUS_ESSAI_QT_SIGNING_KEY_PASSWORD_FILE")) ?: essaiQtStorePassword
    val qtAbi = (findProperty("agentbus.qtAbi") as String?)?.takeIf { it == "arm64-v8a" || it == "x86_64" } ?: "arm64-v8a"

    signingConfigs {
        if (!essaiStoreFile.isNullOrBlank() && !essaiStorePassword.isNullOrBlank()) {
            create("essai") {
                storeFile = file(essaiStoreFile)
                storePassword = essaiStorePassword
                keyAlias = essaiKeyAlias
                keyPassword = essaiKeyPassword
                storeType = "PKCS12"
            }
        }
        if (!essaiQtStoreFile.isNullOrBlank() && !essaiQtStorePassword.isNullOrBlank()) {
            create("essaiQt") {
                storeFile = file(essaiQtStoreFile)
                storePassword = essaiQtStorePassword
                keyAlias = essaiQtKeyAlias
                keyPassword = essaiQtKeyPassword
                storeType = "PKCS12"
            }
        }
        if (!signingStoreFile.isNullOrBlank() && !signingStorePassword.isNullOrBlank()) {
            getByName("debug") {
                storeFile = file(signingStoreFile)
                storePassword = signingStorePassword
                keyAlias = signingKeyAlias
                keyPassword = signingKeyPassword
                storeType = "PKCS12"
            }
        }
        if (!releaseStoreFile.isNullOrBlank() && !releaseStorePassword.isNullOrBlank()) {
            create("release") {
                storeFile = file(releaseStoreFile)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                storeType = "PKCS12"
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("debug")
        }
        release {
            isMinifyEnabled = false
            signingConfigs.findByName("release")?.let { signingConfig = it }
        }
        create("essai") {
            initWith(getByName("release"))
            applicationIdSuffix = ".essai"
            versionNameSuffix = "-essai.2"
            signingConfig = signingConfigs.findByName("essai")
            matchingFallbacks += "release"
        }
        create("essaiQt") {
            initWith(getByName("release"))
            applicationIdSuffix = ".essaiqt"
            versionNameSuffix = "-qt.1"
            signingConfig = signingConfigs.findByName("essaiQt")
            matchingFallbacks += "release"
            ndk {
                abiFilters.clear()
                abiFilters += qtAbi
            }
        }
    }

    androidResources {
        noCompress += "rcc"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            // Défense en profondeur : aucun greffon de débogage QML ni greffon Qt superflu dans l'APK (§ 3.4).
            excludes += setOf(
                "**/libplugins_qmltooling_qmldbg_*.so",
                "**/libplugins_imageformats_qgif_*.so",
                "**/libplugins_imageformats_qico_*.so",
                "**/libplugins_imageformats_qjpeg_*.so",
                "**/libplugins_platforms_qoffscreen_*.so",
                "**/libplugins_platforms_qminimal_*.so",
                "**/libplugins_iconengines_qsvgicon_*.so",
            )
        }
        resources {
            excludes += setOf(
                "META-INF/INDEX.LIST",
                "META-INF/io.netty.versions.properties",
                "META-INF/LICENSE*",
                "META-INF/NOTICE*",
                "META-INF/versions/*/OSGI-INF/MANIFEST.MF"
            )
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
        unitTests.isIncludeAndroidResources = true
        unitTests.all { testTask ->
            val robolectricHome = (System.getenv("ANDROID_USER_HOME")?.let { file(it).parentFile?.resolve("robolectric") }
                ?: layout.buildDirectory.dir("robolectric").get().asFile).apply { mkdirs() }
            testTask.systemProperty("user.home", robolectricHome.absolutePath)
        }
    }

    sourceSets {
        getByName("test") {
            kotlin.directories.add("../buildSrc/src/main/kotlin")
        }
    }
}

// Chaque APK d'essai s'installe par-dessus le précédent : numéro à augmenter à chaque livraison.
androidComponents {
    onVariants(selector().withBuildType("essai")) { variante -> variante.outputs.forEach { it.versionCode.set(2) } }
    onVariants(selector().withBuildType("essaiQt")) { variante -> variante.outputs.forEach { it.versionCode.set(2) } }
}

val publicationSigneeRelease = !System.getenv("AGENTBUS_RELEASE_SIGNING_STORE_FILE").isNullOrBlank()
val cheminMotsInterditsEnv: String? = System.getenv(ControleProduitNeutre.ENV_MOTS_INTERDITS_FILE)

fun executerControleNeutre(archive: File, label: String, publicationSignee: Boolean) {
    ControleProduitNeutre.verifierOuAvertir(
        archive = archive,
        label = label,
        cheminFichierMots = cheminMotsInterditsEnv,
        estConstructionPublicationSignee = publicationSignee,
        logAvertissement = { msg -> logger.warn(msg) },
    )
}

val verifierProduitNeutreDebug by tasks.registering {
    doLast {
        executerControleNeutre(
            layout.buildDirectory.file("outputs/apk/debug/app-debug.apk").get().asFile,
            "APK debug",
            publicationSignee = false,
        )
    }
}

val verifierProduitNeutreRelease by tasks.registering {
    doLast {
        executerControleNeutre(
            layout.buildDirectory.file("outputs/bundle/release/app-release.aab").get().asFile,
            "AAB release",
            publicationSignee = publicationSigneeRelease,
        )
    }
}

val verifierProduitNeutreReleaseApk by tasks.registering {
    doLast {
        val signes = layout.buildDirectory.file("outputs/apk/release/app-release.apk").get().asFile
        val nonSigne = layout.buildDirectory.file("outputs/apk/release/app-release-unsigned.apk").get().asFile
        val cible = when {
            signes.isFile -> signes
            nonSigne.isFile -> nonSigne
            else -> throw GradleException("A22 : APK release introuvable (${signes.absolutePath} ou ${nonSigne.absolutePath})")
        }
        executerControleNeutre(cible, "APK release", publicationSignee = publicationSigneeRelease)
    }
}

val verifierProduitNeutreEssaiQt by tasks.registering {
    doLast {
        val signes = layout.buildDirectory.file("outputs/apk/essaiQt/app-essaiQt.apk").get().asFile
        val nonSigne = layout.buildDirectory.file("outputs/apk/essaiQt/app-essaiQt-unsigned.apk").get().asFile
        val cible = when {
            signes.isFile -> signes
            nonSigne.isFile -> nonSigne
            else -> throw GradleException("A22 : APK essaiQt introuvable (${signes.absolutePath} ou ${nonSigne.absolutePath})")
        }
        executerControleNeutre(cible, "APK essaiQt", publicationSignee = false)
    }
}

tasks.matching { it.name == "assembleDebug" }.configureEach {
    finalizedBy(verifierProduitNeutreDebug)
}

tasks.matching { it.name == "bundleRelease" }.configureEach {
    finalizedBy(verifierProduitNeutreRelease)
}

tasks.matching { it.name == "assembleRelease" }.configureEach {
    finalizedBy(verifierProduitNeutreReleaseApk)
}

tasks.matching { it.name == "assembleEssaiQt" }.configureEach {
    finalizedBy(verifierProduitNeutreEssaiQt)
}

tasks.matching { it.name == "testDebugUnitTest" }.configureEach {
    dependsOn("processReleaseMainManifest")
}

dependencies {
    val qtAbiDep = (findProperty("agentbus.qtAbi") as String?)?.takeIf { it == "arm64-v8a" || it == "x86_64" } ?: "arm64-v8a"
    "essaiQtImplementation"(files("../qt-aar/out/agentbus-qt-${qtAbiDep}.aar"))

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.work:work-runtime-ktx:2.10.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.appfunctions:appfunctions:1.0.0")
    ksp("androidx.appfunctions:appfunctions-compiler:1.0.0")
    implementation("io.github.zxing-cpp:android:3.1.1@aar")

    implementation("com.hivemq:hivemq-mqtt-client:1.3.3")
    // Même version que celle exigée par HiveMQ 1.3.3 : SslContext injecté (tls/HiveMqTls.kt).
    implementation("io.netty:netty-handler:4.1.99.Final")

    // TLS 1.3 post-quantique (X25519MLKEM768) vers 8883 : Bouncy Castle JSSE + fournisseur BC,
    // instances privées (jamais enregistrées dans Security : le « BC » réduit d'Android reste intact).
    implementation("org.bouncycastle:bctls-jdk18on:1.87")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcutil-jdk18on:1.87")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.bouncycastle:bcpkix-jdk18on:1.87")
    testImplementation("androidx.work:work-testing:2.10.0")
    testImplementation("androidx.test:core:1.6.1")
    testImplementation("org.robolectric:robolectric:4.14.1")

    // Tests instrumentés debug (androidTest).
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("junit:junit:4.13.2")
}
