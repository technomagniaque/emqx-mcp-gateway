import java.util.zip.ZipFile

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "ca.technomagniaque.agentbus"
    compileSdk = 36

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

    signingConfigs {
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
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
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
    }
}

val motsInterditsProduitNeutre = listOf(
    "hfd092be1bq",
    "mynetname.net",
    "192.168.0.20",
    "homelab_ca",
    "homelab",
    "pixel11pro",
    "pixel 11 pro",
    "agy-cli",
    "apart-lab",
    "etienne",
    "étienne",
    "ordres-etienne",
    "ordre_etienne",
)

fun verifierArchiveProduitNeutre(archive: File, label: String) {
    if (!archive.isFile) {
        throw GradleException("A17 : archive $label introuvable pour vérification : ${archive.absolutePath}")
    }
    val trouves = linkedMapOf<String, MutableSet<String>>()
    ZipFile(archive).use { zip ->
        val entries = zip.entries()
        while (entries.hasMoreElements()) {
            val entry = entries.nextElement()
            val name = entry.name
            if (entry.isDirectory || name.startsWith("META-INF/") || name.startsWith("BUNDLE-METADATA/")) continue
            val bytes = zip.getInputStream(entry).use { it.readBytes() }
            val u8 = String(bytes, Charsets.ISO_8859_1).lowercase()
            val u16 = String(bytes, Charsets.UTF_16LE).lowercase()
            for (token in motsInterditsProduitNeutre) {
                if (token in u8 || token in u16 || token in name.lowercase()) {
                    trouves.getOrPut(name) { linkedSetOf() }.add(token)
                }
            }
        }
    }
    if (trouves.isNotEmpty()) {
        val detail = trouves.entries.joinToString("\n") { (f, toks) -> "  - $f : ${toks.joinToString(", ")}" }
        throw GradleException("A17 : traces du homelab/Pixel interdites détectées dans $label :\n$detail")
    }
}

val verifierProduitNeutreDebug by tasks.registering {
    doLast {
        verifierArchiveProduitNeutre(
            layout.buildDirectory.file("outputs/apk/debug/app-debug.apk").get().asFile,
            "APK debug",
        )
    }
}

val verifierProduitNeutreRelease by tasks.registering {
    doLast {
        verifierArchiveProduitNeutre(
            layout.buildDirectory.file("outputs/bundle/release/app-release.aab").get().asFile,
            "AAB release",
        )
    }
}

tasks.matching { it.name == "assembleDebug" }.configureEach {
    finalizedBy(verifierProduitNeutreDebug)
}

tasks.matching { it.name == "bundleRelease" }.configureEach {
    finalizedBy(verifierProduitNeutreRelease)
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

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

    // Enrôlement et vérifications sur le vrai téléphone, lancés par adb (am instrument).
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("junit:junit:4.13.2")
}
