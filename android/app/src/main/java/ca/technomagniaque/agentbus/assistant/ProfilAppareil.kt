package ca.technomagniaque.agentbus.assistant

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.BusProtocol

/** État de disponibilité de Gemini Nano (AICore) détecté dynamiquement sur l'appareil Android. */
enum class EtatGeminiNano {
    DISPONIBLE,
    A_TELECHARGER,
    INDISPONIBLE,
    NON_VERIFIE,
}

/** Niveau de sécurité matériel détecté pour les clés cryptographiques. */
enum class NiveauSecuriteMaterielle {
    STRONGBOX,
    TEE_MATERIEL,
    AUCUN,
}

/**
 * Identité configurable d'un appareil Android pour le produit Google Play (tout Android compatible
 * Gemini Intelligence, pas uniquement le Pixel 11 Pro).
 *
 * Par défaut, [defautRetrocompatible] conserve l'identité historique `pixel11pro` et exige StrongBox
 * pour ne casser aucun enrôlement ni affaiblir la sécurité par défaut.
 */
data class ProfilAppareil(
    val hostId: String,
    val nomAffiche: String,
    val exigerStrongBox: Boolean = true,
) {
    val compteBus: String get() = "agent-$hostId"
    val aliasTls: String get() = "agent-$hostId-tls"
    val cnOrdres: String get() = "agent-$hostId-ordres"

    companion object {
        fun defautRetrocompatible(): ProfilAppareil = ProfilAppareil(
            hostId = BusProtocol.HOST,
            nomAffiche = "AgentBus Android (client multi-zones)",
            exigerStrongBox = true,
        )

        fun normaliser(hostId: String, nomAffiche: String, exigerStrongBox: Boolean = true): ProfilAppareil {
            val propre = Addressing.sanitizeSegment(hostId)
            require(nomAffiche.isNotBlank()) { "nom d'appareil vide" }
            return ProfilAppareil(propre, nomAffiche.trim(), exigerStrongBox)
        }
    }
}

/**
 * Capacités détectées dynamiquement à l'exécution (jamais de liste figée de modèles de téléphones,
 * conformément aux recommandations Google ML Kit GenAI / AppFunctions).
 */
data class CapacitesAndroid(
    val sdkInt: Int,
    val appFunctionsDisponible: Boolean,
    val etatGeminiNano: EtatGeminiNano,
    val functionCallingSupporte: Boolean,
    val niveauSecuriteCles: NiveauSecuriteMaterielle,
    val biometrieForteDisponible: Boolean,
) {
    val pretPourAssistantLocal: Boolean
        get() = etatGeminiNano == EtatGeminiNano.DISPONIBLE && functionCallingSupporte

    val pretPourConnectedApps: Boolean
        get() = sdkInt >= API_APP_FUNCTIONS && appFunctionsDisponible

    fun resumeLisible(): String = buildString {
        append("Android API ").append(sdkInt)
        append(" | clés : ").append(niveauSecuriteCles)
        append(" | biométrie forte : ").append(if (biometrieForteDisponible) "oui" else "non")
        append("\nGemini Nano : ").append(etatGeminiNano)
        append(" | appel d'outils : ").append(if (functionCallingSupporte) "oui" else "non")
        append("\nAppFunctions (Android 16+) : ").append(if (pretPourConnectedApps) "plateforme prête" else "non disponible sur cette API")
    }

    companion object {
        const val API_APP_FUNCTIONS = 36

        /** Sondage non intrusif sur l'appareil courant (aucun téléchargement de modèle déclenché). */
        fun detecterSurAppareil(context: Context): CapacitesAndroid {
            val pm = context.packageManager
            val hasStrongBox = pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            val hasTee = pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE)
            val niveauCles = when {
                hasStrongBox -> NiveauSecuriteMaterielle.STRONGBOX
                hasTee -> NiveauSecuriteMaterielle.TEE_MATERIEL
                else -> NiveauSecuriteMaterielle.AUCUN
            }
            val bio = BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
            val aicoreInstalle = try {
                pm.getPackageInfo("com.google.android.aicore", 0)
                true
            } catch (_: Exception) {
                false
            }
            val sdk = Build.VERSION.SDK_INT
            return CapacitesAndroid(
                sdkInt = sdk,
                appFunctionsDisponible = sdk >= API_APP_FUNCTIONS,
                etatGeminiNano = if (aicoreInstalle) EtatGeminiNano.NON_VERIFIE else EtatGeminiNano.INDISPONIBLE,
                functionCallingSupporte = false,
                niveauSecuriteCles = niveauCles,
                biometrieForteDisponible = bio,
            )
        }
    }
}
