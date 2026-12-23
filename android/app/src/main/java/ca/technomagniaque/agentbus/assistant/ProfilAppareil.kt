package ca.technomagniaque.agentbus.assistant

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.federation.IdentifiantsZone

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

/** Identité neutre d'un appareil Android fournie par l'inscription dans sa zone (aucun appareil codé en dur). */
data class ProfilAppareil(
    val identiteMachine: String,
    val nomAffiche: String,
    val exigerStrongBox: Boolean = false,
) {
    val aliasTls: String get() = KeyAliases.tlsAlias(identiteMachine)
    val cnOrdres: String get() = KeyAliases.cnOrdres(identiteMachine)

    companion object {
        fun normaliser(identiteMachine: String, nomAffiche: String, exigerStrongBox: Boolean = false): ProfilAppareil {
            val propre = IdentifiantsZone.validerNomMachine(identiteMachine)
            require(nomAffiche.isNotBlank()) { "nom d'appareil vide" }
            return ProfilAppareil(propre, nomAffiche.trim(), exigerStrongBox)
        }
    }
}

/** Capacités détectées dynamiquement à l'exécution (sans liste figée de modèles d'appareils). */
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
            val appFunctionsDispo = if (sdk >= API_APP_FUNCTIONS) {
                try {
                    androidx.appfunctions.AppFunctionManager.getInstance(context)
                    true
                } catch (_: Throwable) {
                    false
                }
            } else {
                false
            }
            return CapacitesAndroid(
                sdkInt = sdk,
                appFunctionsDisponible = appFunctionsDispo,
                etatGeminiNano = if (aicoreInstalle) EtatGeminiNano.NON_VERIFIE else EtatGeminiNano.INDISPONIBLE,
                functionCallingSupporte = false,
                niveauSecuriteCles = niveauCles,
                biometrieForteDisponible = bio,
            )
        }
    }
}
