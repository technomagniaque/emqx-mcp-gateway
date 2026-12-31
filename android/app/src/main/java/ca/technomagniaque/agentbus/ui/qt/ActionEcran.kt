package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.bus.CanonicalJson
import java.math.BigInteger

/**
 * Demandes que l'écran Qt peut faire, et aucune autre. Tout ce qui signe un ordre ou efface la zone
 * reste dans l'interface native et n'a donc pas d'action ici.
 */
sealed class ActionEcran {
    data object ScannerQr : ActionEcran()
    data class VerifierLien(val lien: String) : ActionEcran() {
        override fun toString() = "VerifierLien(masqué)"
    }
    data class VerifierCode(val adresse: String, val code: String) : ActionEcran() {
        override fun toString() = "VerifierCode(masqué)"
    }
    data class Rejoindre(val numero: Int) : ActionEcran()
    data class EnvoyerMessage(val destinataire: String, val texte: String, val numero: Int) : ActionEcran()
    data object OuvrirCleOrdres : ActionEcran()
    data object OuvrirAncienneInterface : ActionEcran()

    companion object {
        const val VERSION = 1
        const val MAX_LIEN = 2048
        const val MAX_ADRESSE = 300
        const val MAX_CODE = 64
        const val MAX_DESTINATAIRE = 400
        const val MAX_TEXTE = 16_000
        const val MAX_JSON_OCTETS = 128 * 1024

        private val CHAMPS = mapOf(
            "scanner_qr" to emptySet(),
            "verifier_lien" to setOf("lien"),
            "verifier_code" to setOf("adresse", "code"),
            "rejoindre" to setOf("numero"),
            "envoyer_message" to setOf("destinataire", "texte", "numero"),
            "ouvrir_cle_ordres" to emptySet(),
            "ouvrir_ancienne_interface" to emptySet(),
        )

        /** `null` pour toute demande inconnue, incomplète, trop longue ou portant un champ en trop. */
        fun lire(json: String?): ActionEcran? {
            if (json == null || json.length > MAX_JSON_OCTETS) return null
            val o = runCatching { CanonicalJson.parseStrictObject(json, MAX_JSON_OCTETS, 2) }.getOrNull() ?: return null
            if (o["v"] != BigInteger.valueOf(VERSION.toLong())) return null
            val nom = o["action"] as? String ?: return null
            val champs = CHAMPS[nom] ?: return null
            if (o.keys != champs + setOf("v", "action")) return null
            return when (nom) {
                "scanner_qr" -> ScannerQr
                "verifier_lien" -> VerifierLien(o.texte("lien", MAX_LIEN)?.trim() ?: return null)
                "verifier_code" -> VerifierCode(
                    o.texte("adresse", MAX_ADRESSE)?.trim() ?: return null,
                    o.texte("code", MAX_CODE)?.trim() ?: return null,
                )
                "rejoindre" -> Rejoindre(o.numero() ?: return null)
                "envoyer_message" -> EnvoyerMessage(
                    o.texte("destinataire", MAX_DESTINATAIRE) ?: return null,
                    o.texte("texte", MAX_TEXTE) ?: return null,
                    o.numero() ?: return null,
                )
                "ouvrir_cle_ordres" -> OuvrirCleOrdres
                "ouvrir_ancienne_interface" -> OuvrirAncienneInterface
                else -> null
            }
        }

        private fun Map<String, Any?>.texte(cle: String, max: Int): String? =
            (this[cle] as? String)?.takeIf { it.length <= max && it.isNotBlank() }

        private fun Map<String, Any?>.numero(): Int? =
            (this["numero"] as? BigInteger)?.takeIf { it.signum() >= 0 && it.bitLength() < 32 }?.toInt()
    }
}

/** Ce que l'utilisateur avait commencé, rendu après une rotation ou un arrêt. Jamais un code d'invitation. */
data class Brouillon(val page: String = "", val conversation: String = "", val texte: String = "") {
    fun toJson(): String = CanonicalJson.compact(
        linkedMapOf("v" to 1, "page" to page, "conversation" to conversation, "texte" to texte),
    )

    companion object {
        private val PAGES = setOf("", "rejoindre", "accueil", "messages", "reglages")

        fun lire(json: String?): Brouillon {
            if (json == null || json.length > ActionEcran.MAX_JSON_OCTETS) return Brouillon()
            val o = runCatching { CanonicalJson.parseStrictObject(json, ActionEcran.MAX_JSON_OCTETS, 2) }.getOrNull()
                ?: return Brouillon()
            if (o.keys != setOf("v", "page", "conversation", "texte") || o["v"] != BigInteger.ONE) return Brouillon()
            val page = o["page"] as? String ?: return Brouillon()
            val conversation = o["conversation"] as? String ?: return Brouillon()
            val texte = o["texte"] as? String ?: return Brouillon()
            if (page !in PAGES || conversation.length > ActionEcran.MAX_DESTINATAIRE || texte.length > ActionEcran.MAX_TEXTE) {
                return Brouillon()
            }
            return Brouillon(page, conversation, texte)
        }
    }
}
