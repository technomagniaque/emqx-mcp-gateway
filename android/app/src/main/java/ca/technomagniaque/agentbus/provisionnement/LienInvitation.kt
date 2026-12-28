package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.federation.IdentifiantsZone
import java.math.BigInteger
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Lien ou saisie manuelle d'invitation du protocole v1 (§ 7, commit `0238261`).
 *
 * - Format de lien accepté **uniquement** : `https://<site>/join#d=<base64url(JSON v2)>`.
 * - `?d=`, `agentbus://`, `http://` et QR v1 sont systématiquement refusés.
 * - `<site>` n'est jamais utilisé pour la connexion : seule l'adresse `s` dans le JSON sert de passerelle.
 * - [toString] masque toujours [code] et [secret].
 */
data class LienInvitation(
    val serveurUrl: String,
    val code: String,
    val empreinteAc: String? = null,
) {
    init {
        IdentifiantsZone.validerServeurHttps(serveurUrl, "s")
        require(CODE_EXACT_RE.matches(code)) { "code d'invitation invalide (16 caractères attendus)" }
        empreinteAc?.let { IdentifiantsZone.validerCaSha256(it) }
    }

    val identifiant: String get() = code.substring(0, 4)
    val secret: String get() = code.substring(4)

    fun deriverCle(): ByteArray = InvitationCrypto.deriverCle(code)

    fun deriverCleTemoin(): ByteArray = InvitationCrypto.deriverCleTemoin(code)

    override fun toString(): String =
        "LienInvitation(serveurUrl=$serveurUrl, id=$identifiant, code=***REMOVED***, a=${empreinteAc?.take(12) ?: "aucune"})"

    companion object {
        const val VERSION = 2
        const val CHEMIN_LIEN = "/join#d="
        const val MAX_LIEN = 2048
        const val ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
        private val CODE_EXACT_RE = Regex("^[$ALPHABET]{16}$")
        private val BASE64URL_SANS_BOURRAGE_RE = Regex("^[A-Za-z0-9_-]+$")
        private val LIEN_HTTPS_DANS_TEXTE_RE = Regex("https://[^\\s]+/join#d=[A-Za-z0-9_-]+")
        private val CLES_AUTORISEES = setOf("v", "s", "c", "a")

        /** Tolère minuscules, espaces et tirets d'une saisie à la main ; refuse tout autre séparateur ou lettre ambiguë. */
        fun normaliserCode(saisie: String): String {
            require(saisie.length <= 64) { "code d'invitation invalide (trop long)" }
            val filtre = buildString {
                for (ch in saisie) {
                    if (ch != ' ' && ch != '-') append(ch.uppercaseChar())
                }
            }
            require(CODE_EXACT_RE.matches(filtre)) {
                "code d'invitation invalide (16 caractères dans $ALPHABET attendus)"
            }
            return filtre
        }

        /** Saisie à la main (§ 7) : adresse de la passerelle + code uniquement. */
        fun depuisSaisieManuelle(adresseServeur: String, codeSaisi: String): LienInvitation {
            val brut = adresseServeur.trim()
            val url = if ("://" in brut) brut else "https://$brut"
            IdentifiantsZone.validerServeurHttps(url, "s")
            val code = normaliserCode(codeSaisi)
            return LienInvitation(serveurUrl = url, code = code, empreinteAc = null)
        }

        /** Analyse un texte entré ou partagé : seul un lien `https://<site>/join#d=…` est admis. */
        fun analyserEntree(entreeBrute: String): LienInvitation {
            val brut = entreeBrute.trim()
            require(brut.isNotEmpty()) { "invitation vide" }
            if (brut.startsWith("https://") && CHEMIN_LIEN in brut) {
                return analyserLien(brut)
            }
            val extrait = LIEN_HTTPS_DANS_TEXTE_RE.find(brut)?.value
                ?: throw IllegalArgumentException("seuls les liens https://<site>/join#d=… sont acceptés")
            return analyserLien(extrait)
        }

        /** Analyse stricte d'un lien `https://<site>/join#d=<base64url>` conforme à `invitation.py:lire_lien`. */
        fun analyserLien(lien: String): LienInvitation {
            require(lien.length <= MAX_LIEN && CHEMIN_LIEN in lien) {
                "ce n'est pas un lien d'invitation https://<site>/join#d=…"
            }
            val idx = lien.indexOf(CHEMIN_LIEN)
            val page = lien.substring(0, idx)
            val charge = lien.substring(idx + CHEMIN_LIEN.length)
            // <site> est validé mais jamais utilisé pour la connexion : seule « s » compte.
            IdentifiantsZone.validerServeurHttps(page, "page")
            require(charge.isNotEmpty() && BASE64URL_SANS_BOURRAGE_RE.matches(charge)) {
                "charge du lien d'invitation invalide (base64url sans '=' attendu)"
            }
            val octets = try {
                Base64.getUrlDecoder().decode(charge)
            } catch (e: Exception) {
                throw IllegalArgumentException("lien d'invitation abîmé", e)
            }
            require(octets.size <= MAX_LIEN) { "contenu du lien trop volumineux" }
            val texteJson = String(octets, Charsets.UTF_8)
            val obj = CanonicalJson.parseStrictObject(texteJson, MAX_LIEN)

            val inconnues = obj.keys - CLES_AUTORISEES
            require(inconnues.isEmpty()) { "champ inconnu dans le lien : ${inconnues.joinToString()}" }

            val vObj = obj["v"]
            val version = (vObj as? BigInteger)?.intValueExact()
                ?: throw IllegalArgumentException("version_inconnue : champ 'v' entier attendu")
            require(version == VERSION) { "version_inconnue : version 2 attendue (reçu $version)" }

            val serveur = obj["s"] as? String
                ?: throw IllegalArgumentException("champ 's' textuel attendu")
            IdentifiantsZone.validerServeurHttps(serveur, "s")

            val code = obj["c"] as? String
                ?: throw IllegalArgumentException("champ 'c' textuel attendu")
            require(CODE_EXACT_RE.matches(code)) { "champ 'c' invalide" }

            val a = if (obj.containsKey("a")) {
                val aStr = obj["a"] as? String
                    ?: throw IllegalArgumentException("champ 'a' doit être une empreinte hexadécimale")
                IdentifiantsZone.validerCaSha256(aStr)
            } else {
                null
            }
            return LienInvitation(serveurUrl = serveur, code = code, empreinteAc = a)
        }
    }
}

/** Dérivation PBKDF2-HMAC-SHA256 et preuves HMAC du protocole § 7 (`agentbus-invitation-v1`, `agentbus-temoin-v1`). */
object InvitationCrypto {
    const val ITERATIONS = 600_000
    const val TAILLE_CLE_OCTETS = 32
    private val PREFIXE_SERVEUR = "agentbus-serveur-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_APPAREIL = "agentbus-appareil-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_TEMOIN = "agentbus-temoin-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_CONFIANCE = "agentbus-confiance-v2\n".toByteArray(Charsets.UTF_8)

    fun deriverCle(code: String): ByteArray = pbkdf2(code, "agentbus-invitation-v1:")

    /** Dérivation de K2 (témoin de l'inscription, contrat § 7). */
    fun deriverCleTemoin(code: String): ByteArray = pbkdf2(code, "agentbus-temoin-v1:")

    fun preuveServeur(cle: ByteArray, corps: String): ByteArray =
        hmac(cle, PREFIXE_SERVEUR + corps.toByteArray(Charsets.UTF_8))

    fun preuveAppareil(cle: ByteArray, corps: String): ByteArray =
        hmac(cle, PREFIXE_APPAREIL + corps.toByteArray(Charsets.UTF_8))

    /** Calcul du témoin HMAC (témoin de l'inscription, contrat § 7). */
    fun temoinInscription(cleTemoin: ByteArray, corps: String): ByteArray =
        hmac(cleTemoin, PREFIXE_TEMOIN + corps.toByteArray(Charsets.UTF_8))

    /**
     * Adresse du sous-contrôleur de l'appareil, ou `null` pour le groupe `principal`
     * (`invitation.py:controleur_groupe`).
     */
    fun controleurGroupe(valeur: Any?, nom: String = "controleur_groupe"): String? {
        if (valeur == null) return null
        val adresse = ca.technomagniaque.agentbus.federation.LectureStricteProtocole.lireAdresseStricte(valeur, nom)
        ca.technomagniaque.agentbus.federation.LectureStricteProtocole.machineOrigine(adresse.machine, nom)
        return valeur as String
    }

    /** Sceau v2 de la confiance remise à l'appareil de [organisation] (`invitation.py:sceau_confiance`). */
    fun sceauConfiance(cleTemoin: ByteArray, organisation: String, chef: String?, confiance: String): ByteArray {
        val orgValide = ca.technomagniaque.agentbus.federation.LectureStricteProtocole.identifiant(organisation, "organisation")
        val chefValide = controleurGroupe(chef) ?: ""
        return hmac(cleTemoin, PREFIXE_CONFIANCE + "$orgValide\n$chefValide\n$confiance".toByteArray(Charsets.UTF_8))
    }

    fun preuveValide(attendue: ByteArray, recue: ByteArray): Boolean =
        attendue.size == TAILLE_CLE_OCTETS &&
            recue.size == TAILLE_CLE_OCTETS &&
            MessageDigest.isEqual(attendue, recue)

    private fun pbkdf2(code: String, prefixeSel: String): ByteArray {
        require(code.length == 16) { "code d'invitation invalide" }
        val identifiant = code.substring(0, 4)
        val secret = code.substring(4)
        val sel = "$prefixeSel$identifiant".toByteArray(Charsets.UTF_8)
        val spec = PBEKeySpec(secret.toCharArray(), sel, ITERATIONS, TAILLE_CLE_OCTETS * 8)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun hmac(cle: ByteArray, donnees: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(cle, "HmacSHA256"))
        return mac.doFinal(donnees)
    }
}
