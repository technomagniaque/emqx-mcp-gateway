package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.IdentifiantsFederation
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import java.math.BigInteger
import java.net.URI
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Base64

/**
 * Invitation tout-en-un pour un provisioning **100 % Google Play, sans `adb`**, pensée pour un
 * utilisateur non technique :
 * - **1 scan avec la caméra système Android** (lien profond `agentbus://join?d=<base64url>` :
 *   aucune permission `CAMERA` nécessaire dans AgentBus) ;
 * - **OU Partager → AgentBus** depuis un SMS/courriel/messagerie (extrait le lien automatiquement
 *   du message reçu) ;
 * - **OU saisie manuelle simple** : adresse du proxy + **code court lisible** (16 à 32 caractères
 *   groupés par 4 sans caractères ambigus `0/O/1/I/L`, ex. `ABCD-EFGH-JKMN-PQRS`) ;
 * - **OU** QR JSON v1 brut (`QrInscription`) pour la rétrocompatibilité.
 *
 * [toString] masque toujours [codeCourt].
 */
data class InvitationProxy(
    val version: Int = VERSION_ACTUELLE,
    val serviceInscriptionUrl: String,
    val proxyHost: String,
    val proxyPort: Int = EndpointSelector.DEFAULT_PORT,
    val cheminLien: CheminLien = CheminLien.WAN_SANS_VPN,
    val caSha256: String,
    val codeCourt: String,
    val expire: Instant,
    val zoneId: String,
    val nomZone: String,
    val organisationId: String,
    val nomOrganisation: String,
    val criticite: NiveauCriticite = NiveauCriticite.STANDARD,
    val coordinateurHost: String? = null,
) {
    init {
        require(version == VERSION_ACTUELLE) { "version d'invitation non supportée : $version" }
        QrInscription.validerServiceUrl(serviceInscriptionUrl)
        EndpointSelector.normalizeHost(proxyHost)
        require(proxyPort in 1..65535) { "port du proxy hors bornes : $proxyPort" }
        IdentifiantsFederation.validerCaSha256(caSha256)
        require(CODE_COMPAT_RE.matches(codeCourt)) { "code d'invitation invalide" }
        IdentifiantsFederation.validerSlug(zoneId, "zoneId")
        require(nomZone.isNotBlank()) { "nom de zone vide" }
        IdentifiantsFederation.validerSlug(organisationId, "organisationId")
        require(nomOrganisation.isNotBlank()) { "nom d'organisation vide" }
        coordinateurHost?.let { IdentifiantsFederation.validerSlug(it, "coordinateurHost") }
    }

    fun estExpiree(now: Instant): Boolean = !now.isBefore(expire)

    /** Convertit vers un [QrInscription] v1 compatible avec [ProvisionnementManager]. */
    fun versQrInscription(): QrInscription = QrInscription(
        version = QrInscription.VERSION_ACTUELLE,
        serviceUrl = serviceInscriptionUrl,
        caSha256 = caSha256.lowercase(),
        code = codeCourt,
        expire = expire,
        zoneId = zoneId,
        organisationId = organisationId,
    )

    /** Génère le lien profond `agentbus://join?d=<base64url>` encodable directement dans un QR code. */
    fun versLienProfond(): String {
        val json = CanonicalJson.compact(
            linkedMapOf<String, Any?>(
                "v" to version,
                "service" to serviceInscriptionUrl,
                "proxy_host" to EndpointSelector.normalizeHost(proxyHost),
                "proxy_port" to proxyPort,
                "chemin" to cheminLien.name,
                "ca_sha256" to caSha256.lowercase(),
                "code" to codeCourt,
                "expire" to expire.toString(),
                "zone" to zoneId,
                "nom_zone" to nomZone,
                "organisation" to organisationId,
                "nom_organisation" to nomOrganisation,
                "criticite" to criticite.name,
                "coordinateur" to coordinateurHost,
            )
        )
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray(Charsets.UTF_8))
        return "$SCHEME://$HOST_JOIN?d=$encoded"
    }

    override fun toString(): String =
        "InvitationProxy(zone=$zoneId, org=$organisationId, proxy=$proxyHost:$proxyPort, ca=${caSha256.take(12)}…, code=***REMOVED***, expire=$expire)"

    companion object {
        const val VERSION_ACTUELLE = 1
        const val SCHEME = "agentbus"
        const val HOST_JOIN = "join"
        const val PORT_INSCRIPTION_DEFAUT = 8443
        const val MAX_ENTREE_BYTES = 4096

        /** Alphabet humain sans caractères ambigus (`0/O/1/I/L` exclus). */
        private const val ALPHABET_HUMAIN = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
        private val CODE_COMPAT_RE = Regex("^[A-Za-z0-9._~-]{16,128}$")
        private val LIEN_DANS_TEXTE_RE = Regex("agentbus://join\\?d=[A-Za-z0-9_-]+")

        /**
         * Normalise un code court tapé par un humain : ignore espaces et tirets, met en majuscules,
         * vérifie l'alphabet sans ambiguïté (16 à 32 caractères utiles) et reformate par blocs de 4.
         */
        fun normaliserCodeCourt(raw: String): String {
            val nettoye = raw.uppercase().filterNot { it == '-' || it.isWhitespace() }
            require(nettoye.length in 16..32) {
                "code court invalide : 16 à 32 caractères attendus (reçu ${nettoye.length})"
            }
            require(nettoye.all { it in ALPHABET_HUMAIN }) {
                "code court invalide : caractères ambigus (0, O, 1, I, L) ou symboles interdits"
            }
            return nettoye.chunked(4).joinToString("-")
        }

        /** Fabrique normalisée qui nettoie automatiquement l'hôte, l'empreinte, le code court et les slugs. */
        fun creer(
            serviceInscriptionUrl: String,
            proxyHost: String,
            caSha256: String,
            codeCourt: String,
            expire: Instant,
            zoneId: String,
            nomZone: String,
            organisationId: String,
            nomOrganisation: String,
            proxyPort: Int = EndpointSelector.DEFAULT_PORT,
            cheminLien: CheminLien = CheminLien.WAN_SANS_VPN,
            criticite: NiveauCriticite = NiveauCriticite.STANDARD,
            coordinateurHost: String? = null,
        ): InvitationProxy = InvitationProxy(
            version = VERSION_ACTUELLE,
            serviceInscriptionUrl = serviceInscriptionUrl.trim(),
            proxyHost = EndpointSelector.normalizeHost(proxyHost),
            proxyPort = proxyPort,
            cheminLien = cheminLien,
            caSha256 = IdentifiantsFederation.validerCaSha256(caSha256),
            codeCourt = normaliserCodeCourt(codeCourt),
            expire = expire,
            zoneId = IdentifiantsFederation.validerSlug(zoneId, "zoneId"),
            nomZone = nomZone.trim(),
            organisationId = IdentifiantsFederation.validerSlug(organisationId, "organisationId"),
            nomOrganisation = nomOrganisation.trim(),
            criticite = criticite,
            coordinateurHost = coordinateurHost?.trim()?.lowercase()?.takeIf { it.isNotEmpty() },
        )

        /** Saisie manuelle simplifiée pour un utilisateur qui n'a pas scanné de QR code. */
        fun depuisSaisieManuelle(
            adresseProxy: String,
            codeCourt: String,
            caSha256: String,
            nomZone: String,
            expire: Instant,
            proxyPort: Int = EndpointSelector.DEFAULT_PORT,
            portInscription: Int = PORT_INSCRIPTION_DEFAUT,
            cheminLien: CheminLien = CheminLien.WAN_SANS_VPN,
        ): InvitationProxy {
            val host = EndpointSelector.normalizeHost(adresseProxy)
            val hostUrl = if (host.contains(':')) "[$host]" else host
            val labelZone = nomZone.trim().ifEmpty { host }
            val slug = slugifier(labelZone)
            return creer(
                serviceInscriptionUrl = "https://$hostUrl:$portInscription",
                proxyHost = host,
                proxyPort = proxyPort,
                cheminLien = cheminLien,
                caSha256 = caSha256,
                codeCourt = codeCourt,
                expire = expire,
                zoneId = slug,
                nomZone = labelZone,
                organisationId = "org-$slug",
                nomOrganisation = labelZone,
            )
        }

        /** Extrait un lien `agentbus://join?d=...` d'un texte partagé (SMS, courriel, messagerie). */
        fun extraireLienDepuisTexte(textePartage: String): String? =
            LIEN_DANS_TEXTE_RE.find(textePartage)?.value

        /**
         * Analyse automatiquement n'importe quelle entrée reçue : lien `agentbus://join?d=...`,
         * message partagé contenant ce lien, ou QR JSON v1. Refuse HTTP clair et taille > 4096 octets.
         */
        fun analyserEntreeUtilisateur(entreeBrute: String): InvitationProxy {
            val brut = entreeBrute.trim()
            require(brut.isNotEmpty()) { "invitation vide" }
            require(brut.toByteArray(Charsets.UTF_8).size <= MAX_ENTREE_BYTES) {
                "invitation trop volumineuse (> $MAX_ENTREE_BYTES octets)"
            }
            val texte = if (brut.startsWith("{") || brut.startsWith("$SCHEME://", ignoreCase = true)) {
                brut
            } else {
                extraireLienDepuisTexte(brut) ?: brut
            }
            if (texte.startsWith("{")) {
                return depuisQrJson(texte)
            }
            val uri = try {
                URI(texte)
            } catch (e: Exception) {
                throw IllegalArgumentException("lien d'invitation illisible : ${e.message}", e)
            }
            require(uri.scheme?.lowercase() == SCHEME) {
                "seuls les liens sécurisés '$SCHEME://' (ou un QR JSON v1) sont acceptés"
            }
            require(uri.host?.lowercase() == HOST_JOIN) { "lien d'invitation non reconnu : hôte '${uri.host}'" }
            val d = extraireParametreQuery(uri.rawQuery.orEmpty(), "d")
                ?: throw IllegalArgumentException("paramètre 'd' absent dans le lien d'invitation")
            val json = try {
                String(Base64.getUrlDecoder().decode(d), Charsets.UTF_8)
            } catch (e: Exception) {
                throw IllegalArgumentException("données d'invitation base64url invalides", e)
            }
            require(json.toByteArray(Charsets.UTF_8).size <= MAX_ENTREE_BYTES) {
                "contenu d'invitation trop volumineux (> $MAX_ENTREE_BYTES octets)"
            }
            return depuisObjetJson(json)
        }

        private fun depuisQrJson(rawJson: String): InvitationProxy {
            val qr = QrInscription.parse(rawJson)
            val uri = URI(qr.serviceUrl)
            val host = EndpointSelector.normalizeHost(uri.host ?: throw IllegalArgumentException("hôte absent"))
            val zone = qr.zoneId ?: slugifier(host)
            val org = qr.organisationId ?: "org-$zone"
            return InvitationProxy(
                version = qr.version,
                serviceInscriptionUrl = qr.serviceUrl,
                proxyHost = host,
                proxyPort = EndpointSelector.DEFAULT_PORT,
                cheminLien = CheminLien.WAN_SANS_VPN,
                caSha256 = qr.caSha256,
                codeCourt = qr.code,
                expire = qr.expire,
                zoneId = zone,
                nomZone = zone,
                organisationId = org,
                nomOrganisation = org,
                criticite = NiveauCriticite.STANDARD,
                coordinateurHost = null,
            )
        }

        private fun depuisObjetJson(rawJson: String): InvitationProxy {
            val obj = CanonicalJson.parse(rawJson) as? Map<*, *>
                ?: throw IllegalArgumentException("le contenu de l'invitation doit être un objet JSON")
            val version = (obj["v"] as? BigInteger)?.intValueExact()
                ?: throw IllegalArgumentException("champ 'v' manquant")
            require(version == VERSION_ACTUELLE) { "version d'invitation non supportée : $version" }
            val service = reqStr(obj, "service")
            val proxyHost = reqStr(obj, "proxy_host")
            val proxyPort = (obj["proxy_port"] as? BigInteger)?.intValueExact() ?: EndpointSelector.DEFAULT_PORT
            val chemin = (obj["chemin"] as? String)?.let { CheminLien.valueOf(it) } ?: CheminLien.WAN_SANS_VPN
            val ca = reqStr(obj, "ca_sha256")
            val code = reqStr(obj, "code")
            val expireRaw = reqStr(obj, "expire")
            val expire = try {
                Instant.parse(expireRaw)
            } catch (e: DateTimeParseException) {
                throw IllegalArgumentException("date d'expiration invalide : '$expireRaw'", e)
            }
            val zone = reqStr(obj, "zone")
            val nomZone = (obj["nom_zone"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: zone
            val org = reqStr(obj, "organisation")
            val nomOrg = (obj["nom_organisation"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: org
            val criticite = (obj["criticite"] as? String)?.let { NiveauCriticite.valueOf(it) } ?: NiveauCriticite.STANDARD
            val coord = (obj["coordinateur"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            return InvitationProxy(
                version = version,
                serviceInscriptionUrl = service,
                proxyHost = EndpointSelector.normalizeHost(proxyHost),
                proxyPort = proxyPort,
                cheminLien = chemin,
                caSha256 = IdentifiantsFederation.validerCaSha256(ca),
                codeCourt = code,
                expire = expire,
                zoneId = IdentifiantsFederation.validerSlug(zone, "zone"),
                nomZone = nomZone,
                organisationId = IdentifiantsFederation.validerSlug(org, "organisation"),
                nomOrganisation = nomOrg,
                criticite = criticite,
                coordinateurHost = coord,
            )
        }

        private fun reqStr(m: Map<*, *>, key: String): String =
            (m[key] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw IllegalArgumentException("champ '$key' manquant dans l'invitation")

        private fun extraireParametreQuery(rawQuery: String, nom: String): String? =
            rawQuery.split('&').mapNotNull { kv ->
                val idx = kv.indexOf('=')
                if (idx <= 0) null else kv.substring(0, idx) to kv.substring(idx + 1)
            }.firstOrNull { it.first == nom }?.second?.takeIf { it.isNotEmpty() }

        private fun slugifier(texte: String): String {
            val s = texte.lowercase().replace(Regex("[^a-z0-9._-]+"), "-").trim('-', '.')
            require(s.isNotEmpty()) { "impossible de déduire un identifiant de zone depuis '$texte'" }
            return s.take(64)
        }
    }
}
