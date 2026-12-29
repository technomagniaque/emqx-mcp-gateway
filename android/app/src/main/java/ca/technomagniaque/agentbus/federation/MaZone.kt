package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import ca.technomagniaque.agentbus.provisionnement.InvitationCrypto
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.URI
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** Chemin réseau d'une zone vers une passerelle (WAN sans VPN et/ou VPN). */
enum class CheminLien { WAN_SANS_VPN, VPN }

/** Niveau de criticité annoncé par la zone du propriétaire. */
enum class NiveauCriticite {
    STANDARD,
    CRITIQUE,
    PRODUCTION_CRITIQUE;

    companion object {
        fun depuisProtocole(brut: String): NiveauCriticite = when (brut.trim().lowercase()) {
            "standard" -> STANDARD
            "critique" -> CRITIQUE
            "production_critique" -> PRODUCTION_CRITIQUE
            else -> throw IllegalArgumentException("criticité inconnue : '$brut'")
        }
    }
}

/** Type de client prouvé par le certificat de zone (`telephone-<machine>`). */
enum class TypeClientZone { TELEPHONE }

/** Contrôleur de rattachement du téléphone dans sa zone. */
enum class TypeControleur { PRINCIPAL, SOUS_CONTROLEUR }

/** Identifiants de zone, d'organisation, de machine (`.r2`…`.r9999`) et d'URL HTTPS stricte. */
object IdentifiantsZone {
    private val IDENTIFIANT_RE = Regex("^[a-z0-9](?:[a-z0-9._-]*[a-z0-9_])?$")
    private val NUMERO_RE = Regex("^(.*)\\.r([0-9]+)$")
    private val HOTE_SERVEUR_RE = Regex("^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)*[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$|^\\[[0-9a-f:.]+]$")
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")
    const val MAX_ID = 48
    const val MAX_MACHINE = 64
    const val NUMERO_MAX = 9999

    fun validerSlug(valeur: String, nomChamp: String): String {
        val v = valeur.trim().lowercase()
        require(v.length in 1..MAX_ID && IDENTIFIANT_RE.matches(v)) {
            "$nomChamp invalide : '$valeur' (attendu 1..$MAX_ID caractères [a-z0-9._-])"
        }
        return v
    }

    /**
     * Sépare le nom de base et le numéro de remplaçant (`mobile-g.r2` -> `"mobile-g" to 2`).
     * Refuse toute autre fin en `.r<chiffres>` (`.r0`, `.r1`, `.r02`, `.r10000`, `.r2.r3`, etc.).
     */
    fun separerNumero(machine: String): Pair<String, Int> {
        val m = machine.trim().lowercase()
        require(m.length in 1..MAX_MACHINE && IDENTIFIANT_RE.matches(m)) {
            "nom de machine invalide : '$machine'"
        }
        require(("telephone-$m-ordres").length <= MAX_MACHINE) {
            "nom de machine trop long pour le CN X.509 : '$machine'"
        }
        val match = NUMERO_RE.matchEntire(m) ?: run {
            require(m.length <= MAX_ID) { "nom de machine de base trop long (> $MAX_ID) : '$machine'" }
            return m to 1
        }
        val (origine, chiffres) = match.destructured
        require(
            origine.length in 1..MAX_ID &&
                IDENTIFIANT_RE.matches(origine) &&
                chiffres.length <= 4 &&
                !chiffres.startsWith('0') &&
                NUMERO_RE.matchEntire(origine) == null
        ) {
            "fin de nom réservée aux remplaçants, et mal écrite : '$machine'"
        }
        val num = chiffres.toInt()
        require(num in 2..NUMERO_MAX) {
            "numéro de remplaçant invalide (2..$NUMERO_MAX attendu) : '$machine'"
        }
        return origine to num
    }

    fun validerNomMachine(valeur: String): String =
        valeur.trim().lowercase().also { separerNumero(it) }

    fun validerCaSha256(valeur: String): String {
        val v = valeur.trim().lowercase()
        require(HEX64_RE.matches(v)) { "empreinte SHA-256 d'AC invalide : attendu 64 caractères hexadécimaux" }
        return v
    }

    /** Valide une adresse HTTPS stricte `https://<hote>[:port]` sans chemin, identifiant, ni paramètre. */
    fun validerServeurHttps(valeur: String, nomChamp: String = "s"): String {
        require(valeur.length <= 300 && valeur.startsWith("https://")) {
            "$nomChamp : adresse https://hôte[:port] attendue"
        }
        val sansSchema = valeur.removePrefix("https://")
        require(sansSchema.isNotEmpty() && !sansSchema.contains('@') && !sansSchema.contains('/') &&
            !sansSchema.contains('?') && !sansSchema.contains('#') && sansSchema.none { it.isWhitespace() }) {
            "$nomChamp : adresse https://hôte[:port] sans chemin ni identifiant attendue"
        }
        val uri = try {
            URI(valeur)
        } catch (e: Exception) {
            throw IllegalArgumentException("$nomChamp : adresse illisible", e)
        }
        val hote: String
        val port: Int?
        if (sansSchema.startsWith("[")) {
            val finCrochet = sansSchema.indexOf(']')
            require(finCrochet > 1) { "$nomChamp : adresse IPv6 invalide" }
            hote = sansSchema.substring(0, finCrochet + 1)
            val reste = sansSchema.substring(finCrochet + 1)
            port = if (reste.isEmpty()) null else {
                require(reste.startsWith(':')) { "$nomChamp : port invalide" }
                val pStr = reste.substring(1)
                val p = pStr.toIntOrNull() ?: throw IllegalArgumentException("$nomChamp : port invalide")
                require(p in 1..65535 && p.toString() == pStr) { "$nomChamp : port hors bornes (1..65535)" }
                p
            }
        } else {
            val colon = sansSchema.indexOf(':')
            if (colon < 0) {
                hote = sansSchema
                port = null
            } else {
                hote = sansSchema.substring(0, colon)
                val pStr = sansSchema.substring(colon + 1)
                val p = pStr.toIntOrNull() ?: throw IllegalArgumentException("$nomChamp : port invalide")
                require(p in 1..65535 && p.toString() == pStr) { "$nomChamp : port hors bornes (1..65535)" }
                port = p
            }
        }
        require(HOTE_SERVEUR_RE.matches(hote)) { "$nomChamp : nom d'hôte invalide : '$hote'" }
        require(uri.scheme == "https" && (port == null || uri.port == port)) {
            "$nomChamp : adresse HTTPS mal formée"
        }
        return valeur
    }
}

/** Point d'accès mTLS d'une passerelle de la zone, ordonné par [priorite]. */
data class AccesPasserelle(
    val host: String,
    val port: Int,
    val chemin: CheminLien = CheminLien.WAN_SANS_VPN,
    val priorite: Int = 1,
) {
    init {
        EndpointSelector.normalizeHost(host)
        require(port in 1..65535) { "port hors bornes (1..65535) : $port" }
        require(priorite >= 1) { "priorité de passerelle invalide : $priorite" }
    }

    val endpoint: Endpoint get() = EndpointSelector.uniqueEndpoint(host, port)

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "host" to EndpointSelector.normalizeHost(host),
        "port" to port,
        "chemin" to chemin.name,
        "priorite" to priorite,
    )
}

/**
 * Groupe d'appartenance du téléphone dans la zone (fixé par l'inscription/certificat) :
 * le téléphone ne peut adresser d'ordre qu'à **son** contrôleur ([controleurAdresse]).
 * Les droits inter-zones sont gérés exclusivement par les passerelles.
 */
data class RattachementGroupe(
    val groupeId: String,
    val typeControleur: TypeControleur,
    val controleurAdresse: String,
) {
    init {
        IdentifiantsZone.validerSlug(groupeId, "groupeId")
        val addr = Addressing.parseAddress(controleurAdresse)
        require(addr.kind != Addressing.WILDCARD && addr.host != Addressing.WILDCARD) {
            "adresse du contrôleur trop large : '$controleurAdresse'"
        }
    }

    fun adresseControleurNormalisee(): Address = Addressing.parseAddress(controleurAdresse)

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "groupe_id" to groupeId,
        "type_controleur" to typeControleur.name,
        "controleur_adresse" to controleurAdresse,
    )
}

/**
 * Modèle unique « ma zone » (lots 4c / 4b — A5, A6, A17) :
 * un téléphone est lié à **une seule** zone (celle de son propriétaire), obtenue à l'inscription.
 * Aucune règle ni tableau de droits locaux n'est conservé dans l'application.
 */
data class MaZone(
    val zoneId: String,
    val nomZone: String,
    val organisationId: String,
    val nomOrganisation: String,
    val caPem: String,
    val caSha256: String,
    /** Nom de machine seul (`<id>`, ex. `mobile-a1` ou `mobile-g.r2`), distinct du CN X.509 (A24). */
    val identiteMachine: String,
    /** CN du certificat TLS (`telephone-<id>`), conservé séparément du nom de machine (A24). */
    val cnCertificat: String = KeyAliases.cnTls(identiteMachine),
    /** Adresse HTTPS du service d'inscription pour le renouvellement mTLS silencieux. */
    val serveurInscriptionUrl: String,
    val typeClient: TypeClientZone = TypeClientZone.TELEPHONE,
    val groupe: RattachementGroupe,
    val criticite: NiveauCriticite,
    val acces: List<AccesPasserelle>,
    val aliasCleTls: String = KeyAliases.tlsAlias(identiteMachine),
    val aliasCleOrdres: String = KeyAliases.ordresAlias(identiteMachine),
    val inscritLe: String,
    /** Texte JSON exact de la confiance scellée remise avec l'invitation (§ 7). */
    val confianceJson: String,
    /** Adresse du sous-contrôleur du groupe, ou `null` pour le groupe `principal`. */
    val controleurGroupe: String? = null,
) {
    init {
        IdentifiantsZone.validerSlug(zoneId, "zoneId")
        require(nomZone.isNotBlank()) { "nom de zone vide" }
        IdentifiantsZone.validerSlug(organisationId, "organisationId")
        require(nomOrganisation.isNotBlank()) { "nom d'organisation vide" }
        IdentifiantsZone.validerCaSha256(caSha256)
        val machineNorm = IdentifiantsZone.validerNomMachine(identiteMachine)
        require(identiteMachine == machineNorm) { "identiteMachine non normalisée : '$identiteMachine'" }
        require(cnCertificat == KeyAliases.cnTls(machineNorm)) {
            "CN TLS invalide '$cnCertificat' pour la machine '$machineNorm' (attendu '${KeyAliases.cnTls(machineNorm)}')"
        }
        IdentifiantsZone.validerServeurHttps(serveurInscriptionUrl, "serveurInscriptionUrl")
        require(acces.isNotEmpty()) { "au moins un point d'accès passerelle est requis" }
        require(aliasCleTls.isNotBlank()) { "alias TLS vide" }
        require(aliasCleOrdres.isNotBlank()) { "alias ordres vide" }
        require(inscritLe.isNotBlank()) { "horodatage d'inscription vide" }

        val ca = parseCaPem(caPem)
        CertificateChainValidator.controlerAc(ca)
        require(CertificateChainValidator.empreinteCorrespond(ca, caSha256)) {
            "le certificat PEM de l'AC ne correspond pas à son empreinte SHA-256"
        }

        // Vérifie la cohérence de la confiance scellée avec la zone et l'AC des appareils.
        val (conf, nomZoneConf) = ConfianceAppareil.lire(confianceJson)
        require(nomZoneConf == zoneId) { "zone de confiance '$nomZoneConf' ≠ '$zoneId'" }
        conf.exigerGestion(organisationId, zoneId)
        val zConf = conf.zone(zoneId)
        require(zConf.criticite == criticite.name.lowercase()) {
            "criticité de confiance '${zConf.criticite}' ≠ '${criticite.name.lowercase()}'"
        }
        val ctrlConf = zConf.controleurs[organisationId]?.toString()
        val ctrlAttendu = if (controleurGroupe == null) ctrlConf else {
            InvitationCrypto.controleurGroupe(controleurGroupe)
        }
        val adrCourante = groupe.adresseControleurNormalisee()
        val adrAttendue = ctrlAttendu?.let { runCatching { Addressing.parseAddress(it) }.getOrNull() }
        val ctrlCorrespond = groupe.controleurAdresse == ctrlAttendu || (
            adrAttendue != null &&
                adrCourante.kind == adrAttendue.kind &&
                runCatching {
                    IdentifiantsZone.separerNumero(adrCourante.host).first ==
                        IdentifiantsZone.separerNumero(adrAttendue.host).first
                }.getOrDefault(false)
            )
        require(ctrlCorrespond) {
            "contrôleur de confiance '$ctrlAttendu' ≠ '${groupe.controleurAdresse}'"
        }
        require(conf.ancreDesAppareils(organisationId, caSha256.lowercase()) == true) {
            "ca_pem doit être épinglé dans ac_appareils_pem (jamais dans ac_pem)"
        }
    }

    fun confianceLocale(): ConfianceLocale = ConfianceAppareil.lire(confianceJson).first

    fun caCertificate(): X509Certificate = parseCaPem(caPem)

    /** Toutes les autorités d'appareils non révoquées déclarées par la confiance de la zone (A62). */
    fun autoritesAppareils(confiance: ConfianceLocale? = null): List<X509Certificate> {
        val conf = confiance ?: runCatching { if (confianceJson.isNotBlank()) confianceLocale() else null }.getOrNull()
        val org = conf?.organisations?.get(organisationId)
        val nonRevoquees = if (org != null && !org.revoquee) {
            org.ancresAppareils.filter { ac ->
                CertificateChainValidator.sha256Certificat(ac) !in conf.certificatsRevoques
            }
        } else {
            emptyList()
        }
        return nonRevoquees.ifEmpty { listOf(caCertificate()) }
    }

    fun accesOrdonnes(): List<AccesPasserelle> = acces.sortedBy { it.priorite }

    /** Retourne une copie avec l'adresse du contrôleur mise à jour vers un remplaçant validé (A63). */
    fun avecControleurAdresse(nouvelleAdresse: String): MaZone =
        copy(groupe = groupe.copy(controleurAdresse = nouvelleAdresse))

    fun passerellePrincipale(): AccesPasserelle = accesOrdonnes().first()

    fun adresseBus(instance: String): Address =
        Address(BusProtocol.KIND, identiteMachine, Addressing.sanitizeSegment(instance))

    fun clientIdMqtt(instance: String): String =
        "$cnCertificat-${Addressing.sanitizeSegment(instance)}"

    fun toJson(): String = CanonicalJson.compact(
        linkedMapOf(
            "v" to VERSION,
            "zone_id" to zoneId,
            "nom_zone" to nomZone,
            "organisation_id" to organisationId,
            "nom_organisation" to nomOrganisation,
            "ca_pem" to caPem,
            "ca_sha256" to caSha256.lowercase(),
            "identite_machine" to identiteMachine,
            "cn_certificat" to cnCertificat,
            "serveur_inscription" to serveurInscriptionUrl,
            "type_client" to typeClient.name,
            "groupe" to groupe.toMap(),
            "criticite" to criticite.name,
            "acces" to acces.map { it.toMap() },
            "alias_cle_tls" to aliasCleTls,
            "alias_cle_ordres" to aliasCleOrdres,
            "inscrit_le" to inscritLe,
            "confiance_json" to confianceJson,
            "controleur_groupe" to controleurGroupe,
        )
    )

    companion object {
        const val VERSION = 1
        const val MAX_JSON_BYTES = 128 * 1024

        private fun parseCaPem(pem: String): X509Certificate {
            val count = Regex("-----BEGIN CERTIFICATE-----").findAll(pem).count()
            require(count == 1) { "un seul certificat d'AC PEM attendu, trouvé : $count" }
            return CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(pem.toByteArray(Charsets.US_ASCII))) as X509Certificate
        }

        fun parse(rawJson: String): MaZone {
            val obj = CanonicalJson.parseStrictObject(rawJson, MAX_JSON_BYTES)
            val version = (obj["v"] as? BigInteger)?.intValueExact()
                ?: throw IllegalArgumentException("champ 'v' entier attendu")
            require(version == VERSION) { "version de zone non supportée : $version" }

            val groupeMap = obj["groupe"] as? Map<*, *>
                ?: throw IllegalArgumentException("bloc 'groupe' attendu")
            val groupe = RattachementGroupe(
                groupeId = reqStr(groupeMap, "groupe_id"),
                typeControleur = TypeControleur.valueOf(reqStr(groupeMap, "type_controleur")),
                controleurAdresse = reqStr(groupeMap, "controleur_adresse"),
            )

            val accesRaw = obj["acces"] as? List<*>
                ?: throw IllegalArgumentException("liste 'acces' attendue")
            val acces = accesRaw.map { item ->
                val m = item as? Map<*, *> ?: throw IllegalArgumentException("entrée 'acces' invalide")
                AccesPasserelle(
                    host = reqStr(m, "host"),
                    port = (m["port"] as? BigInteger)?.intValueExact()
                        ?: throw IllegalArgumentException("champ 'port' entier attendu"),
                    chemin = CheminLien.valueOf(reqStr(m, "chemin")),
                    priorite = (m["priorite"] as? BigInteger)?.intValueExact()
                        ?: throw IllegalArgumentException("champ 'priorite' entier attendu"),
                )
            }

            val identite = reqStr(obj, "identite_machine")
            val cnCert = reqStr(obj, "cn_certificat")
            val serveurUrl = reqStr(obj, "serveur_inscription")
            return MaZone(
                zoneId = reqStr(obj, "zone_id"),
                nomZone = reqStr(obj, "nom_zone"),
                organisationId = reqStr(obj, "organisation_id"),
                nomOrganisation = reqStr(obj, "nom_organisation"),
                caPem = (obj["ca_pem"] as? String)?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("champ 'ca_pem' manquant ou vide"),
                caSha256 = reqStr(obj, "ca_sha256"),
                identiteMachine = identite,
                cnCertificat = cnCert,
                serveurInscriptionUrl = serveurUrl,
                typeClient = TypeClientZone.valueOf(reqStr(obj, "type_client")),
                groupe = groupe,
                criticite = NiveauCriticite.valueOf(reqStr(obj, "criticite")),
                acces = acces,
                aliasCleTls = reqStr(obj, "alias_cle_tls"),
                aliasCleOrdres = reqStr(obj, "alias_cle_ordres"),
                inscritLe = reqStr(obj, "inscrit_le"),
                confianceJson = (obj["confiance_json"] as? String)?.takeIf { it.isNotEmpty() }
                    ?: throw IllegalArgumentException("champ 'confiance_json' manquant ou vide"),
                controleurGroupe = obj["controleur_groupe"] as? String,
            )
        }

        private fun reqStr(m: Map<*, *>, key: String): String =
            (m[key] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw IllegalArgumentException("champ '$key' manquant ou vide")
    }
}
