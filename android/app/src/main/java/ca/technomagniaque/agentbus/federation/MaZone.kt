package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import ca.technomagniaque.agentbus.provisionnement.QrInscription
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** Chemin réseau d'une zone vers une passerelle (WAN sans VPN et/ou VPN). */
enum class CheminLien { WAN_SANS_VPN, VPN }

/** Niveau de criticité annoncé par la zone du propriétaire. */
enum class NiveauCriticite { STANDARD, CRITIQUE, PRODUCTION_CRITIQUE }

/** Type de client prouvé par le certificat de zone (`telephone-<machine>`). */
enum class TypeClientZone { TELEPHONE }

/** Contrôleur de rattachement du téléphone dans sa zone. */
enum class TypeControleur { PRINCIPAL, SOUS_CONTROLEUR }

/** Identifiants de zone, d'organisation et d'appareil : validés par liste blanche stricte. */
object IdentifiantsZone {
    private val SLUG_RE = Regex("^[a-z0-9][a-z0-9._-]{0,63}$")
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")

    fun validerSlug(valeur: String, nomChamp: String): String {
        val v = valeur.trim().lowercase()
        require(SLUG_RE.matches(v)) { "$nomChamp invalide : '$valeur' (attendu [a-z0-9][a-z0-9._-]{0,63})" }
        return v
    }

    fun validerCaSha256(valeur: String): String {
        val v = valeur.trim().lowercase()
        require(HEX64_RE.matches(v)) { "empreinte SHA-256 d'AC invalide : attendu 64 caractères hexadécimaux" }
        return v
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
    val identiteMachine: String,
    val typeClient: TypeClientZone = TypeClientZone.TELEPHONE,
    val groupe: RattachementGroupe,
    val criticite: NiveauCriticite = NiveauCriticite.STANDARD,
    val acces: List<AccesPasserelle>,
    val aliasCleTls: String = "$identiteMachine-tls",
    val aliasCleOrdres: String = "$identiteMachine-ordres",
    val inscritLe: String,
) {
    init {
        IdentifiantsZone.validerSlug(zoneId, "zoneId")
        require(nomZone.isNotBlank()) { "nom de zone vide" }
        IdentifiantsZone.validerSlug(organisationId, "organisationId")
        require(nomOrganisation.isNotBlank()) { "nom d'organisation vide" }
        IdentifiantsZone.validerCaSha256(caSha256)
        IdentifiantsZone.validerSlug(identiteMachine, "identiteMachine")
        require(acces.isNotEmpty()) { "au moins un point d'accès passerelle est requis" }
        require(aliasCleTls.isNotBlank()) { "alias TLS vide" }
        require(aliasCleOrdres.isNotBlank()) { "alias ordres vide" }
        require(inscritLe.isNotBlank()) { "horodatage d'inscription vide" }

        val ca = parseCaPem(caPem)
        require(ca.basicConstraints >= 0) { "le certificat d'AC de la zone n'est pas une AC" }
        require(QrInscription.empreinteCorrespond(ca, caSha256)) {
            "le certificat PEM de l'AC ne correspond pas à son empreinte SHA-256"
        }
    }

    fun caCertificate(): X509Certificate = parseCaPem(caPem)

    fun accesOrdonnes(): List<AccesPasserelle> = acces.sortedBy { it.priorite }

    fun passerellePrincipale(): AccesPasserelle = accesOrdonnes().first()

    fun adresseBus(instance: String): Address =
        Address(BusProtocol.KIND, identiteMachine, Addressing.sanitizeSegment(instance))

    fun clientIdMqtt(instance: String): String =
        "$identiteMachine-${Addressing.sanitizeSegment(instance)}"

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
            "type_client" to typeClient.name,
            "groupe" to groupe.toMap(),
            "criticite" to criticite.name,
            "acces" to acces.map { it.toMap() },
            "alias_cle_tls" to aliasCleTls,
            "alias_cle_ordres" to aliasCleOrdres,
            "inscrit_le" to inscritLe,
        )
    )

    companion object {
        const val VERSION = 1
        const val MAX_JSON_BYTES = 64 * 1024

        private fun parseCaPem(pem: String): X509Certificate {
            val count = Regex("-----BEGIN CERTIFICATE-----").findAll(pem).count()
            require(count == 1) { "un seul certificat d'AC PEM attendu, trouvé : $count" }
            return CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(pem.toByteArray(Charsets.US_ASCII))) as X509Certificate
        }

        fun parse(rawJson: String): MaZone {
            require(rawJson.toByteArray(Charsets.UTF_8).size <= MAX_JSON_BYTES) {
                "configuration de zone trop volumineuse (> $MAX_JSON_BYTES octets)"
            }
            val obj = CanonicalJson.parse(rawJson) as? Map<*, *>
                ?: throw IllegalArgumentException("la configuration de zone doit être un objet JSON")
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
                    priorite = (m["priorite"] as? BigInteger)?.intValueExact() ?: 1,
                )
            }

            val identite = reqStr(obj, "identite_machine")
            return MaZone(
                zoneId = reqStr(obj, "zone_id"),
                nomZone = reqStr(obj, "nom_zone"),
                organisationId = reqStr(obj, "organisation_id"),
                nomOrganisation = reqStr(obj, "nom_organisation"),
                caPem = (obj["ca_pem"] as? String)?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("champ 'ca_pem' manquant ou vide"),
                caSha256 = reqStr(obj, "ca_sha256"),
                identiteMachine = identite,
                typeClient = (obj["type_client"] as? String)?.let { TypeClientZone.valueOf(it) } ?: TypeClientZone.TELEPHONE,
                groupe = groupe,
                criticite = (obj["criticite"] as? String)?.let { NiveauCriticite.valueOf(it) } ?: NiveauCriticite.STANDARD,
                acces = acces,
                aliasCleTls = (obj["alias_cle_tls"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: "$identite-tls",
                aliasCleOrdres = (obj["alias_cle_ordres"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: "$identite-ordres",
                inscritLe = reqStr(obj, "inscrit_le"),
            )
        }

        private fun reqStr(m: Map<*, *>, key: String): String =
            (m[key] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw IllegalArgumentException("champ '$key' manquant ou vide")
    }
}
