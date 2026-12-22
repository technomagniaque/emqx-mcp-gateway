package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.federation.ConfigurationFederation
import ca.technomagniaque.agentbus.federation.DecisionTraversee
import ca.technomagniaque.agentbus.federation.PolitiqueFederation
import ca.technomagniaque.agentbus.federation.TraceZone
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant

/**
 * Ordres d'Étienne (phase 3, règle du 2026-12-09) : message du bus signé par la clé StrongBox
 * `agent-pixel11pro-ordres` (biométrie forte à chaque ordre) et adressé **uniquement** au
 * coordinateur (CT 100, hôte `agy-cli`), qui vérifie, journalise puis relaie sous sa propre signature.
 *
 * Le hub Python refuse un message dont `expires_at - sent_at` dépasse la durée de validité
 * (+ 5 s) : la charge et la signature sont donc construites **au même instant**, après la
 * biométrie (jamais avant, sinon le temps passé sur l'empreinte ferait refuser l'ordre).
 */
object EtienneOrder {
    /** Hôte du seul coordinateur (`MQTT_AGENT_BUS_COORDINATEURS` = `agent-agy-cli`). */
    const val COORDINATOR_HOST = "agy-cli"
    const val DEFAULT_TO = "claude@agy-cli"
    const val THREAD = "ordres-etienne"
    const val CERT_CN = "agent-pixel11pro-ordres"

    /** Refuse toute destination autre qu'un agent du coordinateur (jamais `*`, jamais un autre hôte). */
    fun checkDestination(to: String): Address {
        val target = Addressing.parseAddress(to)
        require(target.host == COORDINATOR_HOST) {
            "un ordre signé ne s'adresse qu'au coordinateur ($COORDINATOR_HOST), pas à ${target.host}"
        }
        return target
    }

    /**
     * Construit la charge complète (avec son bloc `signature`) d'un ordre. [signature] est la
     * `Signature` déverrouillée par le `BiometricPrompt` (ou une clé logicielle dans les tests).
     */
    fun build(
        me: Address,
        to: String,
        text: String,
        cert: X509Certificate,
        signature: Signature,
        now: Instant = Instant.now(),
        id: String = BusProtocol.newId(),
    ): LinkedHashMap<String, Any?> {
        require(text.isNotBlank()) { "ordre vide" }
        checkDestination(to)
        val cn = cert.subjectX500Principal.name.split(',').map { it.trim() }
            .firstOrNull { it.startsWith("CN=") }?.removePrefix("CN=")
        require(cn == CERT_CN) { "certificat $cn : la clé des ordres est $CERT_CN" }
        val (_, payload) = BusProtocol.buildMessage(
            me, to, text, thread = THREAD, data = mapOf("nature" to "ordre_etienne"), now = now, id = id,
        )
        payload["signature"] = OrderSignature.signer(payload, cert, signature, now)
        return payload
    }

    /**
     * Variante consciente des zones (fédération multi-organisations) : vérifie que la traversée
     * d'ordre vers [zoneCible] est explicitement autorisée par [federation] (accord bilatéral,
     * gouvernance conjointe respectée, aucune organisation révoquée) et que l'hôte visé est bien
     * le coordinateur déclaré de [zoneCible]. La signature d'origine couvre aussi `data.federation`.
     */
    fun buildPourZone(
        me: Address,
        to: String,
        text: String,
        zoneCible: String,
        federation: ConfigurationFederation,
        cert: X509Certificate,
        signature: Signature,
        cnAttendu: String = CERT_CN,
        now: Instant = Instant.now(),
        id: String = BusProtocol.newId(),
    ): LinkedHashMap<String, Any?> {
        require(text.isNotBlank()) { "ordre vide" }
        val target = Addressing.parseAddress(to)
        val decision = PolitiqueFederation(federation).evaluerTraversee(
            zoneOrigineId = federation.zoneLocale,
            zoneDestinationId = zoneCible,
            estOrdre = true,
            sujet = THREAD,
        )
        val autorisee = when (decision) {
            is DecisionTraversee.Refusee -> throw IllegalArgumentException("traversée d'ordre refusée : ${decision.raison}")
            is DecisionTraversee.Autorisee -> decision
        }
        val coordHost = autorisee.zoneDestination.coordinateurHost
            ?: throw IllegalArgumentException("aucun coordinateur déclaré pour la zone '$zoneCible'")
        require(target.host == coordHost) {
            "un ordre pour la zone '$zoneCible' ne s'adresse qu'à son coordinateur ($coordHost), pas à ${target.host}"
        }
        val cn = cert.subjectX500Principal.name.split(',').map { it.trim() }
            .firstOrNull { it.startsWith("CN=") }?.removePrefix("CN=")
        require(cn == cnAttendu) { "certificat $cn : la clé des ordres attendue est $cnAttendu" }
        val data = linkedMapOf<String, Any?>(
            "nature" to "ordre_etienne",
            "federation" to linkedMapOf(
                "zone_origine" to federation.zoneLocale,
                "zone_destination" to zoneCible,
                "chemin" to emptyList<Any>(),
                "max_sauts" to TraceZone.MAX_SAUTS_DEFAUT,
                "signature_origine_conservee" to true,
            ),
        )
        val (_, payload) = BusProtocol.buildMessage(me, to, text, thread = THREAD, data = data, now = now, id = id)
        payload["signature"] = OrderSignature.signer(payload, cert, signature, now)
        return payload
    }
}
