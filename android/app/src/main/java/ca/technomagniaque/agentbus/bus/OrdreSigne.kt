package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.federation.MaZone
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant

/**
 * Ordres signés par la clé matérielle d'ordres (`BIOMETRIC_STRONG` à chaque ordre) et adressés
 * **uniquement** au contrôleur de rattachement de la zone ([MaZone.groupe]).
 */
object OrdreSigne {
    const val THREAD = "ordres"
    const val NATURE_ORDRE = "ordre_controleur"

    /** Refuse toute destination autre que le contrôleur attribué à ce téléphone dans [zone]. */
    fun checkDestination(to: String, zone: MaZone): Address {
        val target = Addressing.parseAddress(to)
        val attendu = zone.groupe.adresseControleurNormalisee()
        val matchKind = target.kind == attendu.kind
        val matchHost = target.host == attendu.host
        val matchInstance = attendu.instance == Addressing.WILDCARD || target.instance == attendu.instance
        require(matchKind && matchHost && matchInstance) {
            "un ordre ne peut s'adresser qu'au contrôleur de votre groupe ($attendu), pas à $target"
        }
        return target
    }

    /** Construit la charge complète (avec bloc `signature`) d'un ordre pour le contrôleur de [zone]. */
    fun build(
        me: Address,
        to: String,
        text: String,
        zone: MaZone,
        cert: X509Certificate,
        signature: Signature,
        now: Instant = Instant.now(),
        id: String = BusProtocol.newId(),
    ): LinkedHashMap<String, Any?> {
        require(text.isNotBlank()) { "ordre vide" }
        checkDestination(to, zone)
        val cnAttendu = KeyAliases.ordresAlias(zone.identiteMachine, 1)
        val cn = X500Name.getInstance(cert.subjectX500Principal.encoded)
            .getRDNs(BCStyle.CN).firstOrNull()?.first?.value?.toString()
        require(cn == cnAttendu) { "certificat CN=$cn : la clé des ordres attendue est $cnAttendu" }
        val (_, payload) = BusProtocol.buildMessage(
            me, to, text, thread = THREAD, data = mapOf("nature" to NATURE_ORDRE), now = now, id = id,
        )
        payload["signature"] = OrderSignature.signer(payload, cert, signature, now)
        return payload
    }

    /** Description affichée dans la demande d'empreinte ; signale toute coupure avec la longueur totale (A25). */
    fun descriptionConfirmation(texteOrdre: String, limite: Int = 200): String {
        require(limite >= 1) { "limite invalide : $limite" }
        return if (texteOrdre.length <= limite) {
            texteOrdre
        } else {
            "${texteOrdre.take(limite)}… [texte coupé — ${texteOrdre.length} caractères au total]"
        }
    }
}
