package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.IdentifiantsZone
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant

/**
 * Ordres signés par la clé matérielle d'ordres (`BIOMETRIC_STRONG` à chaque ordre) au format
 * d'enveloppe § 4 (`{"v":1,"corps":...,"signature":...,"chemin":[]}`) et adressés **uniquement**
 * au contrôleur de rattachement du téléphone dans sa zone ([MaZone.groupe]).
 */
object OrdreSigne {
    const val THREAD = "ordres"

    /** Refuse toute destination autre que le contrôleur attribué à ce téléphone dans [zone] (remplaçant `.rN` admis, A63). */
    fun checkDestination(to: String, zone: MaZone): Address {
        val target = Addressing.parseAddress(to)
        val attendu = zone.groupe.adresseControleurNormalisee()
        val matchKind = target.kind == attendu.kind
        val matchHost = target.host == attendu.host || (
            runCatching {
                IdentifiantsZone.separerNumero(target.host).first == IdentifiantsZone.separerNumero(attendu.host).first
            }.getOrDefault(false)
            )
        val matchInstance = attendu.instance == Addressing.WILDCARD || target.instance == attendu.instance
        require(matchKind && matchHost && matchInstance) {
            "un ordre ne peut s'adresser qu'au contrôleur de votre groupe ($attendu), pas à $target"
        }
        return target
    }

    /** Construit et signe l'enveloppe § 4 (`nature: "ordre"`, `chemin: []`) pour le contrôleur de [zone]. */
    fun build(
        me: Address,
        to: String,
        text: String,
        zone: MaZone,
        cert: X509Certificate,
        signature: Signature,
        now: Instant = Instant.now(),
        id: String = BusProtocol.newId(),
    ): Map<String, Any?> {
        require(text.isNotBlank()) { "ordre vide" }
        checkDestination(to, zone)
        val cnAttendu = KeyAliases.cnOrdres(zone.identiteMachine)
        val cn = X500Name.getInstance(cert.subjectX500Principal.encoded)
            .getRDNs(BCStyle.CN).firstOrNull()?.first?.value?.toString()
        require(cn == cnAttendu) { "certificat CN=$cn : la clé des ordres attendue est $cnAttendu" }
        val target = Addressing.parseAddress(to)
        val destTexte = if (target.instance == Addressing.WILDCARD) "${target.kind}@${target.host}" else target.toString()
        val deStricte = LectureStricteProtocole.lireAdresseStricte(me.toString(), "de")
        val versStricte = LectureStricteProtocole.lireAdresseStricte(destTexte, "vers")
        val json = EnveloppeMessage.creerPourTelephone(
            id = id,
            zone = zone,
            zoneDestination = zone.zoneId,
            nature = "ordre",
            sujet = THREAD,
            de = deStricte,
            vers = versStricte,
            texte = text,
            fil = THREAD,
            reponseA = null,
            donnees = null,
            certificat = cert,
            signature = signature,
            maintenant = now,
            dureeSecondes = LectureStricteProtocole.DUREE_MAX_S,
        )
        return CanonicalJson.parseStrictObject(json, LectureStricteProtocole.MAX_ENVELOPPE)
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
