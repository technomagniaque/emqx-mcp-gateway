package ca.technomagniaque.agentbus.federation

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayInputStream
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Arrays

data class OrganisationConfiance(
    val ancres: List<X509Certificate>,
    val ancresAppareils: List<X509Certificate>,
    val revoquee: Boolean,
)

data class ZoneConfiance(
    val organisations: List<String>,
    val criticite: String,
    val controleurs: Map<String, AdresseStricte>,
) {
    fun estControleur(adresse: AdresseStricte, organisation: String? = null): Boolean =
        controleurs.any { (org, ctrl) ->
            (organisation == null || org == organisation) && adresseCorrespond(ctrl, adresse)
        }

    companion object {
        fun adresseCorrespond(motif: AdresseStricte, adresse: AdresseStricte): Boolean =
            (motif.kind == "*" || motif.kind == adresse.kind) &&
                (motif.machine == "*" || motif.machine == adresse.machine) &&
                (motif.instance == null || motif.instance == "*" || motif.instance == adresse.instance)
    }
}

data class CertificatMembreVerifie(
    val cn: String,
    val organisation: String,
    val empreinte: String,
    val fin: Instant,
    val clePublique: PublicKey,
    val ou: String? = null,
    val acAppareils: Set<String> = emptySet(),
    val garde: Boolean = false,
) {
    val groupe: String? get() = ou?.let { "$organisation/$it" }
    val nom: String get() = "$organisation/$cn"
    val membre: MembreProtocole get() = LectureStricteProtocole.lireCnMembre(cn)
}

data class CleListeRevocation(
    val organisation: String,
    val signataire: String,
    val pourZone: String?,
)

data class ExclusionsRevocation(
    val revoques: Set<String>,
    val groupes: Set<String>,
    val gardes: Set<String> = emptySet(),
    val agit: Boolean = true,
    val limitee: Boolean = false,
    val dePanne: Boolean = false,
)

/**
 * Confiance locale du téléphone (§ 2, `confiance.py`), jamais reçue dynamiquement sur le bus :
 * - ancre les AC hors ligne (`ac_pem`) et éventuellement les AC appareils (`ac_appareils_pem`) par organisation ;
 * - écarte les clés faibles, extensions critiques inconnues, révocations locales, listes signées et organisations révoquées.
 */
class ConfianceLocale(
    val organisations: Map<String, OrganisationConfiance>,
    val zones: Map<String, ZoneConfiance>,
    val certificatsRevoques: Set<String>,
    val listes: Map<CleListeRevocation, ExclusionsRevocation> = emptyMap(),
) {
    companion object {
        private const val MAX_CONFIANCE = 1024 * 1024
        private val BC_PROVIDER = BouncyCastleProvider()
        private val CRITICITES = setOf("standard", "critique", "production_critique")
        private val PEM_UNIQUE_RE =
            Regex("^\\s*-----BEGIN CERTIFICATE-----\\r?\\n[A-Za-z0-9+/=\\r\\n]+-----END CERTIFICATE-----\\s*$")
        private val BLOC_PEM_RE =
            Regex("-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", RegexOption.DOT_MATCHES_ALL)
        private val OIDS_SIG_ECDSA_SURES = setOf(
            X9ObjectIdentifiers.ecdsa_with_SHA256.id,
            X9ObjectIdentifiers.ecdsa_with_SHA384.id,
            X9ObjectIdentifiers.ecdsa_with_SHA512.id,
        )
        private val OIDS_CRITIQUES_RECONNUS = setOf(
            "2.5.29.14", // SubjectKeyIdentifier
            "2.5.29.15", // KeyUsage
            "2.5.29.17", // SubjectAlternativeName
            "2.5.29.18", // IssuerAlternativeName
            "2.5.29.19", // BasicConstraints
            "2.5.29.30", // NameConstraints
            "2.5.29.31", // CRLDistributionPoints
            "2.5.29.32", // CertificatePolicies
            "2.5.29.33", // PolicyMappings
            "2.5.29.35", // AuthorityKeyIdentifier
            "2.5.29.36", // PolicyConstraints
            "2.5.29.37", // ExtendedKeyUsage
            "2.5.29.46", // FreshestCRL
            "2.5.29.54", // InhibitAnyPolicy
            "1.3.6.1.5.5.7.1.1", // AuthorityInfoAccess
        )
        private const val OID_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
        private const val OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"

        fun depuisJson(brut: String): ConfianceLocale {
            val obj = LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_CONFIANCE)
            val champs = LectureStricteProtocole.exigerChampsExacts(
                obj,
                setOf("v", "organisations", "zones", "certificats_revoques"),
                "confiance",
            )
            LectureStricteProtocole.version1(champs["v"], "confiance.v")

            @Suppress("UNCHECKED_CAST")
            val orgsRaw = champs["organisations"] as? Map<String, Any?>
                ?: LectureStricteProtocole.refus("confiance.organisations : objet attendu")
            @Suppress("UNCHECKED_CAST")
            val zonesRaw = champs["zones"] as? Map<String, Any?>
                ?: LectureStricteProtocole.refus("confiance.zones : objet attendu")
            val revRaw = champs["certificats_revoques"] as? List<*>
                ?: LectureStricteProtocole.refus("confiance.certificats_revoques : liste attendue")
            if (revRaw.size > 10000) {
                LectureStricteProtocole.refus("confiance.certificats_revoques : liste de 10000 éléments au plus attendue")
            }
            val revoques = revRaw.mapIndexed { i, item ->
                LectureStricteProtocole.empreinteSha256(item, "confiance.certificats_revoques[$i]")
            }.toSet()

            val organisations = linkedMapOf<String, OrganisationConfiance>()
            val clesVues = mutableSetOf<List<Byte>>()
            for ((nomOrg, valOrg) in orgsRaw) {
                LectureStricteProtocole.identifiant(nomOrg, "confiance.organisations")
                val o = LectureStricteProtocole.exigerChampsExacts(
                    valOrg,
                    setOf("ac_pem", "ac_appareils_pem", "revoquee"),
                    "organisation",
                )
                val revoquee = (o["revoquee"] as? Boolean)
                    ?: LectureStricteProtocole.refus("organisation.revoquee : booléen attendu")
                val ancres = parseAncresPem(o["ac_pem"], "organisation.ac_pem")
                val ancresAppareils = if (o["ac_appareils_pem"] == "") emptyList()
                else parseAncresPem(o["ac_appareils_pem"], "organisation.ac_appareils_pem")

                val clesOrg = ancres.map { it.publicKey.encoded.toList() }.toSet()
                val clesApp = ancresAppareils.map { it.publicKey.encoded.toList() }.toSet()
                val toutesCles = clesOrg + clesApp
                if ((clesOrg intersect clesApp).isNotEmpty() || (clesVues intersect toutesCles).isNotEmpty()) {
                    LectureStricteProtocole.refus(
                        "deux rangs d'autorités ou deux organisations ne peuvent pas partager la même clé",
                        "ac_partagee",
                    )
                }
                clesVues += toutesCles
                organisations[nomOrg] = OrganisationConfiance(ancres, ancresAppareils, revoquee)
            }

            val zones = linkedMapOf<String, ZoneConfiance>()
            for ((nomZone, valZone) in zonesRaw) {
                LectureStricteProtocole.identifiant(nomZone, "confiance.zones")
                val z = LectureStricteProtocole.exigerChampsExacts(
                    valZone,
                    setOf("organisations", "criticite", "controleurs"),
                    "zone",
                )
                val zOrgsRaw = z["organisations"] as? List<*>
                    ?: LectureStricteProtocole.refus("zone.organisations : liste attendue")
                if (zOrgsRaw.isEmpty() || zOrgsRaw.size > 16) {
                    LectureStricteProtocole.refus("zone.organisations : 1 à 16 organisations attendues")
                }
                val zOrgs = zOrgsRaw.mapIndexed { i, item ->
                    LectureStricteProtocole.identifiant(item, "zone.organisations[$i]")
                }
                if (zOrgs.distinct().size != zOrgs.size) {
                    LectureStricteProtocole.refus("zone $nomZone : organisations en double", "champ_invalide")
                }
                if (zOrgs.any { it !in organisations }) {
                    LectureStricteProtocole.refus("zone $nomZone : organisation non déclarée", "organisation_inconnue")
                }
                val crit = z["criticite"] as? String
                if (crit !in CRITICITES) {
                    LectureStricteProtocole.refus("zone.criticite : criticité inconnue")
                }
                @Suppress("UNCHECKED_CAST")
                val ctrlsRaw = z["controleurs"] as? Map<String, Any?>
                    ?: LectureStricteProtocole.refus("zone.controleurs : objet attendu")
                if (!zOrgs.toSet().containsAll(ctrlsRaw.keys)) {
                    LectureStricteProtocole.refus("zone $nomZone : contrôleur d'une autre organisation", "organisation_hors_zone")
                }
                val ctrls = ctrlsRaw.entries.associate { (k, v) ->
                    val adr = LectureStricteProtocole.lireAdresseStricte(v, "zone.controleurs[$k]")
                    LectureStricteProtocole.machineOrigine(adr.machine, "zone.controleurs[$k]")
                    k to adr
                }
                zones[nomZone] = ZoneConfiance(zOrgs, crit!!, ctrls)
            }

            return ConfianceLocale(organisations, zones, revoques)
        }

        private fun parseAncresPem(valeur: Any?, nom: String): List<X509Certificate> {
            val pem = LectureStricteProtocole.chaine(valeur, 65536, nom)
            val blocs = BLOC_PEM_RE.findAll(pem).map { it.value }.toList()
            val reste = BLOC_PEM_RE.replace(pem, "").trim()
            if (blocs.isEmpty() || reste.isNotEmpty()) {
                LectureStricteProtocole.refus("$nom : certificats PEM attendus, rien d'autre", "certificat_invalide")
            }
            return blocs.map { lireCertificatUnique(it).also(::controlerAc) }
        }

        fun lireCertificatUnique(pem: String): X509Certificate {
            if (pem.length > LectureStricteProtocole.MAX_CERT_PEM || !PEM_UNIQUE_RE.matches(pem)) {
                LectureStricteProtocole.refus("un seul certificat PEM est attendu", "certificat_invalide")
            }
            return try {
                val cf = CertificateFactory.getInstance("X.509", BC_PROVIDER)
                cf.generateCertificate(ByteArrayInputStream(pem.toByteArray(Charsets.US_ASCII))) as X509Certificate
            } catch (_: Exception) {
                LectureStricteProtocole.refus("certificat illisible", "certificat_invalide")
            }
        }

        fun empreinte(cert: X509Certificate): String =
            MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString("") { "%02x".format(it) }

        fun empreinteCleSpki(cle: PublicKey): String =
            MessageDigest.getInstance("SHA-256").digest(cle.encoded).joinToString("") { "%02x".format(it) }

        /** 96 bits (24 premiers chiffres hexadécimaux), groupés par 4 (`certificats.py:courte`). */
        fun empreinteCourte(hexSha256: String): String {
            val h = hexSha256.lowercase().take(24)
            return h.chunked(4).joinToString(" ")
        }

        fun chargerClePubliqueP256Der(der: ByteArray): PublicKey {
            val cle = try {
                KeyFactory.getInstance("EC", BC_PROVIDER).generatePublic(X509EncodedKeySpec(der))
            } catch (_: Exception) {
                LectureStricteProtocole.refus("clé illisible", "cle_refusee")
            }
            val spki = SubjectPublicKeyInfo.getInstance(cle.encoded)
            val param = spki.algorithm.parameters as? ASN1ObjectIdentifier
            if (spki.algorithm.algorithm != X9ObjectIdentifiers.id_ecPublicKey ||
                param != SECObjectIdentifiers.secp256r1 ||
                !Arrays.equals(cle.encoded, der)
            ) {
                LectureStricteProtocole.refus("clé ECDSA P-256 attendue", "cle_refusee")
            }
            return cle
        }

        private fun controlerExtensionsCritiques(cert: X509Certificate) {
            val critiques = cert.criticalExtensionOIDs ?: return
            for (oid in critiques) {
                if (oid !in OIDS_CRITIQUES_RECONNUS) {
                    LectureStricteProtocole.refus("extension critique inconnue ($oid)", "certificat_invalide")
                }
            }
        }

        private fun courbeEcdsa(cert: X509Certificate): String? {
            val spki = SubjectPublicKeyInfo.getInstance(cert.publicKey.encoded)
            if (spki.algorithm.algorithm != X9ObjectIdentifiers.id_ecPublicKey) return null
            val oid = spki.algorithm.parameters as? ASN1ObjectIdentifier ?: return null
            return when (oid) {
                SECObjectIdentifiers.secp256r1 -> "P-256"
                SECObjectIdentifiers.secp384r1 -> "P-384"
                else -> null
            }
        }

        private fun controlerAc(cert: X509Certificate) {
            controlerExtensionsCritiques(cert)
            if (cert.basicConstraints < 0) {
                LectureStricteProtocole.refus("ce certificat n'est pas une autorité", "certificat_invalide")
            }
            val ku = cert.keyUsage
            if (ku != null && (ku.size <= 5 || !ku[5])) {
                LectureStricteProtocole.refus("ce certificat n'est pas une autorité", "certificat_invalide")
            }
            val courbe = courbeEcdsa(cert)
            if (courbe != "P-256" && courbe != "P-384") {
                LectureStricteProtocole.refus("autorité ECDSA P-256 ou P-384 obligatoire", "cle_refusee")
            }
        }

        private fun controlerFeuille(cert: X509Certificate, serveur: Boolean = false): String {
            controlerExtensionsCritiques(cert)
            if (courbeEcdsa(cert) != "P-256") {
                LectureStricteProtocole.refus("clé ECDSA P-256 obligatoire", "cle_refusee")
            }
            if (cert.basicConstraints >= 0) {
                LectureStricteProtocole.refus("une autorité ne signe pas de message", "certificat_invalide")
            }
            val eku = try { cert.extendedKeyUsage } catch (_: Exception) { null }
            if (serveur) {
                if (eku == null || eku != listOf(OID_SERVER_AUTH)) {
                    LectureStricteProtocole.refus("usage serverAuth seul attendu", "certificat_invalide")
                }
            } else if (eku == null || OID_CLIENT_AUTH !in eku) {
                LectureStricteProtocole.refus("usage clientAuth absent", "certificat_invalide")
            }
            val ku = cert.keyUsage
            if (ku != null && (ku.isEmpty() || !ku[0])) {
                LectureStricteProtocole.refus("usage signature absent", "certificat_invalide")
            }
            val x500 = X500Name.getInstance(cert.subjectX500Principal.encoded)
            val cnRdns = x500.getRDNs(BCStyle.CN)
            if (cnRdns.size != 1 || cnRdns[0].isMultiValued) {
                LectureStricteProtocole.refus("un seul nom (CN) est attendu", "certificat_invalide")
            }
            return cnRdns[0].first.value.toString()
        }

        private fun lireGroupeOu(cert: X509Certificate, cn: String): String? {
            val type = LectureStricteProtocole.lireCnMembre(cn).type
            if (type !in TypeMembre.DE_GROUPE) return null
            val x500 = X500Name.getInstance(cert.subjectX500Principal.encoded)
            val ouRdns = x500.getRDNs(BCStyle.OU)
            if (ouRdns.size == 1 && !ouRdns[0].isMultiValued) {
                try {
                    return LectureStricteProtocole.machineOrigine(ouRdns[0].first.value.toString(), "groupe")
                } catch (_: ErreurFederationProtocole) {
                    // retombe en groupe_invalide
                }
            }
            LectureStricteProtocole.refus("ce membre appartient à un groupe, et à un seul", "groupe_invalide")
        }

        private fun emisPar(cert: X509Certificate, ac: X509Certificate): Boolean {
            if (cert.sigAlgOID !in OIDS_SIG_ECDSA_SURES) return false
            if (cert.issuerX500Principal != ac.subjectX500Principal) return false
            return try {
                cert.verify(ac.publicKey, BC_PROVIDER)
                true
            } catch (_: Exception) {
                false
            }
        }

        private fun valideA(cert: X509Certificate, instant: Instant): Boolean =
            !instant.isBefore(cert.notBefore.toInstant()) && !instant.isAfter(cert.notAfter.toInstant())

        private fun ecarteParListe(
            cert: CertificatMembreVerifie,
            signataire: String,
            pourZone: String?,
            liste: ExclusionsRevocation,
        ): Boolean {
            if (liste.dePanne && cert.membre.type in setOf(TypeMembre.CONTROLEUR, TypeMembre.ADMIN)) {
                return false
            }
            if (liste.limitee) {
                return cert.membre.type in TypeMembre.DE_GROUPE && cert.empreinte in liste.revoques
            }
            val auteur = LectureStricteProtocole.lireCnMembre(signataire)
            if (auteur.type == TypeMembre.SOUSCONTROLEUR && pourZone == null) {
                val grpAuteur = IdentifiantsZone.separerNumero(auteur.nom).first
                return cert.ou == grpAuteur && cert.empreinte in liste.revoques
            }
            val chef = if (cert.membre.type == TypeMembre.SOUSCONTROLEUR) {
                IdentifiantsZone.separerNumero(cert.membre.nom).first
            } else null
            return cert.empreinte in liste.revoques ||
                (cert.acAppareils intersect liste.revoques).isNotEmpty() ||
                (cert.ou != null && cert.ou in liste.groupes) ||
                (chef != null && chef in liste.groupes)
        }

        fun verifierSignatureEcdsa(clePublique: PublicKey, sigDer: ByteArray, donnees: ByteArray) {
            val ok = try {
                Signature.getInstance("SHA256withECDSA", BC_PROVIDER).run {
                    initVerify(clePublique)
                    update(donnees)
                    verify(sigDer)
                }
            } catch (_: Exception) {
                false
            }
            if (!ok) {
                LectureStricteProtocole.refus("signature invalide", "signature_invalide")
            }
        }
    }

    fun zone(nom: String): ZoneConfiance =
        zones[nom] ?: LectureStricteProtocole.refus("zone inconnue : $nom", "zone_inconnue")

    fun exigerGestion(organisation: String, zoneNom: String) {
        if (organisation !in zone(zoneNom).organisations) {
            LectureStricteProtocole.refus("$organisation ne gère pas la zone $zoneNom", "organisation_hors_zone")
        }
    }

    /**
     * Autorités d'appareils actives pour [organisation], après prise en compte des révocations
     * locales et des listes signées actives (jamais réduites par un sous-contrôleur ni un intérim limité).
     */
    fun autoritesAppareilsActives(organisation: String): List<X509Certificate> {
        val org = organisations[organisation] ?: return emptyList()
        if (org.revoquee) return emptyList()
        val revoqueesParListes = listes.entries.asSequence()
            .filter { (cle, ex) ->
                cle.organisation == organisation &&
                    ex.agit &&
                    !ex.limitee &&
                    !ex.dePanne &&
                    !(LectureStricteProtocole.lireCnMembre(cle.signataire).type == TypeMembre.SOUSCONTROLEUR &&
                        cle.pourZone == null)
            }
            .flatMap { it.value.revoques.asSequence() }
            .toSet()
        return org.ancresAppareils.filter { ac ->
            val emp = empreinte(ac)
            emp !in certificatsRevoques && emp !in revoqueesParListes
        }
    }

    /**
     * Vrai si [marque] est épinglée comme autorité des appareils de [organisation],
     * faux si elle l'est comme autorité hors ligne, `null` sinon (`confiance.py:ancre_des_appareils`).
     */
    fun ancreDesAppareils(organisation: String, marque: String): Boolean? {
        val o = organisations[organisation] ?: return null
        if (o.ancres.any { empreinte(it) == marque }) return false
        return if (o.ancresAppareils.any { empreinte(it) == marque }) true else null
    }

    fun avecRevocations(
        organisation: String,
        signataire: String,
        revoques: Set<String>,
        groupes: Set<String> = emptySet(),
        gardes: Set<String> = emptySet(),
        pourZone: String? = null,
        agit: Boolean = true,
        limitee: Boolean = false,
        dePanne: Boolean = false,
    ): ConfianceLocale {
        val copies = LinkedHashMap(listes)
        copies[CleListeRevocation(organisation, signataire, pourZone)] = ExclusionsRevocation(
            revoques = revoques.toSet(),
            groupes = groupes.toSet(),
            gardes = gardes.toSet(),
            agit = agit,
            limitee = limitee,
            dePanne = dePanne,
        )
        return ConfianceLocale(organisations, zones, certificatsRevoques, copies)
    }

    fun revoquePour(cert: CertificatMembreVerifie, pourZone: String?, @Suppress("UNUSED_PARAMETER") mandat: Long): Boolean {
        if (pourZone == null) {
            return LectureStricteProtocole.estSecours(cert.cn, cert.organisation) ||
                cert.membre.type == TypeMembre.SOUSCONTROLEUR
        }
        val z = zones[pourZone] ?: return false
        return cert.organisation in z.organisations && cert.cn == "controleur-$pourZone"
    }

    fun gardeDesDocuments(cert: CertificatMembreVerifie, pourZone: String?, @Suppress("UNUSED_PARAMETER") mandat: Long): Boolean =
        LectureStricteProtocole.estSecours(cert.cn, cert.organisation) ||
            (pourZone != null && cert.cn == "controleur-$pourZone")

    fun signePour(
        cert: CertificatMembreVerifie,
        zone: String,
        @Suppress("UNUSED_PARAMETER") mandat: Long,
        @Suppress("UNUSED_PARAMETER") blocages: Boolean = false,
    ): Boolean =
        zones[zone]?.organisations?.contains(cert.organisation) == true &&
            (LectureStricteProtocole.estSecours(cert.cn, cert.organisation) || cert.cn == "controleur-$zone")

    fun signePourGroupe(
        cert: CertificatMembreVerifie,
        zone: String,
        groupe: String?,
        mandat: Long,
        blocages: Boolean = false,
    ): Boolean {
        if (groupe == null) return signePour(cert, zone, mandat, blocages)
        return cert.membre.type == TypeMembre.SOUSCONTROLEUR &&
            IdentifiantsZone.separerNumero(cert.membre.nom).first == groupe
    }

    fun regleLaZone(certs: List<CertificatMembreVerifie>): Boolean =
        certs.isNotEmpty() &&
            certs.all { LectureStricteProtocole.estSecours(it.cn, it.organisation) } &&
            certs.map { it.cn }.distinct().size == certs.size

    private fun verifierGarde(cert: CertificatMembreVerifie, document: String?): Boolean {
        val listesOrg = listes.entries.filter { it.key.organisation == cert.organisation }
        val duSecours = listesOrg.filter { LectureStricteProtocole.estSecours(it.key.signataire, cert.organisation) }
        val contre: List<ExclusionsRevocation>
        var docVerif = document
        if (LectureStricteProtocole.estSecours(cert.cn, cert.organisation)) {
            val voixContre = duSecours.filter { it.key.signataire != cert.cn && cert.empreinte in it.value.revoques }
            if (voixContre.map { it.key.signataire }.distinct().size < 2) {
                return false
            }
            contre = voixContre.map { it.value }
        } else {
            val parSecours = duSecours.filter { it.value.agit && ecarteParListe(cert, it.key.signataire, it.key.pourZone, it.value) }
            if (parSecours.isNotEmpty()) {
                contre = parSecours.map { it.value }
            } else {
                val parAutres = listesOrg.filter { it.value.agit && ecarteParListe(cert, it.key.signataire, it.key.pourZone, it.value) }
                if (parAutres.isNotEmpty() && cert.membre.type != TypeMembre.SOUSCONTROLEUR) {
                    docVerif = null
                }
                contre = parAutres.map { it.value }
            }
        }
        for (liste in contre) {
            if (docVerif == null || docVerif !in liste.gardes) {
                if (cert.empreinte in liste.revoques || (cert.acAppareils intersect liste.revoques).isNotEmpty()) {
                    LectureStricteProtocole.refus("certificat révoqué par son organisation", "certificat_revoque")
                }
                LectureStricteProtocole.refus("sous-contrôleur révoqué, avec tout son groupe", "groupe_revoque")
            }
        }
        return contre.isNotEmpty()
    }

    private fun verifierFeuille(
        pem: String,
        organisation: String,
        ancres: List<X509Certificate>,
        ancresAppareils: List<X509Certificate>,
        maintenant: Instant,
        serveur: Boolean,
        document: String? = null,
    ): CertificatMembreVerifie {
        val cert = lireCertificatUnique(pem)
        val horsLigne = ancres.filter { emisPar(cert, it) }
        val emetteurs = horsLigne.ifEmpty { ancresAppareils.filter { emisPar(cert, it) } }
        if (emetteurs.isEmpty()) {
            LectureStricteProtocole.refus("certificat d'une autre autorité", "certificat_non_reconnu")
        }
        val cn = controlerFeuille(cert, serveur)
        val membre = LectureStricteProtocole.lireCnMembre(cn)
        if (horsLigne.isEmpty() && membre.type !in TypeMembre.DE_GROUPE) {
            LectureStricteProtocole.refus("l'autorité des appareils n'émet que des agents et des téléphones", "autorite_non_permise")
        }
        val marque = empreinte(cert)
        val marquesAc = emetteurs.map { empreinte(it) }.toSet()
        if (marque in certificatsRevoques || (marquesAc intersect certificatsRevoques).isNotEmpty()) {
            LectureStricteProtocole.refus("certificat révoqué", "certificat_revoque")
        }
        if (!valideA(cert, maintenant) || emetteurs.none { valideA(it, maintenant) }) {
            LectureStricteProtocole.refus("certificat expiré ou pas encore valide", "certificat_expire")
        }
        val verifie = CertificatMembreVerifie(
            cn = cn,
            organisation = organisation,
            empreinte = marque,
            fin = cert.notAfter.toInstant(),
            clePublique = cert.publicKey,
            ou = lireGroupeOu(cert, cn),
            acAppareils = if (horsLigne.isEmpty()) marquesAc else emptySet(),
        )
        val garde = verifierGarde(verifie, document)
        return verifie.copy(garde = garde)
    }

    private fun exigerOrganisationActive(organisation: String): OrganisationConfiance {
        val org = organisations[organisation]
            ?: LectureStricteProtocole.refus("organisation inconnue : $organisation", "organisation_inconnue")
        if (org.revoquee) {
            LectureStricteProtocole.refus("organisation révoquée : $organisation", "organisation_revoquee")
        }
        return org
    }

    fun verifierCertificat(
        pem: String,
        organisation: String,
        maintenant: Instant,
        document: String? = null,
    ): CertificatMembreVerifie {
        val org = exigerOrganisationActive(organisation)
        return verifierFeuille(pem, organisation, org.ancres, org.ancresAppareils, maintenant, serveur = false, document = document)
    }

    /**
     * Nom qualifié de la passerelle présentant [pem] en TLS : émis hors ligne (`ac_pem`),
     * usage `serverAuth` seul, CN `passerelle-*`, non révoqué (`confiance.py:verifier_serveur`).
     */
    fun verifierServeur(pem: String, organisation: String, maintenant: Instant): String {
        val org = exigerOrganisationActive(organisation)
        val cert = verifierFeuille(pem, organisation, org.ancres, emptyList(), maintenant, serveur = true, document = null)
        if (cert.membre.type != TypeMembre.PASSERELLE) {
            LectureStricteProtocole.refus("ce serveur n'est pas une passerelle", "type_refuse")
        }
        return cert.nom
    }
}
