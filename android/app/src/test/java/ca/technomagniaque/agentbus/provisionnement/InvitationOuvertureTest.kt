package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

/** Tests A1 / A15 / A18 du contrôleur d'ouverture et de rotation sans écriture prématurée. */
class InvitationOuvertureTest {

    private val maintenant = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
    private val clock = Clock.fixed(maintenant, ZoneOffset.UTC)
    private val pki = TestPki("CA Zone A", "Org A")
    private val certServeur = pki.server("join.zone-a.example")

    private fun creerLien(
        site: String = "https://site-externe.example",
        serveur: String = "https://join.zone-a.example:8443",
        code: String = "ABCDEFGHJKMNPQRS",
        ca: X509Certificate? = pki.caCert,
    ): String {
        val obj = linkedMapOf<String, Any?>(
            "v" to 2,
            "s" to serveur,
            "c" to code,
        ).apply { ca?.let { put("a", CertificateChainValidator.sha256Certificat(it)) } }
        val b64 = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(CanonicalJson.compact(obj).toByteArray(Charsets.UTF_8))
        return "$site/join#d=$b64"
    }

    private fun fauxClient(codeAttendu: String = "ABCDEFGHJKMNPQRS", zoneId: String = "zone-a"): ClientInscription {
        val cle = InvitationCrypto.deriverCle(codeAttendu)
        val transport = object : TransportHttpsInscription {
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int): ReponseHttpsBrute {
                val req = CanonicalJson.parseStrictObject(String(corpsOctets, Charsets.UTF_8))
                val (confJson, sceauB64) = TestPki.confianceScelleePourTest(
                    codeInvitation = codeAttendu,
                    organisation = "org-a",
                    zone = zoneId,
                    controleur = "claude@serveur-a",
                    criticite = "standard",
                    caAppareils = pki.caCert,
                )
                val corpsObj = linkedMapOf<String, Any?>(
                    "id" to (req["id"] as String),
                    "nonce" to (req["nonce"] as String),
                    "defi" to Base64.getEncoder().encodeToString(ByteArray(32) { 7 }),
                    "expire" to maintenant.plus(Duration.ofHours(2)).toString(),
                    "type" to "telephone",
                    "machine" to "mobile-a1",
                    "ca_pem" to CertificateChainValidator.toPem(listOf(pki.caCert)),
                    "zone" to zoneId,
                    "nom_zone" to "Zone $zoneId",
                    "organisation" to "org-a",
                    "nom_organisation" to "Org A",
                    "criticite" to "standard",
                    "controleur" to "claude@serveur-a",
                    "controleur_groupe" to null,
                    "acces" to listOf(linkedMapOf("hote" to "gw.zone-a.example", "port" to 8883, "chemin" to "WAN_SANS_VPN", "priorite" to 1)),
                    "attestations" to listOf("android"),
                    "roles" to listOf("tls", "ordres"),
                    "confiance" to confJson,
                    "sceau" to sceauB64,
                )
                val corps = CanonicalJson.compact(corpsObj)
                val rep = CanonicalJson.compact(
                    linkedMapOf(
                        "corps" to corps,
                        "preuve" to Base64.getEncoder().encodeToString(InvitationCrypto.preuveServeur(cle, corps)),
                    )
                ).toByteArray(Charsets.UTF_8)
                return ReponseHttpsBrute(200, rep, certServeur.certificate)
            }

            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int) =
                error("non appelé pendant l'ouverture")

            override fun postMtls(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, identiteClient: ca.technomagniaque.agentbus.tls.ClientIdentity, alternateSigner: java.security.Provider?, maxReponseOctets: Int) =
                error("non appelé")
        }
        val fauxCles = { machine: String ->
            object : FournisseurClesInscription {
                override val identiteMachine: String = machine
                private val p = linkedMapOf<String, KeyPair>()
                override fun existe(alias: String) = p.containsKey(alias)
                override fun estInvalidee(alias: String) = false
                override fun estCertifieeEnService(alias: String) = false
                override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle {
                    p[alias] = TestPki.ecKeyPair()
                    return NiveauMaterielCle.STRONGBOX
                }
                override fun niveauMateriel(alias: String) = NiveauMaterielCle.STRONGBOX
                override fun construireCsrPem(alias: String): String {
                    val kp = p.getValue(alias)
                    val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
                    return Pkcs10CsrBuilder.toPem(Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(machine, alias), kp.public, sig))
                }
                override fun clePublique(alias: String): PublicKey = p.getValue(alias).public
                override fun certificatActuel(alias: String): X509Certificate? = null
                override fun importerChaine(alias: String, chaine: Array<X509Certificate>) = Unit
            }
        }
        val planif = object : PlanificateurRenouvellement {
            override fun planifier(alias: String, declencherA: Instant) = Unit
            override fun annuler(alias: String) = Unit
        }
        return ClientInscription(transport, fauxCles, { null }, planif, clock)
    }

    private fun extraireCorpsFonction(source: String, nomFonction: String): String {
        val debut = source.indexOf("fun $nomFonction(")
        check(debut >= 0) { "fonction '$nomFonction' introuvable dans MainActivity.kt" }
        val accoladeOuvrante = source.indexOf('{', debut)
        var profondeur = 0
        for (i in accoladeOuvrante until source.length) {
            when (source[i]) {
                '{' -> profondeur++
                '}' -> {
                    profondeur--
                    if (profondeur == 0) return source.substring(accoladeOuvrante, i + 1)
                }
            }
        }
        error("accolades déséquilibrées dans '$nomFonction'")
    }

    @Test
    fun mainActivityOuvertureNeFaitAucuneEcritureNiReconnexionAvantRejoindre() {
        val fichier = File("src/main/java/ca/technomagniaque/agentbus/ui/MainActivity.kt")
        assertTrue(fichier.isFile)
        val source = fichier.readText(Charsets.UTF_8)

        val combine = listOf(
            extraireCorpsFonction(source, "traiterIntentInvitation"),
            extraireCorpsFonction(source, "analyserEtAfficherInvitation"),
            extraireCorpsFonction(source, "onAnalyserInvitationSimple"),
            extraireCorpsFonction(source, "onVerifierSaisieManuelle"),
        ).joinToString("\n")

        val appelsInterdits = listOf(
            "MaZoneStore",
            "enregistrerNouvelleZone",
            "quitterZone",
            "BusService.reselect",
            "BusService.start",
        )
        val trouves = appelsInterdits.filter { combine.contains(it) }
        assertTrue("A1 : aucune écriture ni reconnexion avant Rejoindre ; trouvé : $trouves", trouves.isEmpty())
    }

    @Test
    fun ouvrirLienRefuseAncienSchemaEtSiteExterneNestPasUtilise() {
        val ctrl = ControleurInvitation(fauxClient())
        assertTrue(ctrl.ouvrirLien("agentbus://join?d=e30") is ResultatOuvertureControleur.Refusee)
        assertTrue(ctrl.ouvrirLien("https://site.example/join?d=e30") is ResultatOuvertureControleur.Refusee)

        val res = ctrl.ouvrirLien(creerLien(site = "https://page-quelconque.example"))
        assertTrue("le lien valide doit préparer un résumé prouvé : $res", res is ResultatOuvertureControleur.ApercuPret)
        assertTrue(ctrl.aInvitationEnAttente())
    }

    @Test
    fun recreationRotationDedupliqueeSansSecretSauvegardeEtReouvertureApresAutreLien() {
        val lienA = creerLien(code = "ABCDEFGHJKMNPQRS")
        val lienB = creerLien(code = "WXYZ23456789ABCD")

        val ctrl1 = ControleurInvitation(fauxClient("ABCDEFGHJKMNPQRS", "zone-a"))
        val premiere = ctrl1.ouvrirDepuisIntent(lienA, estRecreation = false)
        assertTrue(premiere is ResultatOuvertureControleur.ApercuPret)

        val sauvegarde = ctrl1.etatASauvegarder()
        val tout = sauvegarde.values.joinToString("\n")
        assertFalse("A15 : aucun secret dans l'état sauvegardé", tout.contains("EFGHJKMNPQRS"))
        assertFalse("A15 : aucun lien brut dans l'état sauvegardé", tout.contains("/join#d="))

        val ctrl2 = ControleurInvitation(fauxClient("ABCDEFGHJKMNPQRS", "zone-a"))
        ctrl2.restaurerEtat(sauvegarde)
        val apresRotation = ctrl2.ouvrirDepuisIntent(lienA, estRecreation = true)
        assertTrue(apresRotation is ResultatOuvertureControleur.DejaTraitee)
        assertFalse("A18 : après rotation, Rejoindre doit être désactivé", ctrl2.aInvitationEnAttente())
        val join = ctrl2.confirmerRejoindre("Pixel", {}, {})
        assertTrue(join is ResultatRejoindreControleur.AucuneInvitation)

        val reouverture = ctrl2.ouvrirDepuisIntent(lienA, estRecreation = false)
        assertTrue(reouverture is ResultatOuvertureControleur.ApercuPret)

        val ctrl3 = ControleurInvitation(fauxClient("WXYZ23456789ABCD", "zone-b"))
        assertTrue(ctrl3.ouvrirDepuisIntent(lienB) is ResultatOuvertureControleur.ApercuPret)
        val retourA = ControleurInvitation(fauxClient("ABCDEFGHJKMNPQRS", "zone-a")).ouvrirDepuisIntent(lienA)
        assertEquals("zone-a", (retourA as ResultatOuvertureControleur.ApercuPret).ouverte.zoneId)
    }
}
