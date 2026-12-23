package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.OrdreSigne
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.MessageDigest
import java.security.Signature
import java.time.Instant
import java.util.Base64

/**
 * Tests complets du lot 4d-1 :
 * - disparition de `data.federation` et de toute approbation locale (A7, A9) ;
 * - signature donnée (TLS) vs ordre (clé `-ordres`, biométrie) sans ajout dans `donnees` ;
 * - anti-rejeu persistant sur disque (expire + 120 s, redémarrage compris) ;
 * - refus communs chez le téléphone (8 sauts, 10 min, 60 Kio, horloge 120 s, boucle, mauvais destinataire, etc.) ;
 * - avis de refus passerelle (`{"v":1,"avis":{"id","code","raison"}}`).
 */
class EnveloppeZoneTest {

    @get:Rule
    val dossierTemp = TemporaryFolder()

    private fun signer(cle: TestPki.Issued) =
        Signature.getInstance("SHA256withECDSA").apply { initSign(cle.keyPair.private) }

    private fun creerZone(pki: TestPki, identite: String = "mob-1"): MaZone = MaZone(
        zoneId = "zone-a",
        nomZone = "Zone A",
        organisationId = "org-a",
        nomOrganisation = "Org A",
        caPem = CertificateChainValidator.toPem(listOf(pki.caCert)),
        caSha256 = CertificateChainValidator.sha256Certificat(pki.caCert),
        identiteMachine = identite,
        cnCertificat = KeyAliases.cnTls(identite),
        serveurInscriptionUrl = "https://gw.example:8443",
        typeClient = TypeClientZone.TELEPHONE,
        groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "controleur@serveur-a"),
        criticite = NiveauCriticite.STANDARD,
        acces = listOf(AccesPasserelle("gw.example", 8883, CheminLien.WAN_SANS_VPN, 1)),
        inscritLe = "2026-12-22T15:00:00Z",
    )

    private fun enveloppeAvecSaut(
        corpsBrut: String,
        auteur: TestPki.Issued,
        passerelle: TestPki.Issued,
        organisation: String,
        suivant: String,
        horodatage: Instant,
        nombreSauts: Int = 1,
        modifierPasserelleCn: String? = null,
    ): String {
        val sigAuteur = signer(auteur).run { update(EnveloppeMessage.octetsMessage(corpsBrut)); sign() }
        var sigPrec = sigAuteur
        val chemin = mutableListOf<Map<String, Any?>>()
        for (idx in 0 until nombreSauts) {
            val passerelleNom = modifierPasserelleCn ?: if (nombreSauts == 1) "passerelle-1" else "passerelle-${idx + 1}"
            val next = if (idx == nombreSauts - 1) suivant else "$organisation/passerelle-${idx + 2}"
            val sautBrut = CanonicalJson.compact(
                linkedMapOf(
                    "passerelle" to passerelleNom,
                    "organisation" to organisation,
                    "suivant" to next,
                    "horodatage" to LectureStricteProtocole.ecrireDateUtc(horodatage),
                )
            )
            val sigSaut = signer(passerelle).run { update(EnveloppeMessage.octetsSaut(corpsBrut, sigPrec, sautBrut)); sign() }
            chemin += linkedMapOf(
                "saut" to sautBrut,
                "cert_pem" to CertificateChainValidator.toPem(listOf(passerelle.certificate)),
                "sig" to Base64.getEncoder().encodeToString(sigSaut),
            )
            sigPrec = sigSaut
        }
        return CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "corps" to corpsBrut,
                "signature" to linkedMapOf(
                    "cert_pem" to CertificateChainValidator.toPem(listOf(auteur.certificate)),
                    "sig" to Base64.getEncoder().encodeToString(sigAuteur),
                ),
                "chemin" to chemin,
            )
        )
    }

    @Test
    fun lot4d1_ancienCheminDataFederationDisparaitEtOrdreProduitEnveloppeV1() {
        val ancienFichier = File("src/main/java/ca/technomagniaque/agentbus/federation/MetadonneesTraversee.kt")
        assertFalse("4d-1 : MetadonneesTraversee.kt (data.federation) doit disparaître", ancienFichier.exists())

        val pki = TestPki("CA Ordre", "Org Ordre")
        val identite = "mob-1"
        val zone = creerZone(pki, identite)
        val cleOrdres = pki.client(KeyAliases.cnOrdres(identite))
        val cleTls = pki.client(KeyAliases.cnTls(identite))
        val me = Address(BusProtocol.KIND, identite, "i1")
        val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)

        val envOrdre = OrdreSigne.build(me, "controleur@serveur-a", "Vérifier sauvegarde", zone, cleOrdres.certificate, signer(cleOrdres), now, "msg-0001")
        assertEquals(setOf("v", "corps", "signature", "chemin"), envOrdre.keys)
        assertEquals(emptyList<Any?>(), envOrdre["chemin"])
        val corpsOrdre = CanonicalJson.parseStrictObject(envOrdre["corps"] as String)
        assertNull("rien ne doit être ajouté dans donnees", corpsOrdre["donnees"])
        assertEquals("ordre", corpsOrdre["nature"])

        // Un ordre signé par la clé TLS est refusé
        assertThrows(IllegalArgumentException::class.java) {
            OrdreSigne.build(me, "controleur@serveur-a", "Vérifier sauvegarde", zone, cleTls.certificate, signer(cleTls), now, "msg-0002")
        }

        // Envoi d'une donnée avec la clé TLS (sans altérer donnees)
        val donneesPerso = linkedMapOf("temperature" to 21)
        val envDonneeJson = EnveloppeMessage.creerPourTelephone(
            id = "msg-0003",
            zone = zone,
            zoneDestination = "zone-b",
            nature = "donnee",
            sujet = "questions/etat",
            de = LectureStricteProtocole.lireAdresseStricte(me.toString(), "de"),
            vers = LectureStricteProtocole.lireAdresseStricte("agent@autre", "vers"),
            texte = "Salut ?",
            donnees = donneesPerso,
            certificat = cleTls.certificate,
            signature = signer(cleTls),
            maintenant = now,
        )
        val envDonnee = CanonicalJson.parseStrictObject(envDonneeJson)
        assertEquals(emptyList<Any?>(), envDonnee["chemin"])
        val corpsDonnee = CanonicalJson.parseStrictObject(envDonnee["corps"] as String)
        assertEquals("donnee", corpsDonnee["nature"])
        assertFalse((corpsDonnee["donnees"] as Map<*, *>).containsKey("federation"))
    }

    @Test
    fun lot4d1_busProtocolReconnaitAvisRefusPasserelleSansDroitLocal() {
        val avisJson = """{"v":1,"avis":{"id":"msg-0001","code":"droit_refuse","raison":"interdit"}}"""
        val me = Address("agent", "mobile-a", "inst1")
        val msg = BusProtocol.parseIncoming(me, "federation/v1/descente/telephone-mobile-a", avisJson.toByteArray(Charsets.UTF_8))
        assertNotNull("4d-1 : un avis de refus passerelle doit être lu et affiché", msg)
        assertTrue(msg!!.text.contains("droit_refuse"))
        assertNotNull(msg.avisRefus)
        assertEquals("msg-0001", msg.avisRefus!!.id)
    }

    @Test
    fun lot4d1_antiRejeuPersisteSurDisqueApresRedemarrageJusquaExpirePlus120s() {
        val fichierRejeu = File(dossierTemp.root, "rejeu.tsv")
        val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val expire = now.plusSeconds(300)

        val reg1 = RegistreAntiRejeu(fichierRejeu)
        reg1.verifierEtEnregistrer("org-a", "zone-a", "msg-abc-001", expire, now)

        // Simule un redémarrage complet avec une nouvelle instance lisant le même fichier
        val reg2 = RegistreAntiRejeu(fichierRejeu)
        val e1 = assertThrows(ErreurFederationProtocole::class.java) {
            reg2.verifierEtEnregistrer("org-a", "zone-a", "msg-abc-001", expire, now.plusSeconds(100))
        }
        assertEquals("rejeu", e1.code)

        // Dans la fenêtre de tolérance (+120 s), toujours bloqué
        val e2 = assertThrows(ErreurFederationProtocole::class.java) {
            reg2.verifierEtEnregistrer("org-a", "zone-a", "msg-abc-001", expire, expire.plusSeconds(120))
        }
        assertEquals("rejeu", e2.code)

        // Une autre organisation avec le même id n'est pas bloquée
        reg2.verifierEtEnregistrer("org-b", "zone-a", "msg-abc-001", expire, now.plusSeconds(10))

        // Une fois expire + 120 s dépassé, l'entrée est purgée
        reg2.verifierEtEnregistrer("org-a", "zone-a", "msg-abc-001", expire.plusSeconds(600), expire.plusSeconds(121))
    }

    @Test
    fun lot4d1_refusCommunsEtChezLeTelephoneSurEnveloppeRecue() {
        val pki = TestPki("CA Org A", "Org A")
        val zone = creerZone(pki, "mob-1")
        val confiance = ConfianceLocale.pourMaZone(zone)
        val kpTel2 = TestPki.ecKeyPair()
        val certTel2 = ca.technomagniaque.agentbus.provisionnement.ProtocoleInscriptionTest.emettreAvecOu(
            pki, "telephone-mob-2", "principal", kpTel2.public,
        )
        val emetteur = TestPki.Issued(kpTel2, certTel2)
        val passerelle = pki.client("passerelle-1")
        val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)

        fun faireCorps(
            id: String = "msg-0001",
            emis: Instant = now.minusSeconds(5),
            expire: Instant = now.plusSeconds(300),
            texte: String = "Bonjour",
        ): String = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "id" to id,
                "zone_origine" to "zone-a",
                "organisation" to "org-a",
                "zone_destination" to "zone-a",
                "nature" to "donnee",
                "sujet" to "info/test",
                "de" to "agent@mob-2/x1",
                "vers" to "agent@mob-1",
                "texte" to texte,
                "fil" to null,
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(emis),
                "expire" to LectureStricteProtocole.ecrireDateUtc(expire),
            )
        )

        // Dépasse 10 minutes
        val envDuree = enveloppeAvecSaut(
            faireCorps(expire = now.plusSeconds(700)), emetteur, passerelle, "org-a", "org-a/telephone-mob-1", now
        )
        assertEquals("duree_excessive", assertThrows(ErreurFederationProtocole::class.java) {
            EnveloppeMessage.verifierReceptionTelephone(envDuree, confiance, "org-a/telephone-mob-1", "zone-a", "org-a/passerelle-1", now)
        }.code)

        // Expiré au-delà des 120 s
        val envExpire = enveloppeAvecSaut(
            faireCorps(emis = now.minusSeconds(600), expire = now.minusSeconds(121)),
            emetteur, passerelle, "org-a", "org-a/telephone-mob-1", now,
        )
        assertEquals("expire", assertThrows(ErreurFederationProtocole::class.java) {
            EnveloppeMessage.verifierReceptionTelephone(envExpire, confiance, "org-a/telephone-mob-1", "zone-a", "org-a/passerelle-1", now)
        }.code)

        // Dans les 120 s de tolérance : passe
        val envTol = enveloppeAvecSaut(
            faireCorps(emis = now.minusSeconds(400), expire = now.minusSeconds(120)),
            emetteur, passerelle, "org-a", "org-a/telephone-mob-1", now,
        )
        val verifTol = EnveloppeMessage.verifierReceptionTelephone(envTol, confiance, "org-a/telephone-mob-1", "zone-a", "org-a/passerelle-1", now)
        assertTrue(verifTol.origineVerifiee)

        // Plus de 8 sauts -> trop_de_sauts
        val env9Sauts = enveloppeAvecSaut(faireCorps(), emetteur, passerelle, "org-a", "org-a/telephone-mob-1", now, nombreSauts = 9)
        assertEquals("trop_de_sauts", assertThrows(ErreurFederationProtocole::class.java) {
            EnveloppeMessage.verifierReceptionTelephone(env9Sauts, confiance, "org-a/telephone-mob-1", "zone-a", "org-a/passerelle-1", now)
        }.code)

        // Enveloppe > 60 Kio -> trop_gros
        val envTropGros = enveloppeAvecSaut(
            faireCorps(texte = "x".repeat(61 * 1024)), emetteur, passerelle, "org-a", "org-a/telephone-mob-1", now
        )
        assertEquals("trop_gros", assertThrows(ErreurFederationProtocole::class.java) {
            EnveloppeMessage.verifierReceptionTelephone(envTropGros, confiance, "org-a/telephone-mob-1", "zone-a", "org-a/passerelle-1", now)
        }.code)

        // Passerelle déjà présente dans le chemin -> boucle
        val envBoucle = enveloppeAvecSaut(
            faireCorps(), emetteur, passerelle, "org-a", "org-a/telephone-mob-1", now, nombreSauts = 2, modifierPasserelleCn = "passerelle-1"
        )
        assertEquals("boucle", assertThrows(ErreurFederationProtocole::class.java) {
            EnveloppeMessage.verifierReceptionTelephone(envBoucle, confiance, "org-a/telephone-mob-1", "zone-a", "org-a/passerelle-1", now)
        }.code)
    }
}
