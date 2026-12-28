package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.OrdreSigne
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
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

    private fun creerZone(pki: TestPki, identite: String = "mob-1", pkiHorsLigne: TestPki = TestPki("CA HL Org A", "Org A")): MaZone = MaZone(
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
        confianceJson = TestPki.confianceJsonPourTest("org-a", "zone-a", "controleur@serveur-a", "standard", pki.caCert, pkiHorsLigne.caCert),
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
        val pkiHl = TestPki("CA HL Org A", "Org A")
        val zone = creerZone(pki, "mob-1", pkiHl)
        val confiance = zone.confianceLocale()
        val kpTel2 = TestPki.ecKeyPair()
        val certTel2 = ca.technomagniaque.agentbus.provisionnement.ProtocoleInscriptionTest.emettreAvecOu(
            pki, "telephone-mob-2", "principal", kpTel2.public,
        )
        val emetteur = TestPki.Issued(kpTel2, certTel2)
        val passerelle = pkiHl.client("passerelle-1")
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

    @Test
    fun a44_zoneConfigureeRefuseAncienFormatPlatEtFiltreAvisNonEnvoyes() {
        val pki = TestPki("CA A44", "Org A44")
        val zone = creerZone(pki, "mobile-a")
        val confiance = zone.confianceLocale()
        val me = Address(BusProtocol.KIND, "mobile-a", "inst1")

        // Avec une zone configurée, un ancien message simple non enveloppé doit être refusé
        val plat = """{"id":"m-plat","from":"agent@hote/1","to":"$me","text":"faux message","thread":"t","reply_to":null,"data":null,"sent_at":"2026-12-22T21:00:00+00:00"}"""
        var codeRejet: String? = null
        val msgPlat = BusProtocol.parseIncoming(
            me = me,
            topic = "federation/v1/descente/${zone.cnCertificat}",
            payload = plat.toByteArray(Charsets.UTF_8),
            zone = zone,
            confiance = confiance,
            onRejetEnveloppe = { codeRejet = it.code },
        )
        assertNull("A44 : avec une zone configurée, un ancien message plat doit être refusé", msgPlat)
        assertNotNull("A44 : un rejet explicite doit être remonté", codeRejet)

        // Un avis de refus pour un id que le téléphone n'a pas envoyé récemment doit être rejeté
        val avisInconnu = """{"v":1,"avis":{"id":"msg-inconnu-99","code":"droit_refuse","raison":"interdit"}}"""
        var codeRejetAvis: String? = null
        val msgAvisInconnu = BusProtocol.parseIncoming(
            me = me,
            topic = "federation/v1/descente/${zone.cnCertificat}",
            payload = avisInconnu.toByteArray(Charsets.UTF_8),
            zone = zone,
            confiance = confiance,
            onRejetEnveloppe = { codeRejetAvis = it.code },
            estMessageEnvoyeRecemment = { it == "msg-envoye-1" },
        )
        assertNull("A44 : un avis non sollicité doit être ignoré", msgAvisInconnu)
        assertEquals("avis_non_sollicite", codeRejetAvis)

        // En revanche un avis répondant à un message envoyé récemment est affiché
        val avisSollicite = """{"v":1,"avis":{"id":"msg-envoye-1","code":"droit_refuse","raison":"interdit"}}"""
        val msgAvisOk = BusProtocol.parseIncoming(
            me = me,
            topic = "federation/v1/descente/${zone.cnCertificat}",
            payload = avisSollicite.toByteArray(Charsets.UTF_8),
            zone = zone,
            confiance = confiance,
            estMessageEnvoyeRecemment = { it == "msg-envoye-1" },
        )
        assertNotNull("A44 : un avis pour un message envoyé récemment doit être affiché", msgAvisOk)
        assertEquals("msg-envoye-1", msgAvisOk!!.avisRefus?.id)
    }

    @Test
    fun a45_avisMalFormeEtDisquePleinNePlantentPasEtNePolluentPasMemoire() {
        val pki = TestPki("CA A45", "Org A45")
        val zone = creerZone(pki, "mobile-a")
        val confiance = zone.confianceLocale()
        val me = Address(BusProtocol.KIND, "mobile-a", "inst1")

        // 1) Avis mal formé (version 2 ou champ manquant) -> ne doit pas lever d'exception hors try !
        val avisMalForme = """{"v":2,"avis":{"id":"court"}}"""
        var codeRejetAvis: String? = null
        val msgAvis = BusProtocol.parseIncoming(
            me = me,
            topic = "federation/v1/descente/${zone.cnCertificat}",
            payload = avisMalForme.toByteArray(Charsets.UTF_8),
            zone = zone,
            confiance = confiance,
            onRejetEnveloppe = { codeRejetAvis = it.code },
        )
        assertNull(msgAvis)
        assertNotNull("A45 : un avis mal formé doit être attrapé et signalé sans crash", codeRejetAvis)

        // 2) Disque plein / erreur I/O dans RegistreAntiRejeu : lève ErreurFederationProtocole sans laisser en mémoire
        val fichierBloquant = dossierTemp.newFile("bloque-rejeu")
        val regPlein = RegistreAntiRejeu(File(fichierBloquant, "rejeu.tsv"))
        val now = Instant.now()
        val exp = now.plusSeconds(300)
        val errDisque = assertThrows(ErreurFederationProtocole::class.java) {
            regPlein.verifierEtEnregistrer("org-a", "zone-a", "msg-disque-1", exp, now)
        }
        assertEquals("stockage_indisponible", errDisque.code)
        assertEquals("A45 : rien ne doit rester en mémoire si l'écriture disque échoue", 0, regPlein.tailleActuelle())

        // 3) BusClient.onPublish ne plante ni sur avis mal formé, ni sur disque plein, et déduplique par (org, zoneOrigine, id)
        var dernierEtat = BusState()
        val etats = mutableListOf<BusState>()
        val client = BusClient(
            ca = pki.caCert,
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = { st -> dernierEtat = st; etats += st },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("hors-ligne") },
            zone = zone,
            confiance = confiance,
            antiRejeu = regPlein,
        )
        val topic = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        client.traiterPublicationPourTest(
            Mqtt5Publish.builder().topic(topic).payload(avisMalForme.toByteArray(Charsets.UTF_8)).build()
        )
        assertNotNull("A45 : l'erreur d'avis mal formé doit remonter dans lastError sans crash", dernierEtat.lastError)

        // Même id provenant de deux zones d'origine distinctes : aucun des deux ne doit être écarté par seen
        val zoneA45 = creerZone(pki, "mobile-a")
        val passerelle = pki.client("passerelle-1")
        val kpA = TestPki.ecKeyPair()
        val certA = ca.technomagniaque.agentbus.provisionnement.ProtocoleInscriptionTest.emettreAvecOu(
            pki, "telephone-emetteur-a", "principal", kpA.public,
        )
        val emetteurA = TestPki.Issued(kpA, certA)
        val kpB = TestPki.ecKeyPair()
        val certB = ca.technomagniaque.agentbus.provisionnement.ProtocoleInscriptionTest.emettreAvecOu(
            pki, "telephone-emetteur-b", "principal", kpB.public,
        )
        val emetteurB = TestPki.Issued(kpB, certB)
        val clientSansDisqueBloquant = BusClient(
            ca = pki.caCert,
            identiteMachine = zoneA45.identiteMachine,
            instance = "inst1",
            listener = { st -> dernierEtat = st },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("hors-ligne") },
            zone = zoneA45,
            confiance = ConfianceLocale(
                organisations = mapOf("org-a" to OrganisationConfiance(listOf(pki.caCert), emptyList(), false)),
                zones = mapOf(
                    "zone-a" to ZoneConfiance(listOf("org-a"), "standard", emptyMap()),
                    "zone-b" to ZoneConfiance(listOf("org-a"), "standard", emptyMap()),
                ),
                certificatsRevoques = emptySet(),
            ),
            antiRejeu = RegistreAntiRejeu(),
        )
        fun corpsEnv(zoneOrig: String, orgOrig: String, emetteurAddr: String): String = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "id" to "id-commun-01",
                "zone_origine" to zoneOrig,
                "organisation" to orgOrig,
                "zone_destination" to "zone-a",
                "nature" to "donnee",
                "sujet" to "info/test",
                "de" to emetteurAddr,
                "vers" to "agent@mobile-a",
                "texte" to "bonjour depuis $orgOrig/$zoneOrig",
                "fil" to null,
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "expire" to LectureStricteProtocole.ecrireDateUtc(exp),
            )
        )
        val envA = enveloppeAvecSaut(
            corpsEnv("zone-a", "org-a", "agent@emetteur-a/1"),
            auteur = emetteurA,
            passerelle = passerelle,
            organisation = "org-a",
            suivant = "org-a/telephone-mobile-a",
            horodatage = now,
        )
        val envB = enveloppeAvecSaut(
            corpsEnv("zone-b", "org-a", "agent@emetteur-b/1"),
            auteur = emetteurB,
            passerelle = passerelle,
            organisation = "org-a",
            suivant = "org-a/telephone-mobile-a",
            horodatage = now,
        )
        clientSansDisqueBloquant.traiterPublicationPourTest(
            Mqtt5Publish.builder().topic(topic).payload(envA.toByteArray(Charsets.UTF_8)).build(),
            deposantConnexion = "org-a/passerelle-1",
        )
        clientSansDisqueBloquant.traiterPublicationPourTest(
            Mqtt5Publish.builder().topic(topic).payload(envB.toByteArray(Charsets.UTF_8)).build(),
            deposantConnexion = "org-a/passerelle-1",
        )
        assertEquals("A45 : seen doit distinguer deux zones d'origine ayant le même id (err=${dernierEtat.lastError})", 2, dernierEtat.inbox.size)
    }
}
