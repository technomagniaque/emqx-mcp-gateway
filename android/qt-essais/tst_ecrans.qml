import QtQuick
import QtTest
import AgentBusQt

// Essais de l'interface sur ordinateur : navigation, listes vides, grand texte, clair et sombre.
Item {
    id: cadre
    width: 411
    height: 860

    Component { id: usine; Principal { anchors.fill: parent } }
    Component { id: usineInterrupteur; Interrupteur { text: "Option d'essai" } }
    SignalSpy { id: actions; signalName: "action" }
    SignalSpy { id: retours; signalName: "retourPossible" }
    SignalSpy { id: brouillons; signalName: "brouillonModifie" }

    TestCase {
        id: essai
        name: "Ecrans"
        when: windowShown

        property var principal: null

        function etat(changements) {
            const e = {
                v: 1,
                zone: { statut: "inscrite", nom: "Zone A", organisation: "Org A", identite: "mob-1", controleur: "claude@serveur-a", criticite: "standard", erreur: "" },
                connexion: { code: "connecte", adresse: "agent@mob-1/x", passerelle: "gw.exemple.org:8883", chiffrement: "TLSv1.3" },
                agents: { statut: "non_permise", liste: [] },
                cleOrdres: { code: "acceptee", libelle: "acceptée" },
                invitation: { phase: "repos", titre: "", resume: "", avertissement: "", message: "", numero: 0 },
                conversations: [], destinataires: [{ cle: "claude@serveur-a", zone: "", role: "controleur" }],
                envoi: { numero: 0, reussi: false, refus: "" }, alertes: [], application: { version: "0" },
                affichage: { sombre: false, echelleTexte: 1 }
            }
            return JSON.stringify(Object.assign(e, changements || {}))
        }
        function sansZone(invitation) {
            return etat({
                zone: { statut: "aucune", nom: "", organisation: "", identite: "", controleur: "", criticite: "", erreur: "" },
                connexion: { code: "sans_zone", adresse: "", passerelle: "", chiffrement: "" }, destinataires: [],
                invitation: Object.assign({ phase: "repos", titre: "", resume: "", avertissement: "", message: "", numero: 0 }, invitation || {})
            })
        }
        function conversation(textes) {
            return [{ cle: "claude@serveur-a", zone: "", apercu: "x", heure: "14:30", jour: "", peutRepondre: true, masques: 0,
                messages: textes.map((t, i) => ({ id: "m" + i, deMoi: i % 2 === 1, texte: t, heure: "14:3" + i, jour: "", mention: i % 2 ? "" : "[zone zone-a]", remise: i % 2 ? "remis" : "" })) }]
        }
        function trouver(nom) {
            const o = findChild(principal, nom)
            verify(o !== null, "élément absent : " + nom)
            return o
        }
        function appuyer(nom) {
            const o = trouver(nom)
            verify(o.visible, nom + " invisible")
            waitForPolish(principal.Window.window)
            const p = o.mapToItem(principal, o.width / 2, o.height / 2)
            verify(p.y > 0 && p.y < principal.height, nom + " hors de l'écran : " + p.y)
            mouseClick(o)
        }
        function derniere() { return JSON.parse(actions.signalArguments[actions.count - 1][0]) }

        function init() {
            principal = createTemporaryObject(usine, cadre)
            verify(principal !== null)
            for (const s of [actions, retours, brouillons]) { s.target = principal; s.clear() }
        }
        function cleanup() { cadre.width = 411; cadre.height = 860 }

        // Parcourt tout ce qui est visible : rien ne sort de la largeur, tout bouton fait 48 dp.
        function verifierMiseEnPage(contexte) {
            const pile = [principal]
            let boutons = 0
            while (pile.length) {
                const o = pile.pop()
                if (!o.visible) continue
                for (const c of o.children) pile.push(c)
                if (o.contentItem && o.contentItem !== o && o.contentItem.parent !== o) pile.push(o.contentItem)
                if (typeof o.clicked === "function" && o.down !== undefined) {
                    boutons++
                    verify(o.width >= 48 && o.height >= 48, contexte + " : zone tactile trop petite, " + o.width + "×" + o.height)
                }
                if (o.textFormat !== undefined && o.elide !== undefined && o.text !== "") {
                    const p = o.mapToItem(principal, 0, 0)
                    verify(p.x >= -0.5 && p.x + o.width <= principal.width + 0.5, contexte + " : texte hors de l'écran : " + o.text.slice(0, 40))
                    if (o.elide === Text.ElideNone && o.wrapMode !== Text.NoWrap)
                        verify(o.contentWidth <= o.width + 1, contexte + " : texte trop large : " + o.text.slice(0, 40))
                }
            }
            verify(boutons >= 3, contexte)
        }

        function test_01_rienAvantLePremierEtat() {
            principal.etatJson = "{coupé"
            verify(!principal.recu)
            principal.etatJson = '{"v":2}'
            verify(!principal.recu)
            principal.etatJson = etat()
            verify(principal.recu)
        }

        function test_02_navigation() {
            principal.etatJson = etat()
            compare(principal.page, "accueil")
            compare(findChild(principal, "onglet-rejoindre"), null)
            for (const p of ["messages", "reglages", "accueil"]) {
                appuyer("onglet-" + p)
                compare(principal.page, p)
            }
            principal.etatJson = sansZone()
            compare(principal.page, "rejoindre")
            verify(trouver("onglet-rejoindre").visible)
        }

        function test_02b_barreStable() {
            principal.etatJson = etat()
            waitForPolish(principal.Window.window)
            const libre = trouver("onglet-messages").implicitContentHeight
            appuyer("onglet-messages")
            waitForPolish(principal.Window.window)
            compare(trouver("onglet-messages").implicitContentHeight, libre)
            compare(trouver("onglet-accueil").implicitContentHeight, libre)
        }

        function test_03_retour() {
            principal.etatJson = etat()
            verify(!principal.peutReculer)
            appuyer("onglet-reglages")
            appuyer("licences")
            verifierMiseEnPage("licences")
            grabImage(principal).save("captures/licences.png")
            principal.demandeRetour = 1
            compare(principal.page, "reglages")
            principal.demandeRetour = 2
            compare(principal.page, "accueil")
            verify(!principal.peutReculer)
            compare(retours.signalArguments[retours.count - 1][0], false)
        }

        function test_04_etatsDeLaListeDAgents_data() {
            return [
                { tag: "vide", statut: "vide", texte: "Aucun agent n'est en ligne." },
                { tag: "nonRecue", statut: "non_recue", texte: "Liste pas encore reçue." },
                { tag: "nonPermise", statut: "non_permise", texte: "Votre zone ne donne pas cette liste aux téléphones. Vous pouvez quand même écrire à vos agents." }
            ]
        }
        function test_04_etatsDeLaListeDAgents(d) {
            principal.etatJson = etat({ agents: { statut: d.statut, liste: [] } })
            compare(trouver("etatAgents").text, d.texte)
        }

        function test_05_etatDeConnexionEcritEnMots() {
            for (const c of ["connecte", "en_cours", "coupe", "sans_reseau", "revoque", "sans_zone"]) {
                principal.etatJson = etat({ connexion: { code: c, adresse: "", passerelle: "", chiffrement: "" } })
                const t = trouver("etatConnexion").text
                verify(t !== "" && t !== c, c)
            }
        }

        function test_06_messagesVides() {
            principal.etatJson = etat()
            appuyer("onglet-messages")
            verify(trouver("listeVide").visible)
        }

        function test_07_envoiEtDoubleAppui() {
            principal.etatJson = etat()
            appuyer("onglet-messages")
            appuyer("nouveau")
            appuyer("destinataire")
            const saisie = trouver("saisie")
            saisie.text = "bonjour"
            appuyer("envoyer")
            appuyer("envoyer")
            compare(actions.count, 1)
            compare(derniere(), { v: 1, action: "envoyer_message", destinataire: "claude@serveur-a", texte: "bonjour", numero: 0 })
            compare(saisie.text, "bonjour", "le texte reste tant que l'envoi n'est pas accepté")
            principal.etatJson = etat({ envoi: { numero: 1, reussi: true, refus: "" }, conversations: conversation(["a", "bonjour"]) })
            compare(saisie.text, "")
            compare(trouver("fil").count, 2)
        }

        function test_08_envoiRefuseGardeLeTexte() {
            principal.etatJson = etat()
            appuyer("onglet-messages")
            appuyer("nouveau")
            appuyer("destinataire")
            trouver("saisie").text = "bonjour"
            appuyer("envoyer")
            principal.etatJson = etat({ envoi: { numero: 1, reussi: false, refus: "pas connecté" } })
            compare(trouver("saisie").text, "bonjour")
            verify(trouver("refusEnvoi").visible)
            appuyer("envoyer")
            compare(actions.count, 2)
            compare(derniere().numero, 1)
        }

        function test_09_balisesEnTexteBrut() {
            principal.etatJson = etat({ conversations: conversation(["<b>gras</b><img src='x'>"]) })
            appuyer("onglet-messages")
            findChild(principal, "fil").parent.parent.ouvrir("claude@serveur-a")
            tryVerify(() => findChild(principal, "texteBulle") !== null)
            const t = trouver("texteBulle")
            compare(t.textFormat, Text.PlainText)
            compare(t.text, "<b>gras</b><img src='x'>")
        }

        function test_10_codeEffaceApresUsage() {
            principal.etatJson = sansZone()
            appuyer("sansQr")
            trouver("adresse").text = "https://gw.exemple.org:8443"
            trouver("code").text = "ABCD-EFGH-JKMN-PQRS"
            appuyer("verifierCode")
            compare(derniere(), { v: 1, action: "verifier_code", adresse: "https://gw.exemple.org:8443", code: "ABCD-EFGH-JKMN-PQRS" })
            compare(trouver("code").text, "")
            for (let i = 0; i < brouillons.count; i++)
                verify(!brouillons.signalArguments[i][0].includes("ABCD"))
        }

        function test_11_apercuPuisRejoindre() {
            principal.etatJson = sansZone({ phase: "apercu", titre: "Rejoindre « Zone A »", resume: "Zone : zone-a", numero: 4 })
            appuyer("rejoindre")
            compare(derniere(), { v: 1, action: "rejoindre", numero: 4 })
            principal.etatJson = sansZone({ phase: "inscription", titre: "Rejoindre « Zone A »", resume: "Zone : zone-a", numero: 5 })
            verify(!trouver("rejoindre").enabled)
            principal.etatJson = etat()
            compare(principal.page, "accueil")
        }

        function test_12_brouillonRepris() {
            principal.brouillonInitial = JSON.stringify({ v: 1, page: "messages", conversation: "claude@serveur-a", texte: "commencé" })
            principal.etatJson = etat()
            compare(principal.page, "messages")
            compare(trouver("saisie").text, "commencé")
        }

        function test_13_actionsDesReglages() {
            principal.etatJson = etat()
            appuyer("onglet-reglages")
            appuyer("cleOrdres")
            compare(derniere().action, "ouvrir_cle_ordres")
            appuyer("ancienne")
            compare(derniere().action, "ouvrir_ancienne_interface")
        }

        function test_14_miseEnPage_data() {
            const cas = []
            for (const sombre of [false, true])
                for (const echelle of [1, 2])
                    for (const taille of [[411, 860], [860, 411], [320, 640]])
                        cas.push({ tag: (sombre ? "sombre" : "clair") + "-" + echelle * 100 + "-" + taille.join("x"), sombre: sombre, echelle: echelle, l: taille[0], h: taille[1] })
            return cas
        }
        function test_14_miseEnPage(d) {
            cadre.width = d.l
            cadre.height = d.h
            const affichage = { sombre: d.sombre, echelleTexte: d.echelle }
            const images = {
                rejoindre: JSON.parse(sansZone({ phase: "apercu", titre: "Rejoindre « Zone A » (Org A)", resume: "Zone : zone-a\nPasserelle : gw.exemple.org:8883", numero: 1 })),
                accueil: JSON.parse(etat({ alertes: [{ niveau: "attention", texte: "Aucune nouvelle liste de révocation depuis plus de 30 jours." }] })),
                messages: JSON.parse(etat({ conversations: conversation(["Bonjour, le rapport est prêt.", "Merci, je le lis ce soir.", "Un mot sans espace : " + "x".repeat(90)]) })),
                reglages: JSON.parse(etat())
            }
            for (const page in images) {
                principal.etatJson = JSON.stringify(Object.assign(images[page], { affichage: affichage }))
                appuyer("onglet-" + page)
                compare(principal.page, page)
                wait(50)
                verifierMiseEnPage(d.tag + " " + page)
                grabImage(principal).save("captures/" + page + "-" + d.tag + ".png")
                if (page === "messages") {
                    findChild(principal, "fil").parent.parent.ouvrir("claude@serveur-a")
                    wait(50)
                    verifierMiseEnPage(d.tag + " conversation")
                    grabImage(principal).save("captures/conversation-" + d.tag + ".png")
                    principal.reculer()
                }
            }
        }

        function test_15_interrupteurReserve() {
            const inter = createTemporaryObject(usineInterrupteur, cadre)
            verify(inter !== null)
            verify(inter.width >= 48 && inter.height >= 48, "zone tactile trop petite : " + inter.width + "×" + inter.height)
            compare(inter.Accessible.role, Accessible.CheckBox)
            compare(inter.Accessible.name, "Option d'essai")
            compare(inter.Accessible.checkable, true)
            compare(inter.Accessible.checked, false)
            mouseClick(inter)
            compare(inter.checked, true)
            compare(inter.Accessible.checked, true)
        }

        function verifierAccessibilite(contexte) {
            const pile = [principal]
            let titres = 0
            let boutons = 0
            let ongletsActifs = 0
            while (pile.length) {
                const o = pile.pop()
                if (!o.visible) continue
                for (const c of o.children) pile.push(c)
                if (o.contentItem && o.contentItem !== o && o.contentItem.parent !== o) pile.push(o.contentItem)
                if (o.Accessible && !o.Accessible.ignored) {
                    if (o.Accessible.role === Accessible.Heading) {
                        verify(o.Accessible.name !== "", contexte + " : titre sans nom accessible")
                        titres++
                    }
                    if (o.Accessible.role === Accessible.PageTab) {
                        verify(o.Accessible.name !== "", contexte + " : onglet sans nom accessible")
                        if (o.Accessible.selected) ongletsActifs++
                    }
                    if (o.Accessible.role === Accessible.AlertMessage) {
                        verify(o.Accessible.name !== "", contexte + " : bandeau sans nom accessible")
                        if (o.message !== undefined && o.message !== "")
                            verify(o.Accessible.name.includes(o.message), contexte + " : le bandeau doit inclure son message dans Accessible.name")
                    }
                }
                if (typeof o.clicked === "function" && o.down !== undefined) {
                    boutons++
                    verify(o.Accessible.name !== "", contexte + " : contrôle sans Accessible.name (" + o.objectName + ")")
                    if (o.ouvrable === false) {
                        compare(o.Accessible.role, Accessible.StaticText, contexte + " : ligne non ouvrable doit être StaticText (" + o.titre + ")")
                        if (o.description !== undefined && o.description !== "")
                            verify(o.Accessible.name.includes(o.description), contexte + " : ligne non ouvrable doit annoncer sa description")
                    } else if (o.Accessible.role !== Accessible.PageTab) {
                        compare(o.Accessible.role, Accessible.Button, contexte + " : bouton attendu (" + o.objectName + ")")
                        if (o.description !== undefined && o.description !== "")
                            verify(o.Accessible.name.includes(o.description), contexte + " : ligne ouvrable doit annoncer titre et description")
                    }
                }
            }
            verify(titres >= 1, contexte + " : au moins un titre Accessible.Heading attendu")
            verify(boutons >= 3, contexte + " : boutons accessibles attendus")
            compare(ongletsActifs, 1, contexte + " : exactement un onglet actif")
        }

        function test_16_accessibiliteTalkBackQuatreEcrans() {
            // 1) Écran Rejoindre : aperçu, avertissement, refus et saisie manuelle
            principal.etatJson = sansZone({
                phase: "apercu",
                titre: "Rejoindre « Zone A »",
                resume: "Zone : zone-a",
                avertissement: "Vérifiez l'empreinte",
                message: "Dernier essai refusé",
                numero: 2
            })
            waitForPolish(principal.Window.window)
            const barre = findChild(principal, "barreBas")
            verify(barre !== null, "barreBas objectName requis")
            compare(barre.Accessible.role, Accessible.PageTabList)
            verify(barre.Accessible.name !== "", "barreBas doit avoir un nom accessible")
            verifierAccessibilite("rejoindre-apercu")

            appuyer("sansQr")
            waitForPolish(principal.Window.window)
            verifierAccessibilite("rejoindre-saisie")
            for (const nom of ["adresse", "code", "lien"]) {
                const champ = trouver(nom)
                compare(champ.saisie.Accessible.role, Accessible.EditableText)
                verify(champ.saisie.Accessible.name !== "", nom + " sans nom accessible")
                verify(champ.saisie.Accessible.description !== "", nom + " sans description/exemple accessible")
            }

            // 2) Écran Accueil : connexion, alertes, liste d'agents groupée par agent
            principal.etatJson = etat({
                agents: { statut: "recue", liste: [{ adresse: "agent@serveur-b/1", presence: "en ligne" }] },
                alertes: [{ niveau: "attention", texte: "Alerte de test" }]
            })
            waitForPolish(principal.Window.window)
            verifierAccessibilite("accueil")
            const ligneAgent = trouver("ligneAgent-0")
            compare(ligneAgent.Accessible.role, Accessible.StaticText)
            verify(ligneAgent.Accessible.name.includes("agent@serveur-b/1") && ligneAgent.Accessible.name.includes("en ligne"))

            // 3) Écran Messages : liste, choix du destinataire, conversation
            principal.etatJson = etat({ conversations: conversation(["Salut", "Réponse locale"]) })
            appuyer("onglet-messages")
            waitForPolish(principal.Window.window)
            verifierAccessibilite("messages-liste")

            appuyer("nouveau")
            waitForPolish(principal.Window.window)
            verifierAccessibilite("messages-choix")
            appuyer("destinataire")
            waitForPolish(principal.Window.window)
            verifierAccessibilite("messages-conversation")
            const fil = trouver("fil")
            compare(fil.Accessible.role, Accessible.List)
            verify(fil.Accessible.name !== "")
            // Bulle sans mention (deMoi: true) : pas de ". " final parasite
            tryVerify(() => fil.count === 2)
            const bulleSortante = fil.itemAtIndex(0)
            verify(bulleSortante !== null)
            verify(!bulleSortante.Accessible.name.endsWith(". "), "bulle sans mention ne doit pas finir par '. ' : " + bulleSortante.Accessible.name)
            principal.reculer()

            // 4) Écran Réglages (avec et sans zone) + Licences
            appuyer("onglet-reglages")
            waitForPolish(principal.Window.window)
            verifierAccessibilite("reglages-inscrit")
            appuyer("licences")
            waitForPolish(principal.Window.window)
            verifierAccessibilite("licences")
            principal.reculer()

            principal.etatJson = sansZone()
            appuyer("onglet-reglages")
            waitForPolish(principal.Window.window)
            verifierAccessibilite("reglages-sans-zone")
        }

        function test_17_entreesHostilesEtIpv6() {
            failOnWarning(/TypeError/)
            // JSON tronqués ou incomplets portant v: 1 ne doivent ni planter ni marquer recu=true
            principal.etatJson = '{"v":1}'
            verify(!principal.recu)
            principal.etatJson = '{"v":1,"zone":{"statut":"inscrite"}}'
            verify(!principal.recu)

            // IPv6 sur l'écran Rejoindre (URL littérale entre crochets)
            principal.etatJson = sansZone()
            verify(principal.recu)
            appuyer("sansQr")
            trouver("adresse").text = "https://[2001:db8::1]:8443"
            trouver("code").text = "ABCD-EFGH-JKMN-PQRS"
            appuyer("verifierCode")
            compare(derniere(), { v: 1, action: "verifier_code", adresse: "https://[2001:db8::1]:8443", code: "ABCD-EFGH-JKMN-PQRS" })
            compare(trouver("code").text, "")

            // Réseau coupé + passerelle IPv6 sur l'écran Accueil
            principal.etatJson = etat({
                connexion: { code: "sans_reseau", adresse: "agent@mob-1/x", passerelle: "[2001:db8::1]:8883", chiffrement: "TLSv1.3 (IPv6)" },
                agents: { statut: "non_recue", liste: [] }
            })
            compare(principal.page, "accueil")
            compare(trouver("etatConnexion").text, "Pas de réseau")
            compare(trouver("etatAgents").text, "Liste pas encore reçue.")
            waitForPolish(principal.Window.window)
            verifierMiseEnPage("ipv6-sans-reseau")
        }

        function test_18_brouillonTronqueEtClavierOccupe() {
            failOnWarning(/TypeError|Cannot assign/)
            // Brouillon JSON tronqué portant v: 1 sans champs chaîne ne doit pas planter ni ouvrir de conversation
            principal.brouillonInitial = '{"v":1}'
            principal.etatJson = etat()
            compare(principal.page, "accueil")
            compare(findChild(principal, "fil").parent.parent.ouverte, "")

            // Pendant une vérification en cours (occupe=true), Entrée dans champCode/champLien ne doit rien envoyer ni effacer
            principal.etatJson = sansZone({ phase: "verification", numero: 1 })
            appuyer("sansQr")
            actions.clear()
            trouver("adresse").text = "https://[2001:db8::1]:8443"
            trouver("code").text = "ABCD-EFGH-JKMN-PQRS"
            trouver("code").valide()
            compare(actions.count, 0, "aucune action ne doit partir pendant phase=verification")
            compare(trouver("code").text, "ABCD-EFGH-JKMN-PQRS", "le code ne doit pas être effacé tant qu'aucune action n'est partie")

            trouver("lien").text = "https://[2001:db8::1]:8443/join#d=test"
            trouver("lien").valide()
            compare(actions.count, 0, "aucune action lien ne doit partir pendant phase=verification")
            compare(trouver("lien").text, "https://[2001:db8::1]:8443/join#d=test")
        }
    }
}
