package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import ca.technomagniaque.agentbus.assistant.CapacitesAndroid
import ca.technomagniaque.agentbus.assistant.CatalogueOutilsFerme
import ca.technomagniaque.agentbus.assistant.GestionnairePremierPlan
import ca.technomagniaque.agentbus.assistant.PontBusAssistant
import ca.technomagniaque.agentbus.assistant.ResultatEnvoiQuestion
import ca.technomagniaque.agentbus.assistant.ResultatOutil
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.OrdreSigne
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.ZoneIllisibleException
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.provisionnement.AndroidAttestationAppareil
import ca.technomagniaque.agentbus.provisionnement.AndroidFournisseurCles
import ca.technomagniaque.agentbus.provisionnement.ApercuInvitationHumain
import ca.technomagniaque.agentbus.provisionnement.ClientHttpsTls13
import ca.technomagniaque.agentbus.provisionnement.ClientInscription
import ca.technomagniaque.agentbus.provisionnement.ControleurInvitation
import ca.technomagniaque.agentbus.provisionnement.DecisionRenouvellement
import ca.technomagniaque.agentbus.provisionnement.PlanificateurWorkManager
import ca.technomagniaque.agentbus.provisionnement.RenouvellementWorker
import ca.technomagniaque.agentbus.provisionnement.ResultatOuvertureControleur
import ca.technomagniaque.agentbus.provisionnement.ResultatRejoindreControleur
import ca.technomagniaque.agentbus.provisionnement.ResultatRenouvellement
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant

/**
 * Écran produit neutre :
 * - tant qu'aucune zone n'est jointe, affiche uniquement « Rejoindre une zone » en phrases simples ;
 * - une fois inscrit dans la zone du propriétaire, affiche le bus et l'action confirmée « Quitter cette zone ».
 */
open class MainActivity : AppCompatActivity() {

    companion object {
        const val ACTION_PREPARER_ORDRE_BIOMETRIQUE = "ca.technomagniaque.agentbus.action.PREPARER_ORDRE_BIOMETRIQUE"
        const val EXTRA_ORDRE_JETON = "ordre_jeton"
        private const val CLE_ETAT_ORDRE_DEST = "ordre_assistant_dest"
        private const val CLE_ETAT_ORDRE_TEXTE = "ordre_assistant_texte"
        private const val CLE_ETAT_ORDRE_STATUT = "ordre_assistant_statut"
        const val MESSAGE_CLE_ORDRES_INVALIDEE =
            "Vos ordres sont coupés, demandez une nouvelle invitation."
        const val MESSAGE_ORDRE_NON_CONFIRME =
            "Envoi non confirmé, il peut encore arriver — attendez la confirmation, un avis ou l'expiration avant de signer de nouveau."

        fun formaterOrdreEnAttente(
            expireA: Instant,
            zoneId: java.time.ZoneId = java.time.ZoneId.systemDefault(),
        ): String {
            val hhmm = java.time.format.DateTimeFormatter.ofPattern("HH:mm").withZone(zoneId).format(expireA)
            return "Ordre en attente : il repartira tout seul jusqu'à $hhmm, ne le signez pas de nouveau."
        }

        private val FORMAT_RECEPTION_LOCAL = java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")

        fun formaterHeureReceptionLocale(
            iso: String,
            zoneId: java.time.ZoneId = java.time.ZoneId.systemDefault(),
        ): String {
            val instant = runCatching { Instant.parse(iso) }.getOrNull()
                ?: runCatching { java.time.OffsetDateTime.parse(iso).toInstant() }.getOrNull()
                ?: return iso
            return FORMAT_RECEPTION_LOCAL.withZone(zoneId).format(instant)
        }

        const val TEXTE_AGENTS_VIDE = "Aucun agent n'est en ligne."
        const val TEXTE_AGENTS_NON_RECUE = "Liste pas encore reçue."
        const val TEXTE_AGENTS_NON_PERMISE =
            "Votre zone ne donne pas cette liste aux téléphones. Vous pouvez quand même écrire à vos agents."

        fun formaterAgentsEnLigne(s: BusState): String = when {
            s.statutListeAgents == ca.technomagniaque.agentbus.mqtt.StatutListeAgents.NON_PERMISE -> TEXTE_AGENTS_NON_PERMISE
            s.connection != "connecté" -> TEXTE_AGENTS_NON_RECUE
            s.statutListeAgents == ca.technomagniaque.agentbus.mqtt.StatutListeAgents.NON_RECUE && s.agents.isEmpty() ->
                TEXTE_AGENTS_NON_RECUE
            s.agents.isEmpty() -> TEXTE_AGENTS_VIDE
            else -> s.agents.joinToString("\n") { "• ${it.address}  ${it.status}" }
        }

        fun formaterOrdreSansAvis(
            expireA: Instant,
            zoneId: java.time.ZoneId = java.time.ZoneId.systemDefault(),
        ): String {
            val hhmm = java.time.format.DateTimeFormatter.ofPattern("HH:mm").withZone(zoneId).format(expireA)
            return "Ordre envoyé, pas encore confirmé par la passerelle (en attente jusqu'à $hhmm)."
        }
    }

    private lateinit var joinSection: LinearLayout
    private lateinit var zoneSection: LinearLayout
    private lateinit var simpleStatus: TextView
    private lateinit var simpleInviteInput: EditText
    private lateinit var manualServerInput: EditText
    private lateinit var manualCodeInput: EditText
    private lateinit var joinButton: Button
    private lateinit var resetCorruptedZoneButton: Button

    private lateinit var zoneHeader: TextView
    private lateinit var status: TextView
    private lateinit var agents: TextView
    private lateinit var inbox: TextView
    private lateinit var to: EditText
    private lateinit var text: EditText
    private lateinit var zoneCibleInput: EditText
    private lateinit var sujetInput: EditText
    private lateinit var orderTo: EditText
    private lateinit var orderText: EditText
    private lateinit var orderStatus: TextView
    private lateinit var abandonOrderButton: Button
    private lateinit var aiStatus: TextView
    private var ordreEnAttenteCourantId: String? = null

    private val clientInscription: ClientInscription by lazy { creerClientInscription() }
    private val controleurInvitation: ControleurInvitation by lazy { ControleurInvitation(clientInscription) }
    private val premierPlan = GestionnairePremierPlan()
    private var zoneCourante: MaZone? = null
    private var zoneIllisible = false
    private var dernierAvisRemplacantPropose: String? = null
    private var demandeOrdreEnAttenteDest: String? = null
    private var demandeOrdreEnAttenteTexte: String? = null

    private val qrLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            val scanned = res.data?.getStringExtra(QrScannerActivity.EXTRA_QR_TEXTE)?.trim().orEmpty()
            if (scanned.isNotEmpty()) analyserEtAfficherInvitation(scanned)
        }
    }

    private fun creerClientInscription(): ClientInscription {
        val km by lazy { KeystoreManager() }
        return ClientInscription(
            transport = ClientHttpsTls13(),
            fournisseurClesParMachine = { machine -> AndroidFournisseurCles(applicationContext, machine, km) },
            fournisseurAttestationParMachine = { AndroidAttestationAppareil(km) },
            planificateur = PlanificateurWorkManager(applicationContext),
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (12 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
        fun label(t: String) = TextView(this).apply { text = t; textSize = 16f; setPadding(0, pad, 0, 0) }

        joinSection = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        simpleStatus = TextView(this).apply {
            text = "Scannez le code QR d'invitation avec l'application, ou saisissez l'adresse et le code reçus."
        }
        val scanQrButton = Button(this).apply {
            text = "Scanner un QR code"
            setOnClickListener { qrLauncher.launch(Intent(this@MainActivity, QrScannerActivity::class.java)) }
        }
        simpleInviteInput = EditText(this).apply {
            hint = "Lien d'invitation (https://…/join#d=…)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        }
        val verifierInvitation = Button(this).apply {
            text = "Vérifier le lien"
            setOnClickListener { onAnalyserInvitationSimple() }
        }
        manualServerInput = EditText(this).apply {
            hint = "Adresse de la passerelle (https://hote:8443)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        }
        manualCodeInput = EditText(this).apply {
            hint = "Code à 16 caractères (ABCD-EFGH-JKMN-PQRS)"
            inputType = InputType.TYPE_CLASS_TEXT
        }
        val verifierSaisieManuelle = Button(this).apply {
            text = "Vérifier l'adresse et le code"
            setOnClickListener { onVerifierSaisieManuelle() }
        }
        joinButton = Button(this).apply {
            text = "Rejoindre"
            isEnabled = false
            setOnClickListener { onConfirmerRejoindre() }
        }
        resetCorruptedZoneButton = Button(this).apply {
            text = "Effacer et recommencer"
            visibility = View.GONE
            setOnClickListener { onDemanderEffacerZoneIllisible() }
        }
        joinSection.addView(label("Rejoindre une zone"))
        joinSection.addView(simpleStatus)
        joinSection.addView(scanQrButton)
        joinSection.addView(simpleInviteInput)
        joinSection.addView(verifierInvitation)
        joinSection.addView(manualServerInput)
        joinSection.addView(manualCodeInput)
        joinSection.addView(verifierSaisieManuelle)
        joinSection.addView(joinButton)
        joinSection.addView(resetCorruptedZoneButton)

        zoneSection = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        zoneHeader = TextView(this).apply { textSize = 15f }
        status = TextView(this).apply { textSize = 15f }
        agents = TextView(this)
        to = EditText(this).apply { hint = "destinataire (kind@host/instance)"; inputType = InputType.TYPE_CLASS_TEXT }
        text = EditText(this).apply { hint = "message"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE }
        zoneCibleInput = EditText(this).apply { hint = "Zone cible (facultatif)"; inputType = InputType.TYPE_CLASS_TEXT }
        sujetInput = EditText(this).apply { hint = "Sujet (facultatif)"; inputType = InputType.TYPE_CLASS_TEXT }
        val optionsAvanceesPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(zoneCibleInput)
            addView(sujetInput)
        }
        val toggleOptionsAvancees = Button(this).apply {
            text = "Options avancées"
            setOnClickListener {
                optionsAvanceesPanel.visibility = if (optionsAvanceesPanel.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            }
        }
        val send = Button(this).apply { text = "Envoyer"; setOnClickListener { onSend() } }
        inbox = TextView(this).apply { setTextIsSelectable(true) }
        orderTo = EditText(this).apply { hint = "contrôleur de votre groupe"; inputType = InputType.TYPE_CLASS_TEXT }
        orderText = EditText(this).apply { hint = "ordre pour votre contrôleur"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE }
        orderStatus = TextView(this).apply { text = "Signé par la clé matérielle d'ordres (empreinte à chaque ordre)." }
        abandonOrderButton = Button(this).apply {
            text = "Abandonner cet ordre"
            visibility = View.GONE
            setOnClickListener { onAbandonnerOrdreEnAttente() }
        }
        val sendOrder = Button(this).apply { text = "Signer (empreinte) et envoyer l'ordre"; setOnClickListener { onSendOrder() } }
        aiStatus = TextView(this)
        val maCleOrdresButton = Button(this).apply {
            text = "Ma clé d'ordres"
            setOnClickListener { startActivity(Intent(this@MainActivity, MaCleOrdresActivity::class.java)) }
        }
        val testerOutils = Button(this).apply { text = "Vérifier l'assistant Gemini & ma zone"; setOnClickListener { onCheckAssistant() } }
        val quitterZoneButton = Button(this).apply { text = "Quitter cette zone"; setOnClickListener { onDemanderQuitterZone() } }

        zoneSection.addView(label("Ma zone")); zoneSection.addView(zoneHeader); zoneSection.addView(maCleOrdresButton)
        zoneSection.addView(label("Connexion")); zoneSection.addView(status)
        zoneSection.addView(label("Agents en ligne")); zoneSection.addView(agents)
        zoneSection.addView(label("Envoyer un message")); zoneSection.addView(to); zoneSection.addView(text); zoneSection.addView(toggleOptionsAvancees); zoneSection.addView(optionsAvanceesPanel); zoneSection.addView(send)
        zoneSection.addView(label("Ordre signé (biométrie)")); zoneSection.addView(orderStatus); zoneSection.addView(abandonOrderButton); zoneSection.addView(orderTo); zoneSection.addView(orderText); zoneSection.addView(sendOrder)
        zoneSection.addView(label("Boîte de réception")); zoneSection.addView(inbox)
        zoneSection.addView(label("Assistant Gemini & AppFunctions")); zoneSection.addView(aiStatus); zoneSection.addView(testerOutils)
        zoneSection.addView(label("Gestion de la zone")); zoneSection.addView(quitterZoneButton)

        root.addView(joinSection)
        root.addView(zoneSection)
        val scroll = ScrollView(this).apply { addView(root, MATCH_PARENT, WRAP_CONTENT) }
        setContentView(scroll)
        MargesEcran.appliquerSurScroll(this, scroll)

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }

        actualiserEtatZone()
        restaurerEtatInvitation(savedInstanceState)
        restaurerEtatOrdre(savedInstanceState)
        traiterIntentInvitation(intent, estRecreation = savedInstanceState != null)
        traiterIntentOrdreAssistant(intent, estRecreation = savedInstanceState != null)

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                BusService.state.collect { render(it) }
            }
        }
    }

    private fun actualiserEtatZone() {
        val (zone, erreur) = try {
            MaZoneStore(this).charger() to null
        } catch (e: ZoneIllisibleException) {
            null to (e.message ?: "configuration de zone illisible")
        }
        zoneCourante = zone
        zoneIllisible = erreur != null
        if (zone == null) {
            joinSection.visibility = View.VISIBLE
            zoneSection.visibility = View.GONE
            if (erreur != null) {
                joinButton.isEnabled = false
                resetCorruptedZoneButton.visibility = View.VISIBLE
                simpleStatus.text = "ERREUR : $erreur\nLe fichier a été conservé tel quel. " +
                    "Appuyez sur « Effacer et recommencer » pour supprimer la configuration endommagée et toutes les clés de l'application."
            } else {
                resetCorruptedZoneButton.visibility = View.GONE
            }
        } else {
            resetCorruptedZoneButton.visibility = View.GONE
            joinSection.visibility = View.GONE
            zoneSection.visibility = View.VISIBLE
            zoneHeader.text = formaterEnteteZone(zone, BusService.state.value.statutCleOrdres)
            if (orderTo.text.isBlank()) {
                orderTo.setText(zone.groupe.controleurAdresse)
            }
            PlanificateurWorkManager(applicationContext).assurerTachePeriodique()
            BusService.start(this)
            refreshAssistant()
            verifierRenouvellementSilencieux(zone)
        }
    }

    private fun verifierRenouvellementSilencieux(zone: MaZone) {
        lifecycleScope.launch {
            val (res, decision) = withContext(Dispatchers.IO) {
                val km = KeystoreManager()
                val expMin = listOf(zone.aliasCleTls, zone.aliasCleOrdres)
                    .filter { km.exists(it) }
                    .mapNotNull { runCatching { km.certificateChain(it).firstOrNull()?.notAfter?.toInstant() }.getOrNull() }
                    .minOrNull()
                val resultat = if (!km.exists(zone.aliasCleTls) || !km.exists(zone.aliasCleOrdres)) {
                    ResultatRenouvellement.Refus(
                        ca.technomagniaque.agentbus.provisionnement.ErreursInscription.expliquer(
                            "cle_refusee",
                            "clé matérielle absente du Keystore",
                        ),
                        "clé absente",
                        estDefinitif = true,
                    )
                } else {
                    val identite = runCatching { km.tlsIdentity(zone.aliasCleTls) }.getOrNull()
                    runCatching {
                        val confianceActive = RenouvellementWorker.chargerConfianceActive(applicationContext, zone)
                        clientInscription.renouvelerSiNecessaire(zone, identite, confianceActive)
                    }
                        .getOrElse { e ->
                            ResultatRenouvellement.Refus(
                                ca.technomagniaque.agentbus.provisionnement.ErreursInscription.expliquer(
                                    "erreur_interne",
                                    e.message ?: e::class.java.simpleName,
                                ),
                                e.message ?: "erreur interne",
                            )
                        }
                }
                resultat to DecisionRenouvellement.evaluer(resultat, expMin, Instant.now())
            }
            val planif = PlanificateurWorkManager(applicationContext)
            if (res is ResultatRenouvellement.AJour) {
                planif.marquerRefusDefinitifNotifie(false)
            }
            if (decision.alerteTitre != null && decision.alerteMessage != null) {
                if (decision.supprimerTachePeriodique) {
                    if (!planif.refusDefinitifDejaNotifie()) {
                        planif.marquerRefusDefinitifNotifie(true)
                        RenouvellementWorker.notifierAlerte(applicationContext, decision.alerteTitre, decision.alerteMessage)
                        toast(decision.alerteTitre)
                    }
                    planif.annulerTachePeriodique()
                } else {
                    RenouvellementWorker.notifierAlerte(applicationContext, decision.alerteTitre, decision.alerteMessage)
                    toast(decision.alerteTitre)
                }
            } else if (res is ResultatRenouvellement.Suspendu) {
                toast(res.erreur.texteComplet)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        traiterIntentInvitation(intent, estRecreation = false)
        traiterIntentOrdreAssistant(intent, estRecreation = false)
    }

    private fun traiterIntentOrdreAssistant(intent: Intent?, estRecreation: Boolean) {
        if (estRecreation || intent?.action != ACTION_PREPARER_ORDRE_BIOMETRIQUE) return
        val jeton = intent.getStringExtra(EXTRA_ORDRE_JETON)
        intent.removeExtra(EXTRA_ORDRE_JETON)
        if (jeton.isNullOrBlank()) return
        val demande = when (val res = ca.technomagniaque.agentbus.assistant.RegistreDemandesOrdre.consommerAvecRaison(jeton)) {
            is ca.technomagniaque.agentbus.assistant.RegistreDemandesOrdre.ResultatConsommation.Valide -> {
                ca.technomagniaque.agentbus.assistant.NotificationsDemandeOrdre.annulerNotificationOrdre(this)
                res.demande
            }
            ca.technomagniaque.agentbus.assistant.RegistreDemandesOrdre.ResultatConsommation.Expiree -> {
                ca.technomagniaque.agentbus.assistant.NotificationsDemandeOrdre.annulerNotificationOrdre(this)
                val msg = "Demande d'ordre expirée (délai de 2 minutes dépassé) — aucune action effectuée."
                if (demandeOrdreEnAttenteTexte == null) orderStatus.text = msg
                toast(msg)
                return
            }
            ca.technomagniaque.agentbus.assistant.RegistreDemandesOrdre.ResultatConsommation.Introuvable -> {
                if (!ca.technomagniaque.agentbus.assistant.RegistreDemandesOrdre.aDemandesActives()) {
                    ca.technomagniaque.agentbus.assistant.NotificationsDemandeOrdre.annulerNotificationOrdre(this)
                }
                val msg = "Demande d'ordre introuvable (application redémarrée ou demande déjà traitée) — veuillez redemander l'ordre."
                if (demandeOrdreEnAttenteTexte == null) orderStatus.text = msg
                toast(msg)
                return
            }
        }
        val zone = zoneCourante ?: run {
            toast("aucune zone configurée")
            return
        }
        if (demande.zoneCible != zone.zoneId) {
            toast("ordre refusé : zone '${demande.zoneCible}' différente de '${zone.zoneId}'")
            return
        }
        try {
            OrdreSigne.checkDestination(demande.destinataire, zone)
        } catch (e: IllegalArgumentException) {
            toast(e.message ?: "destination refusée")
            return
        }
        demandeOrdreEnAttenteDest = demande.destinataire
        demandeOrdreEnAttenteTexte = demande.texteExact
        orderTo.setText(demande.destinataire)
        orderText.setText(demande.texteExact)
        // Aucune invite biométrique sans un appui explicite de l'utilisateur après relecture du texte complet.
        orderStatus.text = "Demande d'ordre — relisez le texte entier ci-dessous puis appuyez sur « Signer (empreinte) et envoyer l'ordre » :\n${demande.texteExact}"
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        controleurInvitation.etatASauvegarder().forEach { (cle, valeur) -> outState.putString(cle, valeur) }
        val texteCourant = orderText.text.toString()
        if (demandeOrdreEnAttenteTexte != null && texteCourant.isNotBlank()) {
            outState.putString(CLE_ETAT_ORDRE_DEST, orderTo.text.toString())
            outState.putString(CLE_ETAT_ORDRE_TEXTE, texteCourant)
            outState.putString(CLE_ETAT_ORDRE_STATUT, orderStatus.text.toString())
        }
    }

    private fun restaurerEtatOrdre(savedInstanceState: Bundle?) {
        if (savedInstanceState == null || zoneCourante == null) return
        val dest = savedInstanceState.getString(CLE_ETAT_ORDRE_DEST) ?: return
        val texte = savedInstanceState.getString(CLE_ETAT_ORDRE_TEXTE) ?: return
        val statut = savedInstanceState.getString(CLE_ETAT_ORDRE_STATUT)
        demandeOrdreEnAttenteDest = dest
        demandeOrdreEnAttenteTexte = texte
        orderTo.setText(dest)
        orderText.setText(texte)
        orderStatus.text = statut
            ?: "Demande d'ordre conservée après rotation — relisez le texte entier ci-dessous puis appuyez sur « Signer (empreinte) et envoyer l'ordre » :\n$texte"
    }

    private fun restaurerEtatInvitation(savedInstanceState: Bundle?) {
        if (savedInstanceState == null) return
        val cles = listOf(
            ControleurInvitation.CLE_DERNIERE_EMPREINTE,
            ControleurInvitation.CLE_APERCU_TITRE,
            ControleurInvitation.CLE_APERCU_RESUME,
            ControleurInvitation.CLE_APERCU_AVERTISSEMENT,
        )
        controleurInvitation.restaurerEtat(cles.associateWith { savedInstanceState.getString(it) })
        controleurInvitation.apercuEnAttente()?.let { apercu ->
            joinButton.isEnabled = false
            simpleStatus.text = buildString {
                append(apercu.titre).append('\n').append(apercu.resume)
                apercu.avertissement?.let { append("\n\n").append(it) }
                append("\n\n").append(ControleurInvitation.MESSAGE_ROUVRIR_APRES_ROTATION)
            }
        }
    }

    private fun afficherApercuInvitation(apercu: ApercuInvitationHumain) {
        joinButton.isEnabled = true
        simpleStatus.text = buildString {
            append(apercu.titre).append('\n').append(apercu.resume)
            apercu.avertissement?.let { append("\n\n").append(it) }
            append("\n\nAucune modification enregistrée et aucune reconnexion lancée. ")
            append("Appuyez sur « Rejoindre » lorsque vous souhaitez continuer.")
        }
    }

    private fun traiterIntentInvitation(intent: Intent?, estRecreation: Boolean) {
        if (intent == null) return
        val entree = when {
            intent.action == Intent.ACTION_SEND && intent.type == "text/plain" ->
                intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()
            else -> null
        } ?: return

        if (zoneIllisible && !estRecreation) {
            joinButton.isEnabled = false
            toast("La zone enregistrée est illisible. Appuyez d'abord sur « Effacer et recommencer ».")
            return
        }
        if (zoneCourante != null && !estRecreation) {
            toast("Une zone est déjà configurée. Quittez-la d'abord pour en rejoindre une autre.")
            return
        }
        simpleStatus.text = "Vérification sécurisée de l'invitation auprès de la passerelle…"
        joinButton.isEnabled = false
        lifecycleScope.launch {
            val res = withContext(Dispatchers.IO) {
                controleurInvitation.ouvrirDepuisIntent(entree, estRecreation = estRecreation)
            }
            afficherResultatOuverture(res)
        }
    }

    private fun onAnalyserInvitationSimple() {
        val raw = simpleInviteInput.text.toString().trim()
        // Efface aussitôt le champ pour ne jamais laisser le code à usage unique affiché à l'écran.
        simpleInviteInput.setText("")
        if (raw.isEmpty()) return toast("collez un lien https://<site>/join#d=… ou scannez le QR code")
        analyserEtAfficherInvitation(raw)
    }

    private fun onVerifierSaisieManuelle() {
        val adresse = manualServerInput.text.toString().trim()
        val code = manualCodeInput.text.toString().trim()
        manualCodeInput.setText("")
        if (adresse.isEmpty() || code.isEmpty()) return toast("saisissez l'adresse de la passerelle et le code à 16 caractères")
        if (zoneIllisible) {
            joinButton.isEnabled = false
            toast("La zone enregistrée est illisible. Appuyez d'abord sur « Effacer et recommencer ».")
            return
        }
        if (zoneCourante != null) {
            toast("Une zone est déjà configurée. Quittez-la d'abord pour en rejoindre une autre.")
            return
        }
        simpleStatus.text = "Vérification sécurisée du serveur et du code…"
        joinButton.isEnabled = false
        lifecycleScope.launch {
            val res = withContext(Dispatchers.IO) { controleurInvitation.ouvrirSaisieManuelle(adresse, code) }
            afficherResultatOuverture(res)
        }
    }

    private fun analyserEtAfficherInvitation(entree: String) {
        if (zoneIllisible) {
            joinButton.isEnabled = false
            toast("La zone enregistrée est illisible. Appuyez d'abord sur « Effacer et recommencer ».")
            return
        }
        if (zoneCourante != null) {
            toast("Une zone est déjà configurée. Quittez-la d'abord pour en rejoindre une autre.")
            return
        }
        simpleStatus.text = "Vérification sécurisée de l'invitation auprès de la passerelle…"
        joinButton.isEnabled = false
        lifecycleScope.launch {
            val res = withContext(Dispatchers.IO) { controleurInvitation.ouvrirLien(entree) }
            afficherResultatOuverture(res)
        }
    }

    private fun afficherResultatOuverture(res: ResultatOuvertureControleur) {
        when (res) {
            is ResultatOuvertureControleur.ApercuPret -> {
                afficherApercuInvitation(res.apercu)
                toast("Serveur prouvé — aucune modification tant que vous n'appuyez pas sur « Rejoindre »")
            }
            is ResultatOuvertureControleur.DejaTraitee -> Unit
            is ResultatOuvertureControleur.Refusee -> {
                joinButton.isEnabled = false
                simpleStatus.text = "Invitation refusée : ${res.explication.texteComplet}"
                toast(res.explication.messageSimple)
            }
        }
    }

    private fun onConfirmerRejoindre() {
        joinButton.isEnabled = false
        simpleStatus.text = "Inscription matérielle et émission des certificats en cours…"
        val nomAppareil = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android" }
        lifecycleScope.launch {
            val res = withContext(Dispatchers.IO) { executerInscriptionConfirmation(nomAppareil) }
            when (res) {
                is ResultatRejoindreControleur.Inscrit -> {
                    PlanificateurWorkManager(applicationContext).marquerRefusDefinitifNotifie(false)
                    simpleStatus.text = res.messageHumain
                    actualiserEtatZone()
                    toast(res.messageHumain)
                }
                is ResultatRejoindreControleur.Echec -> {
                    joinButton.isEnabled = controleurInvitation.aInvitationEnAttente()
                    simpleStatus.text = "Inscription refusée : ${res.explication.texteComplet}"
                    toast(res.explication.messageSimple)
                }
                is ResultatRejoindreControleur.AucuneInvitation -> {
                    joinButton.isEnabled = false
                    simpleStatus.text = res.message
                    toast(res.message)
                }
            }
        }
    }

    private fun executerInscriptionConfirmation(nomAppareil: String): ResultatRejoindreControleur {
        val store = MaZoneStore(this@MainActivity)
        return controleurInvitation.confirmerRejoindre(
            nomAppareil = nomAppareil,
            verifierAvantEcriture = { store.verifierNouvelleZoneAutorisee() },
            enregistrerZone = { zone -> store.enregistrerNouvelleZone(zone) },
        )
    }

    private fun onDemanderQuitterZone() {
        val zone = zoneCourante ?: return
        AlertDialog.Builder(this)
            .setTitle("Quitter « ${zone.nomZone} » ?")
            .setMessage(
                "Cette action efface définitivement les clés matérielles et les réglages de cette zone sur ce téléphone. " +
                    "Vous devrez recevoir une nouvelle invitation pour rejoindre une zone."
            )
            .setNegativeButton("Annuler", null)
            .setPositiveButton("Quitter cette zone") { _, _ ->
                executerReinitialisationZone(
                    messageStatut = "Zone quittée : clés et réglages effacés. Scannez une invitation pour rejoindre une zone.",
                    messageToast = "Zone quittée et clés effacées",
                )
            }
            .show()
    }

    private fun onDemanderEffacerZoneIllisible() {
        AlertDialog.Builder(this)
            .setTitle("Effacer et recommencer ?")
            .setMessage(
                "La configuration enregistrée est illisible. Cette action efface la configuration endommagée, " +
                    "toutes les clés de l'application dans l'Android Keystore et les réglages locaux."
            )
            .setNegativeButton("Annuler", null)
            .setPositiveButton("Effacer et recommencer") { _, _ ->
                executerReinitialisationZone(
                    messageStatut = "Configuration endommagée et clés effacées. Scannez une invitation pour rejoindre une zone.",
                    messageToast = "Configuration et clés effacées",
                )
            }
            .show()
    }

    private fun executerReinitialisationZone(messageStatut: String, messageToast: String) {
        lifecycleScope.launch {
            val res = try {
                withContext(Dispatchers.IO) {
                    MaZoneStore(this@MainActivity).executerReinitialisationSure(
                        confirmationExplicite = true,
                        attendreArretService = { BusService.stopAndWait(this@MainActivity) },
                        remettreEtatAZero = { BusService.reinitialiserEtat() },
                        effacerToutesLesCles = { KeystoreManager().supprimerToutesLesCles() },
                        effacerReglages = {
                            PlanificateurWorkManager(this@MainActivity).annulerTout(
                                listOfNotNull(zoneCourante?.aliasCleTls, zoneCourante?.aliasCleOrdres),
                            )
                            check(getSharedPreferences("agentbus-secrets", MODE_PRIVATE).edit().clear().commit()) {
                                "effacement des anciens secrets impossible"
                            }
                            check(BusService.effacerInstance(this@MainActivity)) {
                                "effacement de l'instance du service impossible"
                            }
                            check(BusService.effacerRegistreAntiRejeu(this@MainActivity)) {
                                "effacement du registre anti-rejeu impossible"
                            }
                            check(BusService.effacerRevocations(this@MainActivity)) {
                                "effacement des listes de révocation impossible"
                            }
                            check(BusService.effacerOrdresIncertains(this@MainActivity)) {
                                "effacement des ordres non confirmés impossible"
                            }
                            check(BusService.effacerMessagesEnAttente(this@MainActivity)) {
                                "effacement de la file d'attente de remise impossible"
                            }
                        },
                    )
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (t: Throwable) {
                ca.technomagniaque.agentbus.federation.ResultatReinitialisationZone(
                    reussi = false,
                    message = "Erreur inattendue pendant la réinitialisation (${t.message ?: t::class.java.simpleName}). Réessayez.",
                    serviceArrete = false,
                    etatRemisAZero = false,
                    clesEffacees = false,
                    reglagesEffaces = false,
                    zoneEffacee = false,
                )
            }
            if (res.reussi) {
                simpleStatus.text = messageStatut
                joinButton.isEnabled = false
                actualiserEtatZone()
                toast(messageToast)
            } else {
                simpleStatus.text = "ERREUR : ${res.message}"
                status.text = "Erreur de réinitialisation : ${res.message}"
                actualiserEtatZone()
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Réinitialisation incomplète")
                    .setMessage(res.message)
                    .setNegativeButton("Fermer", null)
                    .setPositiveButton("Réessayer") { _, _ ->
                        executerReinitialisationZone(messageStatut, messageToast)
                    }
                    .show()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        premierPlan.definirPremierPlan(true)
    }

    override fun onStop() {
        premierPlan.definirPremierPlan(false)
        super.onStop()
    }

    private fun formaterEnteteZone(
        zone: MaZone,
        statutCleOrdres: ca.technomagniaque.agentbus.mqtt.StatutCleOrdresTelephone,
    ): String {
        val statutCle = statutCleOrdres.libelleUi
        return "${zone.nomZone} (${zone.nomOrganisation})\n" +
            "Identité : ${zone.identiteMachine} | Groupe : ${zone.groupe.groupeId} (${zone.groupe.typeControleur})\n" +
            "Contrôleur : ${zone.groupe.controleurAdresse} | Criticité : ${zone.criticite}\n" +
            "Clé d'ordres : $statutCle"
    }

    private fun render(s: BusState) {
        zoneCourante?.let { zoneHeader.text = formaterEnteteZone(it, s.statutCleOrdres) }
        status.text = buildString {
            append(s.connection)
            if (s.address.isNotEmpty()) append(" — ").append(s.address)
            if (s.endpoint.isNotEmpty()) append("\npoint d'accès : ").append(s.endpoint)
            if (s.tls.isNotEmpty()) append("\nTLS : ").append(s.tls)
            s.derniereRevocation?.let { date ->
                append("\ndernière liste de révocation : ").append(date)
                if (s.revocationSilencieuse) append(" (attention : plus de 30 jours sans nouvelle liste)")
            }
            if (s.messagesEnAttenteIds.isNotEmpty()) {
                append("\nen attente de remise : ").append(s.messagesEnAttenteIds.size).append(" message(s)")
            }
            if (s.revocationsAbimees) {
                append("\nALERTE RÉVOCATIONS : fichier local abîmé — révocations précédentes non garanties")
            }
            s.avertissementStockage?.let { append("\nalerte stockage : ").append(it) }
            s.lastError?.let { append("\nerreur : ").append(it) }
        }
        agents.text = formaterAgentsEnLigne(s)
        inbox.text = if (s.inbox.isEmpty()) "(vide)" else s.inbox.joinToString("\n\n") { m ->
            val sig = m.etiquetteSignature()
            val zone = m.resumeZone()?.let { " $it" } ?: ""
            "${formaterHeureReceptionLocale(m.receivedAt)}  de ${m.from}$sig$zone\n${m.text}"
        }
        val attente = s.ordreEnAttenteActif(Instant.now())
        if (attente != null) {
            ordreEnAttenteCourantId = attente.id
            abandonOrderButton.visibility = View.VISIBLE
            orderStatus.text = if (attente.codeAvis == null) {
                formaterOrdreSansAvis(attente.expireA)
            } else {
                val detail = s.dernierAvisRefus?.takeIf { it.id == attente.id }?.let { "\n${it.messageLisible()}" }.orEmpty()
                formaterOrdreEnAttente(attente.expireA) + detail
            }
        } else {
            ordreEnAttenteCourantId = null
            abandonOrderButton.visibility = View.GONE
            if (s.dernierAvisRefus == null &&
                s.aOrdreNonConfirme() &&
                s.lastError?.contains("envoi non confirmé", ignoreCase = true) == true &&
                !orderStatus.text.toString().contains("envoi non confirmé", ignoreCase = true)
            ) {
                orderStatus.text = MESSAGE_ORDRE_NON_CONFIRME
            }
            s.dernierAvisRefus?.let { avis ->
                orderStatus.text = if (avis.id != null && avis.id in s.ordresAbandonnesIds) {
                    "Avis reçu pour l'ordre abandonné ${avis.id} (${avis.code}) : ordre déjà retiré de la file locale, aucun nouvel essai ne partira."
                } else {
                    avis.messageLisible()
                }
            }
        }
        s.dernierAvisRefus?.let { avis ->
            proposerRemplacantControleurSiPertinent(avis)
        }
    }

    private fun proposerRemplacantControleurSiPertinent(avis: ca.technomagniaque.agentbus.federation.AvisRefusPasserelle) {
        val zone = zoneCourante ?: return
        val nouveauNom = avis.remplacantProposePour(zone.groupe.controleurAdresse) ?: return
        val cleAvis = "${avis.id.orEmpty()}:$nouveauNom"
        if (dernierAvisRemplacantPropose == cleAvis) return
        dernierAvisRemplacantPropose = cleAvis
        val actuelle = zone.groupe.adresseControleurNormalisee()
        val nouvelleAdresse = if (actuelle.instance == ca.technomagniaque.agentbus.bus.Addressing.WILDCARD) {
            "${actuelle.kind}@$nouveauNom"
        } else {
            "${actuelle.kind}@$nouveauNom/${actuelle.instance}"
        }
        AlertDialog.Builder(this)
            .setTitle("Contrôleur remplacé")
            .setMessage(
                "La passerelle signale que votre contrôleur a été remplacé par « $nouveauNom ».\n" +
                    "Voulez-vous adresser vos prochains ordres à $nouvelleAdresse ?",
            )
            .setNegativeButton("Garder l'actuel", null)
            .setPositiveButton("Utiliser $nouveauNom") { _, _ ->
                val maj = zone.avecControleurAdresse(nouvelleAdresse)
                runCatching { MaZoneStore(this).mettreAJourZoneExistante(maj) }.onSuccess {
                    zoneCourante = maj
                    orderTo.setText(nouvelleAdresse)
                    actualiserEtatZone()
                }.onFailure { err ->
                    toast("mise à jour refusée : ${err.message}")
                }
            }
            .show()
    }

    private fun onSend() {
        val dest = to.text.toString().trim()
        val body = text.text.toString()
        if (dest.isEmpty() || body.isBlank()) return
        val zoneCible = zoneCibleInput.text.toString().trim().takeIf { it.isNotEmpty() }
        val sujet = sujetInput.text.toString().trim().takeIf { it.isNotEmpty() }
        try {
            if (zoneCible != null) {
                ca.technomagniaque.agentbus.federation.LectureStricteProtocole.identifiant(zoneCible, "zone_destination")
            }
            if (sujet != null) {
                ca.technomagniaque.agentbus.federation.LectureStricteProtocole.sujet(sujet, "sujet")
            }
            if (BusService.send(dest, body, zoneCible = zoneCible, sujet = sujet)) {
                text.setText("")
            } else {
                toast(BusService.state.value.lastError ?: "envoi impossible : non connecté")
            }
        } catch (e: Exception) {
            toast(e.message ?: "paramètres d'envoi invalides")
        }
    }

    private fun signalerCleOrdresInvalidee() {
        orderStatus.text = MESSAGE_CLE_ORDRES_INVALIDEE
        toast(MESSAGE_CLE_ORDRES_INVALIDEE)
    }

    protected open fun estCleOrdresInvalidee(identiteMachine: String): Boolean = runCatching {
        val km = KeystoreManager()
        km.estInvalidee(km.ordresAlias(identiteMachine))
    }.getOrDefault(false)

    private fun verifierCleOrdresInvalideeEtSignaler(zone: MaZone): Boolean {
        val invalidee = estCleOrdresInvalidee(zone.identiteMachine)
        if (invalidee) {
            signalerCleOrdresInvalidee()
        }
        return invalidee
    }

    private fun verifierOrdreNonConfirmeEtSignaler(): Boolean {
        val attente = BusService.ordreEnAttenteActif()
        if (attente != null) {
            val msg = if (attente.codeAvis == null) {
                formaterOrdreSansAvis(attente.expireA)
            } else {
                formaterOrdreEnAttente(attente.expireA)
            }
            orderStatus.text = msg
            toast(msg)
            return true
        }
        if (!BusService.aOrdreEnIncertitude()) return false
        orderStatus.text = MESSAGE_ORDRE_NON_CONFIRME
        toast(MESSAGE_ORDRE_NON_CONFIRME)
        return true
    }

    private fun onAbandonnerOrdreEnAttente() {
        val id = ordreEnAttenteCourantId ?: BusService.ordreEnAttenteActif()?.id ?: return
        val ok = BusService.abandonnerOrdreEnAttente(id)
        val msg = if (ok) {
            "Ordre $id retiré de la file locale : aucun nouvel essai ne partira, mais il peut encore arriver s'il est déjà parti " +
                "(cela n'annule pas un envoi déjà pris en charge par la passerelle)."
        } else {
            "Ordre $id déjà retiré ou introuvable."
        }
        orderStatus.text = msg
        toast(msg)
    }

    private fun onSendOrder() {
        val zone = zoneCourante ?: return toast("aucune zone configurée")
        if (verifierOrdreNonConfirmeEtSignaler()) return
        val dest = orderTo.text.toString().trim()
        val body = orderText.text.toString()
        if (body.isBlank()) return toast("ordre vide")
        try {
            OrdreSigne.checkDestination(dest, zone)
        } catch (e: IllegalArgumentException) {
            return toast(e.message ?: "destination refusée")
        }
        if (verifierCleOrdresInvalideeEtSignaler(zone)) return
        val pad = (16 * resources.displayMetrics.density).toInt()
        val texteComplet = TextView(this).apply {
            text = "Destinataire : $dest\nZone : ${zone.nomZone}\n\n$body"
            setTextIsSelectable(true)
            setPadding(pad, pad, pad, pad)
        }
        val defilement = ScrollView(this).apply { addView(texteComplet) }
        AlertDialog.Builder(this)
            .setTitle("Vérifier l'ordre entier (${body.length} car.)")
            .setView(defilement)
            .setNegativeButton("Annuler", null)
            .setPositiveButton("Signer (empreinte)") { _, _ -> lancerBiometrieOrdre(zone, dest, body) }
            .show()
    }

    private fun lancerBiometrieOrdre(zone: MaZone, dest: String, body: String) {
        if (verifierOrdreNonConfirmeEtSignaler()) return
        if (verifierCleOrdresInvalideeEtSignaler(zone)) return
        val me = BusService.address() ?: return toast("service non démarré")
        val km = KeystoreManager()
        val ordresAlias = km.ordresAlias(zone.identiteMachine)
        val cert = km.certificateChain(ordresAlias).firstOrNull()
            ?: return toast("certificat $ordresAlias absent")

        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val sig = result.cryptoObject?.signature ?: return toast("signature absente")
                try {
                    val payload = OrdreSigne.build(me, dest, body, zone, cert, sig)
                    val id = CanonicalJson.parseStrictObject(payload["corps"] as String)["id"] as String
                    envoyerPayloadOrdreSigne(payload, id, dest, body)
                } catch (e: Exception) {
                    toast("ordre : ${e.message}")
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                toast("biométrie : $errString — ordre non envoyé")
            }
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Confirmer l'ordre")
            .setSubtitle("Signer l'ordre pour $dest")
            .setDescription(OrdreSigne.descriptionConfirmation(body))
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .setNegativeButtonText("Annuler")
            .build()
        try {
            prompt.authenticate(info, BiometricPrompt.CryptoObject(km.signature(ordresAlias)))
        } catch (_: android.security.keystore.KeyPermanentlyInvalidatedException) {
            signalerCleOrdresInvalidee()
        } catch (e: Exception) {
            toast("clé des ordres : ${e.message}")
        }
    }

    private fun envoyerPayloadOrdreSigne(
        payload: Map<String, Any?>,
        id: String,
        dest: String,
        body: String,
    ) {
        demandeOrdreEnAttenteDest = null
        demandeOrdreEnAttenteTexte = null
        val sent = BusService.sendSignedOrder(payload) { err ->
            runOnUiThread {
                if (err == null) {
                    orderStatus.text = "Ordre envoyé, pas encore confirmé par la passerelle (ordre $id pour $dest, en attente)."
                    if (orderText.text.toString() == body) {
                        orderText.setText("")
                    }
                } else if (err.contains("envoi non confirmé", ignoreCase = true)) {
                    val msg = "Ordre $id : $err."
                    orderStatus.text = msg
                    toast(msg)
                } else {
                    orderStatus.text = "Ordre $id NON envoyé : $err"
                }
            }
        }
        if (!sent) {
            val msg = "Ordre $id NON envoyé : service non démarré"
            orderStatus.text = msg
            toast(msg)
        }
    }

    private fun refreshAssistant(extra: String? = null) {
        lifecycleScope.launch {
            val desc = withContext(Dispatchers.IO) {
                val cap = CapacitesAndroid.detecterSurAppareil(this@MainActivity)
                buildString {
                    extra?.let { append(it).append('\n') }
                    append(cap.resumeLisible())
                    append("\nOutils fermés : ").append(CatalogueOutilsFerme.NOMS_AUTORISES.sorted().joinToString(", "))
                }
            }
            aiStatus.text = desc
        }
    }

    private fun onCheckAssistant() {
        lifecycleScope.launch {
            val resultat = withContext(Dispatchers.IO) {
                val catalogue = CatalogueOutilsFerme(
                    pont = object : PontBusAssistant {
                        override fun derniersMessages(limite: Int): List<BusMessage> = BusService.state.value.inbox.take(limite)
                        override fun envoyerQuestionDonnee(destinataire: String, question: String, zoneCible: String?): ResultatEnvoiQuestion =
                            ResultatEnvoiQuestion.Echec("envoi automatique depuis l'assistant désactivé ; utilisez l'application pour envoyer")
                    },
                    maZone = { zoneCourante },
                )
                when (val r = catalogue.executer(CatalogueOutilsFerme.OUTIL_LISTER_ZONES, emptyMap())) {
                    is ResultatOutil.SuccesLecture -> r.contenu
                    is ResultatOutil.Refuse -> "Refus : ${r.raison}"
                    is ResultatOutil.ConfirmationBiometriqueRequise -> "Biométrie requise"
                }
            }
            refreshAssistant(resultat)
        }
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}
