package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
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
import ca.technomagniaque.agentbus.bus.OrdreSigne
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.ZoneIllisibleException
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.provisionnement.ApercuInvitationHumain
import ca.technomagniaque.agentbus.provisionnement.ControleurInvitation
import ca.technomagniaque.agentbus.provisionnement.InvitationProxy
import ca.technomagniaque.agentbus.provisionnement.ResultatOuvertureInvitation
import ca.technomagniaque.agentbus.provisionnement.ResultatRejoindreInvitation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant

/**
 * Écran produit neutre :
 * - tant qu'aucune zone n'est jointe, affiche uniquement « Rejoindre une zone » en phrases simples ;
 * - une fois inscrit dans la zone du propriétaire, affiche le bus et l'action confirmée « Quitter cette zone ».
 */
class MainActivity : AppCompatActivity() {

    private lateinit var joinSection: LinearLayout
    private lateinit var zoneSection: LinearLayout
    private lateinit var simpleStatus: TextView
    private lateinit var simpleInviteInput: EditText
    private lateinit var joinButton: Button
    private lateinit var resetCorruptedZoneButton: Button

    private lateinit var zoneHeader: TextView
    private lateinit var status: TextView
    private lateinit var agents: TextView
    private lateinit var inbox: TextView
    private lateinit var to: EditText
    private lateinit var text: EditText
    private lateinit var orderTo: EditText
    private lateinit var orderText: EditText
    private lateinit var orderStatus: TextView
    private lateinit var aiStatus: TextView

    private val controleurInvitation = ControleurInvitation()
    private val premierPlan = GestionnairePremierPlan()
    private var zoneCourante: MaZone? = null
    private var zoneIllisible = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (12 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad * 3, pad, pad) }
        fun label(t: String) = TextView(this).apply { text = t; textSize = 16f; setPadding(0, pad, 0, 0) }

        joinSection = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        simpleStatus = TextView(this).apply {
            text = "Scannez le code QR d'invitation avec l'appareil photo du téléphone, ou collez le lien ci-dessous."
        }
        simpleInviteInput = EditText(this).apply {
            hint = "Lien d'invitation (agentbus://join…)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        }
        val verifierInvitation = Button(this).apply {
            text = "Afficher le résumé de l'invitation"
            setOnClickListener { onAnalyserInvitationSimple() }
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
        joinSection.addView(simpleInviteInput)
        joinSection.addView(verifierInvitation)
        joinSection.addView(joinButton)
        joinSection.addView(resetCorruptedZoneButton)

        zoneSection = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        zoneHeader = TextView(this).apply { textSize = 15f }
        status = TextView(this).apply { textSize = 15f }
        agents = TextView(this)
        to = EditText(this).apply { hint = "destinataire (kind@host/instance)"; inputType = InputType.TYPE_CLASS_TEXT }
        text = EditText(this).apply { hint = "message"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE }
        val send = Button(this).apply { text = "Envoyer"; setOnClickListener { onSend() } }
        inbox = TextView(this).apply { setTextIsSelectable(true) }
        orderTo = EditText(this).apply { hint = "contrôleur de votre groupe"; inputType = InputType.TYPE_CLASS_TEXT }
        orderText = EditText(this).apply { hint = "ordre pour votre contrôleur"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE }
        orderStatus = TextView(this).apply { text = "Signé par la clé matérielle d'ordres (empreinte à chaque ordre)." }
        val sendOrder = Button(this).apply { text = "Signer (empreinte) et envoyer l'ordre"; setOnClickListener { onSendOrder() } }
        aiStatus = TextView(this)
        val testerOutils = Button(this).apply { text = "Vérifier l'assistant Gemini & ma zone"; setOnClickListener { onCheckAssistant() } }
        val quitterZoneButton = Button(this).apply { text = "Quitter cette zone"; setOnClickListener { onDemanderQuitterZone() } }

        zoneSection.addView(label("Ma zone")); zoneSection.addView(zoneHeader)
        zoneSection.addView(label("Connexion")); zoneSection.addView(status)
        zoneSection.addView(label("Agents en ligne")); zoneSection.addView(agents)
        zoneSection.addView(label("Envoyer un message")); zoneSection.addView(to); zoneSection.addView(text); zoneSection.addView(send)
        zoneSection.addView(label("Ordre signé (biométrie)")); zoneSection.addView(orderStatus); zoneSection.addView(orderTo); zoneSection.addView(orderText); zoneSection.addView(sendOrder)
        zoneSection.addView(label("Boîte de réception")); zoneSection.addView(inbox)
        zoneSection.addView(label("Assistant Gemini & AppFunctions")); zoneSection.addView(aiStatus); zoneSection.addView(testerOutils)
        zoneSection.addView(label("Gestion de la zone")); zoneSection.addView(quitterZoneButton)

        root.addView(joinSection)
        root.addView(zoneSection)
        setContentView(ScrollView(this).apply { addView(root, MATCH_PARENT, WRAP_CONTENT) })

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }

        actualiserEtatZone()
        restaurerEtatInvitation(savedInstanceState)
        traiterIntentInvitation(intent, estRecreation = savedInstanceState != null)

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
            zoneHeader.text = "${zone.nomZone} (${zone.nomOrganisation})\n" +
                "Identité : ${zone.identiteMachine} | Groupe : ${zone.groupe.groupeId} (${zone.groupe.typeControleur})\n" +
                "Contrôleur : ${zone.groupe.controleurAdresse} | Criticité : ${zone.criticite}"
            if (orderTo.text.isBlank()) {
                orderTo.setText(zone.groupe.controleurAdresse)
            }
            BusService.start(this)
            refreshAssistant()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        traiterIntentInvitation(intent, estRecreation = false)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        controleurInvitation.etatASauvegarder().forEach { (cle, valeur) -> outState.putString(cle, valeur) }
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
        val uri = intent.data
        val entree = when {
            uri != null && uri.scheme?.equals(InvitationProxy.SCHEME, ignoreCase = true) == true -> uri.toString()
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
        afficherResultatOuverture(
            controleurInvitation.ouvrirDepuisIntent(entree, Instant.now(), estRecreation = estRecreation)
        )
    }

    private fun onAnalyserInvitationSimple() {
        val raw = simpleInviteInput.text.toString().trim()
        // Efface aussitôt le champ pour ne jamais laisser le code à usage unique affiché à l'écran.
        simpleInviteInput.setText("")
        if (raw.isEmpty()) return toast("collez un lien d'invitation ou scannez un QR code")
        analyserEtAfficherInvitation(raw)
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
        afficherResultatOuverture(controleurInvitation.ouvrirLien(entree, Instant.now()))
    }

    private fun afficherResultatOuverture(res: ResultatOuvertureInvitation) {
        when (res) {
            is ResultatOuvertureInvitation.ApercuPret -> {
                afficherApercuInvitation(res.apercu)
                toast("Résumé affiché (non vérifié) — aucune modification enregistrée")
            }
            is ResultatOuvertureInvitation.DejaTraitee -> Unit
            is ResultatOuvertureInvitation.Expiree -> {
                joinButton.isEnabled = false
                simpleStatus.text = res.message
                toast("invitation expirée")
            }
            is ResultatOuvertureInvitation.Refusee -> {
                joinButton.isEnabled = false
                simpleStatus.text = "Invitation refusée : ${res.raison}"
                toast("invitation invalide : ${res.raison}")
            }
        }
    }

    private fun onConfirmerRejoindre() {
        when (val res = controleurInvitation.confirmerRejoindre()) {
            is ResultatRejoindreInvitation.IndisponibleLot4b -> {
                simpleStatus.text = res.message
                toast("Inscription pas encore disponible (lot 4b) — aucune modification")
            }
            is ResultatRejoindreInvitation.AucuneInvitation -> {
                joinButton.isEnabled = false
                simpleStatus.text = res.message
                toast(res.message)
            }
        }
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
                            check(getSharedPreferences("agentbus-secrets", MODE_PRIVATE).edit().clear().commit()) {
                                "effacement des anciens secrets impossible"
                            }
                            check(BusService.effacerInstance(this@MainActivity)) {
                                "effacement de l'instance du service impossible"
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

    private fun render(s: BusState) {
        status.text = buildString {
            append(s.connection)
            if (s.address.isNotEmpty()) append(" — ").append(s.address)
            if (s.endpoint.isNotEmpty()) append("\npoint d'accès : ").append(s.endpoint)
            if (s.tls.isNotEmpty()) append("\nTLS : ").append(s.tls)
            s.lastError?.let { append("\nerreur : ").append(it) }
        }
        agents.text = if (s.agents.isEmpty()) "(aucun)" else s.agents.joinToString("\n") { "• ${it.address}  ${it.status}" }
        inbox.text = if (s.inbox.isEmpty()) "(vide)" else s.inbox.joinToString("\n\n") { m ->
            val sig = m.etiquetteSignature()
            val zone = m.resumeZone()?.let { " $it" } ?: ""
            "${m.receivedAt}  de ${m.from}$sig$zone\n${m.text}"
        }
    }

    private fun onSend() {
        val dest = to.text.toString().trim()
        val body = text.text.toString()
        if (dest.isEmpty() || body.isBlank()) return
        try {
            if (BusService.send(dest, body)) text.setText("") else toast("service non démarré")
        } catch (e: IllegalArgumentException) {
            toast(e.message ?: "adresse invalide")
        }
    }

    private fun onSendOrder() {
        val zone = zoneCourante ?: return toast("aucune zone configurée")
        val dest = orderTo.text.toString().trim()
        val body = orderText.text.toString()
        if (body.isBlank()) return toast("ordre vide")
        try {
            OrdreSigne.checkDestination(dest, zone)
        } catch (e: IllegalArgumentException) {
            return toast(e.message ?: "destination refusée")
        }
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
                    val id = payload["id"] as String
                    val sent = BusService.sendSignedOrder(payload) { err ->
                        runOnUiThread {
                            orderStatus.text = if (err == null) "Ordre $id envoyé à $dest (signé)." else "Ordre $id NON envoyé : $err"
                        }
                    }
                    if (sent) orderText.setText("") else toast("service non démarré")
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
        } catch (e: Exception) {
            toast("clé des ordres : ${e.message}")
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
                        override fun agentsEnLigne(): List<AgentPresence> = BusService.state.value.agents
                        override fun derniersMessages(limite: Int): List<BusMessage> = BusService.state.value.inbox.take(limite)
                        override fun envoyerQuestionDonnee(destinataire: String, question: String, zoneCible: String?): ResultatEnvoiQuestion =
                            if (BusService.send(destinataire, question)) ResultatEnvoiQuestion.Envoye("local")
                            else ResultatEnvoiQuestion.Echec("service non démarré")
                        override fun appelerSupervisionLecture(outil: String, parametres: Map<String, String>): String =
                            "non connecté à un serveur MCP de supervision ($outil)"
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
