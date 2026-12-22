package ca.technomagniaque.agentbus.ui

import android.Manifest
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
import ca.technomagniaque.agentbus.crypto.CertificateImporter
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.crypto.SecretStore
import ca.technomagniaque.agentbus.crypto.StrongBoxDiagnostic
import ca.technomagniaque.agentbus.R
import ca.technomagniaque.agentbus.assistant.CapacitesAndroid
import ca.technomagniaque.agentbus.assistant.CatalogueOutilsFerme
import ca.technomagniaque.agentbus.assistant.GestionnairePremierPlan
import ca.technomagniaque.agentbus.assistant.PontBusAssistant
import ca.technomagniaque.agentbus.assistant.ResultatEnvoiQuestion
import ca.technomagniaque.agentbus.assistant.ResultatOutil
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.EtienneOrder
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.ConfigurationFederation
import ca.technomagniaque.agentbus.federation.FederationIllisibleException
import ca.technomagniaque.agentbus.federation.FederationStore
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import ca.technomagniaque.agentbus.mqtt.NetworkEndpoints
import ca.technomagniaque.agentbus.provisionnement.AssistantConfigurationSimple
import ca.technomagniaque.agentbus.provisionnement.ControleurInvitation
import ca.technomagniaque.agentbus.provisionnement.InvitationProxy
import ca.technomagniaque.agentbus.provisionnement.ProvisionnementManager
import ca.technomagniaque.agentbus.provisionnement.ProvisionnementStore
import ca.technomagniaque.agentbus.provisionnement.QrInscription
import ca.technomagniaque.agentbus.provisionnement.ResultatOuvertureInvitation
import ca.technomagniaque.agentbus.provisionnement.ResultatRejoindreInvitation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.time.Instant

/** Écran unique : état de la connexion, agents en ligne, boîte de réception, envoi d'un message, clés et CSR. */
class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private lateinit var agents: TextView
    private lateinit var inbox: TextView
    private lateinit var keys: TextView
    private lateinit var to: EditText
    private lateinit var text: EditText
    private lateinit var certs: TextView
    private lateinit var password: EditText
    private lateinit var orderTo: EditText
    private lateinit var orderText: EditText
    private lateinit var orderStatus: TextView
    private lateinit var brokerHost: EditText
    private lateinit var brokerPort: EditText
    private lateinit var provStatus: TextView
    private lateinit var qrInput: EditText
    private lateinit var fedStatus: TextView
    private lateinit var fedInput: EditText
    private lateinit var aiStatus: TextView
    private lateinit var simpleStatus: TextView
    private lateinit var simpleInviteInput: EditText
    private lateinit var joinButton: Button
    private lateinit var advancedContainer: LinearLayout
    private lateinit var toggleAdvancedButton: Button
    private val controleurInvitation = ControleurInvitation()
    private val premierPlan = GestionnairePremierPlan()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (12 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad * 3, pad, pad) }
        fun label(t: String) = TextView(this).apply { text = t; textSize = 16f; setPadding(0, pad, 0, 0) }

        status = TextView(this).apply { textSize = 15f }
        agents = TextView(this)
        keys = TextView(this)
        to = EditText(this).apply { setText("claude@agy-cli"); hint = "destinataire (kind@host/instance)"; inputType = InputType.TYPE_CLASS_TEXT }
        text = EditText(this).apply { hint = "message"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE }
        inbox = TextView(this).apply { setTextIsSelectable(true) }

        val send = Button(this).apply { text = "Envoyer"; setOnClickListener { onSend() } }
        val tlsKey = Button(this).apply { text = "Créer la clé TLS et sa CSR"; setOnClickListener { onCreateTlsKey() } }
        val csr = Button(this).apply { text = "Créer la clé des ordres et sa CSR"; setOnClickListener { onCreateOrdresKey() } }

        root.addView(label("Connexion")); root.addView(status)
        simpleStatus = TextView(this).apply {
            text = "Scannez le QR code du proxy MQTT avec la caméra du téléphone (ou collez le lien d'invitation ci-dessous) : aucun adb ni mot de passe requis."
        }
        simpleInviteInput = EditText(this).apply {
            hint = "Lien d'invitation (agentbus://join…) ou QR JSON"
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
        root.addView(label("Démarrage rapide (Google Play, sans adb)"))
        root.addView(simpleStatus); root.addView(simpleInviteInput); root.addView(verifierInvitation); root.addView(joinButton)
        root.addView(label("Agents en ligne")); root.addView(agents)
        root.addView(label("Envoyer un message")); root.addView(to); root.addView(text); root.addView(send)
        orderTo = EditText(this).apply {
            setText(EtienneOrder.DEFAULT_TO); hint = "coordinateur (claude@agy-cli[/instance])"; inputType = InputType.TYPE_CLASS_TEXT
        }
        orderText = EditText(this).apply { hint = "ordre pour le coordinateur"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE }
        orderStatus = TextView(this).apply { text = "Signé par la clé matérielle d'ordres (empreinte à chaque ordre), valable 10 min, une seule fois." }
        val sendOrder = Button(this).apply { text = "Signer (empreinte) et envoyer l'ordre"; setOnClickListener { onSendOrder() } }
        root.addView(label("Ordre signé (biométrie)")); root.addView(orderStatus); root.addView(orderTo); root.addView(orderText); root.addView(sendOrder)
        root.addView(label("Boîte de réception")); root.addView(inbox)
        aiStatus = TextView(this)
        val testerOutils = Button(this).apply { text = "Vérifier capacités Android / Gemini & lister les zones"; setOnClickListener { onCheckAssistant() } }
        root.addView(label("Assistant Gemini & AppFunctions (E6)")); root.addView(aiStatus); root.addView(testerOutils)

        // Options techniques repliées par défaut (parcours grand public propre, sans rien supprimer).
        advancedContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        toggleAdvancedButton = Button(this).apply {
            text = "Afficher les options avancées (technique)"
            setOnClickListener {
                val ouvrir = advancedContainer.visibility != View.VISIBLE
                advancedContainer.visibility = if (ouvrir) View.VISIBLE else View.GONE
                text = if (ouvrir) "Masquer les options avancées (technique)" else "Afficher les options avancées (technique)"
            }
        }
        root.addView(toggleAdvancedButton)
        root.addView(advancedContainer)

        advancedContainer.addView(label("Clés StrongBox")); advancedContainer.addView(keys); advancedContainer.addView(tlsKey); advancedContainer.addView(csr)
        certs = TextView(this)
        password = EditText(this).apply {
            hint = "mot de passe EMQX (facultatif, transition E4)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val importCerts = Button(this).apply { text = "Importer les certificats"; setOnClickListener { onImportCerts() } }
        val savePassword = Button(this).apply { text = "Enregistrer le mot de passe (chiffré)"; setOnClickListener { onSavePassword() } }
        val currentEndpoint = NetworkEndpoints(this).configuredEndpoint()
        brokerHost = EditText(this).apply {
            setText(currentEndpoint.host)
            hint = "broker (nom DNS, IPv4 ou IPv6)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        }
        brokerPort = EditText(this).apply {
            setText(currentEndpoint.port.toString())
            hint = "port mTLS (défaut 8883)"
            inputType = InputType.TYPE_CLASS_NUMBER
        }
        val saveBroker = Button(this).apply { text = "Enregistrer le broker (mTLS)"; setOnClickListener { onSaveBroker() } }
        advancedContainer.addView(label("Broker mTLS (adresse unique)")); advancedContainer.addView(brokerHost); advancedContainer.addView(brokerPort); advancedContainer.addView(saveBroker)
        provStatus = TextView(this)
        qrInput = EditText(this).apply {
            hint = "JSON du QR d'inscription v1 (protocole réseau en attente de l'étape C)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        }
        val validerQr = Button(this).apply { text = "Valider le QR d'inscription (sans adb)"; setOnClickListener { onValidateQr() } }
        advancedContainer.addView(label("Provisionnement technique (E3)")); advancedContainer.addView(provStatus); advancedContainer.addView(qrInput); advancedContainer.addView(validerQr)
        fedStatus = TextView(this)
        fedInput = EditText(this).apply {
            hint = "Configuration JSON v1 de fédération multi-zones (extensible sans code)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        }
        val saveFed = Button(this).apply { text = "Enregistrer la fédération multi-zones"; setOnClickListener { onSaveFederation() } }
        advancedContainer.addView(label("Fédération multi-zones & droits")); advancedContainer.addView(fedStatus); advancedContainer.addView(fedInput); advancedContainer.addView(saveFed)
        advancedContainer.addView(label("Internet (mTLS, phase 2 / transition E4)")); advancedContainer.addView(certs); advancedContainer.addView(importCerts)
        advancedContainer.addView(password); advancedContainer.addView(savePassword)
        val diag = Button(this).apply { text = "Diagnostic TLS / StrongBox"; setOnClickListener { onDiagnostic() } }
        advancedContainer.addView(diag)
        setContentView(ScrollView(this).apply { addView(root, MATCH_PARENT, WRAP_CONTENT) })

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        BusService.start(this)
        refreshKeys()
        refreshCerts()
        refreshProvisionnement()
        refreshFederation()
        refreshAssistant()
        restaurerEtatInvitation(savedInstanceState)
        traiterIntentInvitation(intent, estRecreation = savedInstanceState != null)

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                BusService.state.collect { render(it) }
            }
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

    private fun afficherApercuInvitation(apercu: ca.technomagniaque.agentbus.provisionnement.ApercuInvitationHumain) {
        joinButton.isEnabled = true
        simpleStatus.text = buildString {
            append(apercu.titre).append('\n').append(apercu.resume)
            apercu.avertissement?.let { append("\n\n").append(it) }
            append("\n\nAucune modification enregistrée (broker, empreinte d'AC, zone) et aucune reconnexion lancée. ")
            append("Appuyez sur « Rejoindre » lorsque vous souhaitez continuer.")
        }
    }

    private fun traiterIntentInvitation(intent: Intent?, estRecreation: Boolean) {
        if (intent == null) return
        val uri = intent.data
        if (uri != null && uri.scheme?.equals(InvitationProxy.SCHEME, ignoreCase = true) == true) {
            afficherResultatOuverture(
                controleurInvitation.ouvrirDepuisIntent(uri.toString(), Instant.now(), estRecreation = estRecreation)
            )
            return
        }
        if (intent.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val partage = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim() ?: return
            afficherResultatOuverture(
                controleurInvitation.ouvrirDepuisIntent(partage, Instant.now(), estRecreation = estRecreation)
            )
        }
    }

    private fun onAnalyserInvitationSimple() {
        val raw = simpleInviteInput.text.toString().trim()
        // Efface aussitôt le champ pour ne jamais laisser le code à usage unique affiché à l'écran.
        simpleInviteInput.setText("")
        if (raw.isEmpty()) return toast("collez un lien d'invitation ou scannez un QR code")
        analyserEtAfficherInvitation(raw)
    }

    private fun analyserEtAfficherInvitation(entree: String) {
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
            val sig = if (m.signed) " [signé]" else ""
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

    /**
     * Ordre d'Étienne : la biométrie déverrouille la clé `agent-pixel11pro-ordres`, puis la charge
     * est construite et signée au même instant ([EtienneOrder.build]) et publiée vers le coordinateur.
     */
    private fun onSendOrder() {
        val dest = orderTo.text.toString().trim()
        val body = orderText.text.toString()
        if (body.isBlank()) return toast("ordre vide")
        try {
            EtienneOrder.checkDestination(dest)
        } catch (e: IllegalArgumentException) {
            return toast(e.message ?: "destination refusée")
        }
        val me = BusService.address() ?: return toast("service non démarré")
        val cert = CertificateImporter(resources.openRawResource(R.raw.homelab_ca)).let { imp ->
            KeystoreManager().ordresAlias().let { a -> if (!imp.isImported(a)) null else imp.leafCertificate(a) }
        } ?: return toast("certificat agent-pixel11pro-ordres non importé")
        val km = KeystoreManager()
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val sig = result.cryptoObject?.signature ?: return toast("signature absente")
                try {
                    val payload = EtienneOrder.build(me, dest, body, cert, sig)
                    val id = payload["id"] as String
                    val sent = BusService.sendSignedOrder(payload) { err ->
                        runOnUiThread {
                            orderStatus.text = if (err == null) "Ordre $id envoyé à $dest (signé, valable 10 min)." else "Ordre $id NON envoyé : $err"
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
            .setTitle("Ordre d'Étienne")
            .setSubtitle("Signer l'ordre pour $dest")
            .setDescription(body.take(200))
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .setNegativeButtonText("Annuler")
            .build()
        try {
            prompt.authenticate(info, BiometricPrompt.CryptoObject(km.signature(km.ordresAlias())))
        } catch (e: Exception) {
            toast("clé des ordres : ${e.message}")
        }
    }

    private fun csrDir(): File = File(getExternalFilesDir(null), "csr")

    private fun refreshKeys() {
        lifecycleScope.launch {
            val desc = withContext(Dispatchers.IO) {
                val km = KeystoreManager()
                listOf(KeystoreManager.ALIAS_TLS, km.ordresAlias()).joinToString("\n") { km.describe(it) } +
                    "\n" + km.describe(KeystoreManager.ALIAS_TRANSPORT) + " (phase 1, plus utilisée)" +
                    "\nCSR : ${csrDir().absolutePath}"
            }
            keys.text = desc
        }
    }

    /**
     * Crée la clé `agent-pixel11pro-tls` si besoin (StrongBox, DIGEST_NONE + SHA-256) et écrit sa CSR
     * `csr/agent-pixel11pro-tls.csr`, sujet `CN=agent-pixel11pro, O=Homelab`. Ne touche à aucune autre clé.
     */
    private fun onCreateTlsKey() {
        lifecycleScope.launch {
            try {
                val f = withContext(Dispatchers.IO) {
                    val km = KeystoreManager()
                    km.ensureKey(KeystoreManager.ALIAS_TLS)
                    km.writeCsr(KeystoreManager.ALIAS_TLS, km.signature(KeystoreManager.ALIAS_TLS), csrDir())
                }
                toast("CSR écrite : ${f.absolutePath}")
            } catch (e: Exception) {
                toast("clé TLS : ${e.message}")
            }
            refreshKeys()
        }
    }

    /** Crée la clé des ordres si besoin, puis écrit sa CSR après la biométrie. */
    private fun onCreateOrdresKey() {
        lifecycleScope.launch {
            try {
                val km = KeystoreManager()
                withContext(Dispatchers.IO) { km.ensureKey(KeystoreManager.ALIAS_ORDRES) }
                signOrdresCsr(km)
            } catch (e: Exception) {
                toast("clés : ${e.message}")
            }
            refreshKeys()
        }
    }

    private fun signOrdresCsr(km: KeystoreManager) {
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val sig = result.cryptoObject?.signature ?: return toast("signature absente")
                lifecycleScope.launch {
                    try {
                        val f = withContext(Dispatchers.IO) { km.writeCsr(KeystoreManager.ALIAS_ORDRES, sig, csrDir()) }
                        toast("CSR écrites : ${f.parentFile?.absolutePath}")
                    } catch (e: Exception) {
                        toast("CSR des ordres : ${e.message}")
                    }
                    refreshKeys()
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                toast("biométrie : $errString")
            }
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Clé des ordres")
            .setSubtitle("Signer la demande de certificat agent-pixel11pro-ordres")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .setNegativeButtonText("Annuler")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(km.signature(KeystoreManager.ALIAS_ORDRES)))
    }

    private fun certDir(): File = File(getExternalFilesDir(null), "certs")

    /** Clé TLS et génération courante de la clé d'ordres. */
    private val aliases: List<String> get() = listOf(KeystoreManager.ALIAS_TLS, KeystoreManager().ordresAlias())

    private fun refreshCerts(extra: String? = null) {
        lifecycleScope.launch {
            val desc = withContext(Dispatchers.IO) {
                val imp = CertificateImporter(resources.openRawResource(R.raw.homelab_ca))
                aliases.joinToString("\n") { a ->
                    "$a : " + if (imp.isImported(a)) "certificat homelab-ca jusqu'au ${imp.leafCertificate(a)?.notAfter}" else "pas de certificat"
                } + "\nmot de passe EMQX (facultatif, transition E4) : " +
                    (if (SecretStore(this@MainActivity).hasEmqxPassword()) "enregistré (chiffré)" else "absent — certificat seul") +
                    "\ndépôt adb : ${certDir().absolutePath}"
            }
            certs.text = if (extra != null) "$extra\n$desc" else desc
        }
        refreshProvisionnement()
    }

    private fun refreshProvisionnement(extra: String? = null) {
        lifecycleScope.launch {
            val desc = withContext(Dispatchers.IO) {
                val store = ProvisionnementStore(this@MainActivity)
                val imp = CertificateImporter(resources.openRawResource(R.raw.homelab_ca))
                val caEpinglee = store.caSha256Epinglee()
                val lignes = aliases.map { a ->
                    val leaf = imp.leafCertificate(a)
                    if (imp.isImported(a) && leaf != null) {
                        val renouvelerDes = leaf.notAfter.toInstant().minus(ProvisionnementManager.MARGE_DEFAUT)
                        "$a : valide jusqu'au ${leaf.notAfter} (renouvellement dès $renouvelerDes)"
                    } else {
                        "$a : non certifiée"
                    }
                }
                buildString {
                    extra?.let { append(it).append('\n') }
                    append("service : ").append(store.serviceUrl() ?: "(aucun QR validé)")
                    append("\nAC épinglée SHA-256 : ").append(caEpinglee?.let { "${it.take(16)}…${it.takeLast(8)}" } ?: "(non définie)")
                    store.dernierStatut()?.let { append("\nétat : ").append(it) }
                    lignes.forEach { append('\n').append(it) }
                    append("\nProtocole réseau d'inscription : non fixé (étape C avec Étienne)")
                }
            }
            provStatus.text = desc
        }
    }

    private fun onValidateQr() {
        val raw = qrInput.text.toString().trim()
        // On efface immédiatement le champ pour ne pas laisser le code à usage unique affiché à l'écran.
        qrInput.setText("")
        if (raw.isEmpty()) return toast("QR vide")
        try {
            val qr = QrInscription.parse(raw)
            if (qr.isExpired(Instant.now())) {
                return refreshProvisionnement("ERREUR : QR expiré (${qr.expire})")
            }
            ProvisionnementStore(this).enregistrerMetadonneesQr(qr)
            refreshProvisionnement("QR v${qr.version} valide : ${qr.serviceUrl} (AC ${qr.caSha256.take(12)}…, expire ${qr.expire}, code masqué et non conservé)")
            toast("QR d'inscription validé (protocole réseau en attente de l'étape C)")
        } catch (e: Exception) {
            refreshProvisionnement("ERREUR QR : ${e.message}")
            toast("QR invalide : ${e.message}")
        }
    }

    /** Importe les `.crt` déposés par `adb push` (aucune clé exportée). */
    private fun onImportCerts() {
        lifecycleScope.launch {
            val report = withContext(Dispatchers.IO) {
                aliases.joinToString("\n") { a ->
                    try {
                        CertificateImporter(resources.openRawResource(R.raw.homelab_ca)).importFrom(certDir(), a)
                    } catch (e: Exception) {
                        "$a : import refusé — ${e.message}"
                    }
                }
            }
            refreshCerts(report)
            BusService.reselect()
        }
    }

    private fun onDiagnostic() {
        lifecycleScope.launch {
            val r = withContext(Dispatchers.IO) { StrongBoxDiagnostic.run() }
            android.util.Log.i("AgentBusDiag", r)
            refreshCerts("Diagnostic :\n$r")
        }
    }

    private fun onSaveBroker() {
        try {
            val port = EndpointSelector.parsePort(brokerPort.text.toString())
            val ep = NetworkEndpoints(this).saveEndpoint(brokerHost.text.toString(), port)
            brokerHost.setText(ep.host)
            brokerPort.setText(ep.port.toString())
            toast("broker enregistré : ${ep.label}")
            BusService.reselect()
        } catch (e: IllegalArgumentException) {
            toast("broker invalide : ${e.message}")
        } catch (e: Exception) {
            toast("broker : ${e.message}")
        }
    }

    private fun onSavePassword() {
        val chars = CharArray(password.text.length).also { password.text.getChars(0, it.size, it, 0) }
        password.setText("")
        if (chars.isEmpty()) return toast("mot de passe vide")
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) { SecretStore(this@MainActivity).saveEmqxPassword(chars) }
                toast("mot de passe enregistré, chiffré par le Keystore")
                BusService.reselect()
            } catch (e: Exception) {
                toast("mot de passe : ${e.message}")
            } finally {
                chars.fill('\u0000')
            }
            refreshCerts()
        }
    }

    private fun chargerFederation(): ConfigurationFederation {
        val ca = CertificateChainValidator.parsePem(resources.openRawResource(R.raw.homelab_ca).use { it.readBytes() })
        return FederationStore(this).chargerOuDefaut(ca, NetworkEndpoints(this).configuredEndpoint())
    }

    private fun refreshFederation(extra: String? = null) {
        lifecycleScope.launch {
            val desc = withContext(Dispatchers.IO) {
                try {
                    val cfg = chargerFederation()
                    buildString {
                        extra?.let { append(it).append('\n') }
                        append("zone locale : ").append(cfg.zoneLocale)
                        append(" | zones : ").append(cfg.zones.size)
                        append(" | organisations : ").append(cfg.organisations.size)
                        append(" | règles : ").append(cfg.regles.size)
                        cfg.zones.forEach { z ->
                            val liens = z.passerelles.map { it.chemin.name }.distinct().joinToString("+")
                            append("\n• ").append(z.zoneId).append(" (").append(z.criticite).append(", ").append(z.gouvernance)
                                .append(", ").append(liens).append(')')
                        }
                    }
                } catch (e: FederationIllisibleException) {
                    buildString {
                        extra?.let { append(it).append('\n') }
                        append("ERREUR fédération : ").append(e.message)
                    }
                }
            }
            fedStatus.text = desc
        }
    }

    private fun onSaveFederation() {
        val raw = fedInput.text.toString().trim()
        if (raw.isEmpty()) return toast("configuration JSON vide")
        try {
            val cfg = ConfigurationFederation.parse(raw)
            FederationStore(this).enregistrer(cfg)
            fedInput.setText("")
            refreshFederation("Fédération enregistrée (${cfg.zones.size} zones, ${cfg.regles.size} règles)")
            toast("fédération multi-zones enregistrée")
        } catch (e: Exception) {
            refreshFederation("ERREUR fédération : ${e.message}")
            toast("fédération invalide : ${e.message}")
        }
    }

    private fun refreshAssistant(extra: String? = null) {
        lifecycleScope.launch {
            val desc = withContext(Dispatchers.IO) {
                val cap = CapacitesAndroid.detecterSurAppareil(this@MainActivity)
                buildString {
                    extra?.let { append(it).append('\n') }
                    append(cap.resumeLisible())
                    append("\nOutils fermés (E6) : ").append(CatalogueOutilsFerme.NOMS_AUTORISES.sorted().joinToString(", "))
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
                    configurationFederation = ::chargerFederation,
                )
                try {
                    when (val r = catalogue.executer(CatalogueOutilsFerme.OUTIL_LISTER_ZONES, emptyMap())) {
                        is ResultatOutil.SuccesLecture -> "Catalogue E6 OK :\n${r.contenu}"
                        is ResultatOutil.Refuse -> "Refus : ${r.raison}"
                        is ResultatOutil.ConfirmationBiometriqueRequise -> "Biométrie requise"
                    }
                } catch (e: FederationIllisibleException) {
                    "ERREUR fédération : ${e.message}"
                }
            }
            refreshAssistant(resultat)
        }
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}
