package ca.technomagniaque.agentbus.ui.qt

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.KeyEvent
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.widget.FrameLayout
import android.window.OnBackInvokedDispatcher
import android.window.SystemOnBackInvokedCallbacks
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import ca.technomagniaque.agentbus.R
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.provisionnement.ControleurInvitation
import ca.technomagniaque.agentbus.provisionnement.PlanificateurWorkManager
import ca.technomagniaque.agentbus.provisionnement.ResultatOuvertureControleur
import ca.technomagniaque.agentbus.provisionnement.ResultatRejoindreControleur
import ca.technomagniaque.agentbus.qt.agentbus_qt_essai.AgentBusQt.Principal
import ca.technomagniaque.agentbus.ui.LogiqueInterface
import ca.technomagniaque.agentbus.ui.MaCleOrdresActivity
import ca.technomagniaque.agentbus.ui.MainActivity
import ca.technomagniaque.agentbus.ui.MargesEcran
import ca.technomagniaque.agentbus.ui.QrScannerActivity
import ca.technomagniaque.agentbus.ui.ResultatEnvoiMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.qtproject.qt.android.QtQmlStatus
import org.qtproject.qt.android.QtQmlStatusChangeListener
import org.qtproject.qt.android.QtQuickView
import org.qtproject.qt.android.QtQuickViewContent
import org.qtproject.qt.android.TouchesVersQt

/**
 * Interface Qt de la variante essaiQt. Cette activité relie l'écran QML à la logique commune :
 * elle lui donne un état en JSON ([EtatEcran]) et n'accepte que les demandes de [ActionEcran].
 * Si Qt ne démarre pas, l'ancienne interface s'ouvre toute seule.
 */
class EssaiQtActivity : AppCompatActivity(), QtQmlStatusChangeListener, EffetsEcran {

    companion object {
        private const val TAG = "EssaiQtActivity"
        private const val CLE_BROUILLON = "interface_qt_brouillon"
        private const val DELAI_DEMARRAGE_MS = 20_000L

        /** Commun à toutes les activités du processus, comme Qt. */
        private val vieQt = VieQt()
        private val CLES_INVITATION = listOf(
            ControleurInvitation.CLE_DERNIERE_EMPREINTE,
            ControleurInvitation.CLE_APERCU_TITRE,
            ControleurInvitation.CLE_APERCU_RESUME,
            ControleurInvitation.CLE_APERCU_AVERTISSEMENT,
        )
    }

    private val controleur by lazy { ControleurInvitation(LogiqueInterface.creerClientInscription(this)) }
    private lateinit var presentateur: PresentateurQt
    private lateinit var racine: FrameLayout
    private var ecran: Principal? = null
    private var pret = false
    private var repliEffectue = false
    private var porteQt = false
    private var brouillon = Brouillon()
    private var demandesRetour = 0
    private val ecouteurs = mutableListOf<Int>()
    private val accents = AccentMort(KeyEvent::getDeadChar)

    private val retour = object : OnBackPressedCallback(false) {
        override fun handleOnBackPressed() {
            demandesRetour++
            ecran?.demandeRetour = demandesRetour
        }
    }

    private val scanner = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        presentateur.scannerFerme()
        if (res.resultCode == Activity.RESULT_OK) {
            val texte = res.data?.getStringExtra(QrScannerActivity.EXTRA_QR_TEXTE)?.trim().orEmpty()
            if (texte.isNotEmpty() && presentateur.commencerVerification()) verifierLien(texte)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        presentateur = PresentateurQt(
            effets = this,
            publier = { json -> if (pret) ecran?.etatJson = json },
            version = packageManager.getPackageInfo(packageName, 0).versionName.orEmpty(),
        )
        brouillon = Brouillon.lire(savedInstanceState?.getString(CLE_BROUILLON))
        restaurerInvitation(savedInstanceState)
        // Lue avant Qt : sinon l'écran se croit sans zone au départ et oublie le texte commencé.
        lireZone()

        racine = FrameLayout(this)
        setContentView(racine)
        MargesEcran.appliquerSurRacine(this, racine)
        appliquerAffichage(resources.configuration)
        retourRacineEnArrierePlan()
        onBackPressedDispatcher.addCallback(this, retour)

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        if (!demarrerQt()) return

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { BusService.state.collect { presentateur.definirBus(it) } }
                if (!pret) {
                    delay(DELAI_DEMARRAGE_MS)
                    if (!pret) replier("Qt n'a pas fini de démarrer après $DELAI_DEMARRAGE_MS ms", null)
                }
            }
        }
    }

    /**
     * Retour depuis l'accueil : l'application passe en arrière-plan sans fermer l'activité, car Qt ne
     * repartirait pas (voir [VieQt]). À appeler avant d'ajouter [retour], qui doit rester prioritaire.
     */
    private fun retourRacineEnArrierePlan() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA) {
            // Rappel d'Android lui-même : il garde l'animation du geste Retour prédictif.
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                SystemOnBackInvokedCallbacks.moveTaskToBackCallback(this),
            )
        } else {
            onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    moveTaskToBack(true)
                }
            })
        }
    }

    private fun demarrerQt(): Boolean {
        porteQt = vieQt.reserver()
        if (!porteQt) {
            replier("Qt est déjà arrêté ou déjà ouvert dans ce processus", null)
            return false
        }
        return chargerQt()
    }

    private fun chargerQt(): Boolean = try {
        val vue = QtQuickView(this)
        val contenu = Principal()
        contenu.setStatusChangeListener(this)
        ecran = contenu
        racine.addView(vue, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        vue.loadContent(contenu)
        true
    } catch (t: Throwable) {
        replier("Échec de démarrage de Qt", t)
        false
    }

    override fun onStatusChanged(status: QtQmlStatus?, content: QtQuickViewContent?) {
        Log.i(TAG, "Statut QtQuickView : $status")
        runOnUiThread {
            if (EtatEssaiQt.doitReplierSurAncienneInterface(statutErreur = status == QtQmlStatus.ERROR, exception = null)) {
                replier("L'écran QML n'a pas pu être chargé", null)
            } else if (status == QtQmlStatus.READY && content === ecran && !pret) {
                brancher(ecran ?: return@runOnUiThread)
            }
        }
    }

    private fun brancher(e: Principal) {
        ecouteurs += e.connectActionListener { _: String, json: String? ->
            runOnUiThread { if (!isDestroyed && !presentateur.recevoir(json)) Log.w(TAG, "Demande de l'écran refusée") }
        }
        ecouteurs += e.connectBrouillonModifieListener { _: String, json: String? ->
            runOnUiThread { brouillon = Brouillon.lire(json) }
        }
        ecouteurs += e.connectRetourPossibleListener { _: String, possible: Boolean? ->
            runOnUiThread { retour.isEnabled = possible == true }
        }
        e.densiteAndroid = resources.displayMetrics.density.toDouble()
        e.brouillonInitial = brouillon.toJson()
        pret = true
        presentateur.rafraichir(force = true)
    }

    // Touches qu'aucune vue n'a prises : Effacer du clavier virtuel, clavier physique (voir TouchesVersQt).
    // Le retour, le volume et les autres touches du système restent à Android.
    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (!pret || event.isSystem) return super.onKeyDown(keyCode, event)
        TouchesVersQt.appuyer(keyCode, accents.composer(event.unicodeChar), event.metaState, event.repeatCount > 0)
        return true
    }

    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean {
        if (!pret || event.isSystem) return super.onKeyUp(keyCode, event)
        TouchesVersQt.relacher(keyCode, 0, event.metaState, event.repeatCount > 0)
        return true
    }

    override fun onResume() {
        super.onResume()
        // La zone a pu changer dans l'ancienne interface, et le fuseau dans les réglages du téléphone.
        relireZone()
        presentateur.rafraichir()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(CLE_BROUILLON, brouillon.toJson())
        controleur.etatASauvegarder().forEach { (cle, valeur) -> outState.putString(cle, valeur) }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        ecran?.takeIf { pret }?.densiteAndroid = resources.displayMetrics.density.toDouble()
        appliquerAffichage(newConfig)
    }

    override fun onDestroy() {
        ecran?.let { e -> ecouteurs.forEach { id -> runCatching { e.disconnectSignalListener(id) } } }
        ecouteurs.clear()
        if (porteQt) vieQt.liberer(changementConfiguration = isChangingConfigurations)
        super.onDestroy()
    }

    private fun appliquerAffichage(config: Configuration) {
        val sombre = (config.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        // Les barres d'Android et la zone du clavier prennent la couleur de fond du thème.
        racine.setBackgroundColor(getColor(if (sombre) R.color.interface_qt_fond_sombre else R.color.interface_qt_fond_clair))
        WindowCompat.getInsetsController(window, racine).apply {
            isAppearanceLightStatusBars = !sombre
            isAppearanceLightNavigationBars = !sombre
        }
        presentateur.definirAffichage(sombre, config.fontScale.toDouble())
    }

    private fun relireZone() {
        if (lireZone()) LogiqueInterface.demarrerZone(this)
    }

    private fun lireZone(): Boolean {
        val (zone, erreur) = LogiqueInterface.lireZone(this)
        val refusDefinitif = PlanificateurWorkManager(applicationContext).refusDefinitifDejaNotifie()
        presentateur.definirZone(zone, erreur, accesRetire = zone != null && refusDefinitif)
        return zone != null
    }

    // --- invitation ---------------------------------------------------------------------

    private fun restaurerInvitation(etat: Bundle?) {
        if (etat == null) return
        controleur.restaurerEtat(CLES_INVITATION.associateWith { etat.getString(it) })
        if (controleur.apercuEnAttente() != null) {
            presentateur.invitationRefusee(ControleurInvitation.MESSAGE_ROUVRIR_APRES_ROTATION)
        }
    }

    override fun ouvrirScanner() = scanner.launch(Intent(this, QrScannerActivity::class.java))

    override fun verifierLien(lien: String) = ouvrirInvitation { controleur.ouvrirLien(lien) }

    override fun verifierCode(adresse: String, code: String) =
        ouvrirInvitation { controleur.ouvrirSaisieManuelle(adresse, code) }

    private fun ouvrirInvitation(ouvrir: () -> ResultatOuvertureControleur) {
        lifecycleScope.launch {
            when (val r = withContext(Dispatchers.IO) { ouvrir() }) {
                is ResultatOuvertureControleur.ApercuPret ->
                    presentateur.invitationPrete(r.apercu.titre, r.apercu.resume, r.apercu.avertissement)
                is ResultatOuvertureControleur.Refusee -> presentateur.invitationRefusee(r.explication.texteComplet)
                is ResultatOuvertureControleur.DejaTraitee -> presentateur.invitationRefusee("")
            }
        }
    }

    override fun rejoindre() {
        lifecycleScope.launch {
            val r = withContext(Dispatchers.IO) {
                LogiqueInterface.inscrire(this@EssaiQtActivity, controleur, LogiqueInterface.nomAppareil())
            }
            when (r) {
                is ResultatRejoindreControleur.Inscrit -> {
                    PlanificateurWorkManager(applicationContext).marquerRefusDefinitifNotifie(false)
                    relireZone()
                }
                is ResultatRejoindreControleur.Echec ->
                    presentateur.inscriptionEchouee(r.explication.texteComplet, controleur.aInvitationEnAttente())
                is ResultatRejoindreControleur.AucuneInvitation -> presentateur.invitationRefusee(r.message)
            }
        }
    }

    // --- autres demandes ------------------------------------------------------------------

    override fun envoyer(adresse: String, zoneCible: String?, texte: String): ResultatEnvoiMessage =
        LogiqueInterface.envoyerMessage(adresse, texte, zoneCible, sujet = null)

    override fun ouvrirCleOrdres() = startActivity(Intent(this, MaCleOrdresActivity::class.java))

    override fun ouvrirAncienneInterface() = startActivity(Intent(this, MainActivity::class.java))

    private fun replier(raison: String, erreur: Throwable?) {
        if (repliEffectue) return
        repliEffectue = true
        Log.e(TAG, "$raison : ouverture de l'ancienne interface", erreur)
        ouvrirAncienneInterface()
        finish()
    }
}
