package ca.technomagniaque.agentbus.ui.qt

import android.content.Intent
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import ca.technomagniaque.agentbus.R
import ca.technomagniaque.agentbus.qt.agentbus_qt_essai.AgentBusQt.EcranEssai
import ca.technomagniaque.agentbus.ui.MainActivity
import ca.technomagniaque.agentbus.ui.MargesEcran
import org.qtproject.qt.android.QtQmlStatus
import org.qtproject.qt.android.QtQmlStatusChangeListener
import org.qtproject.qt.android.QtQuickView
import org.qtproject.qt.android.QtQuickViewContent

/**
 * Activité de preuve Qt Quick for Android (lot 0, variante essaiQt).
 *
 * - Charge un unique écran QML embarqué via [QtQuickView].
 * - Transmet le nom de l'application et une valeur issue de Kotlin (aucun secret).
 * - Reçoit le signal du bouton QML côté Kotlin et affiche le retour.
 * - Donne accès à l'ancienne interface native et y bascule automatiquement si Qt ne démarre pas.
 */
class EssaiQtActivity : AppCompatActivity(), QtQmlStatusChangeListener {

    companion object {
        private const val TAG = "EssaiQtActivity"
        private const val CLE_APPUIS = "essai_qt_appuis"
    }

    private lateinit var etat: EtatEssaiQt
    private lateinit var statutNatif: TextView
    private var contenuQml: EcranEssai? = null
    private var idEcouteurBouton: Int = -1
    private var repliEffectue: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val abi = Build.SUPPORTED_ABIS.firstOrNull().orEmpty()
        etat = EtatEssaiQt.initial(
            nomApplication = getString(R.string.app_name),
            sdkInt = Build.VERSION.SDK_INT,
            abiPrincipale = abi,
        )
        val appuisSauves = savedInstanceState?.getInt(CLE_APPUIS, 0) ?: 0
        repeat(appuisSauves.coerceAtLeast(0)) {
            etat = etat.enregistrerAppui()
        }

        val racine = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT)
        }

        val conteneurQt = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f)
        }

        val barreNative = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (16 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad / 2, pad, pad)
            layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
        }

        statutNatif = TextView(this).apply {
            text = formaterStatutNatif(etat)
            textSize = 14f
        }

        val boutonAncienneInterface = Button(this).apply {
            text = "Ancienne interface"
            setOnClickListener { ouvrirAncienneInterface(terminer = false) }
        }

        barreNative.addView(statutNatif)
        barreNative.addView(boutonAncienneInterface)

        racine.addView(conteneurQt)
        racine.addView(barreNative)
        setContentView(racine)
        MargesEcran.appliquerSurRacine(this, racine)

        try {
            val qmlView = QtQuickView(this)
            val ecran = EcranEssai()
            ecran.setStatusChangeListener(this)
            contenuQml = ecran
            conteneurQt.addView(qmlView, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            qmlView.loadContent(ecran)
        } catch (t: Throwable) {
            Log.e(TAG, "Échec de démarrage QtQuickView, repli vers l'ancienne interface", t)
            if (EtatEssaiQt.doitReplierSurAncienneInterface(statutErreur = false, exception = t)) {
                ouvrirAncienneInterface(terminer = true)
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(CLE_APPUIS, etat.nombreAppuis)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        contenuQml?.modeSombre = estModeSombre(newConfig)
    }

    override fun onDestroy() {
        val ecran = contenuQml
        if (ecran != null && idEcouteurBouton >= 0) {
            runCatching { ecran.disconnectSignalListener(idEcouteurBouton) }
            idEcouteurBouton = -1
        }
        super.onDestroy()
    }

    override fun onStatusChanged(status: QtQmlStatus?, content: QtQuickViewContent?) {
        Log.i(TAG, "Statut QtQuickView : $status")
        if (EtatEssaiQt.doitReplierSurAncienneInterface(statutErreur = (status == QtQmlStatus.ERROR), exception = null)) {
            Log.e(TAG, "Statut QtQmlStatus.ERROR, repli automatique vers l'ancienne interface")
            runOnUiThread { ouvrirAncienneInterface(terminer = true) }
            return
        }
        if (status == QtQmlStatus.READY && content === contenuQml) {
            val ecran = contenuQml ?: return
            ecran.densiteAndroid = resources.displayMetrics.density.toDouble()
            ecran.nomApplication = etat.nomApplication
            ecran.valeurKotlin = etat.valeurKotlin
            ecran.etatRetour = etat.etatRetour
            ecran.modeSombre = estModeSombre(resources.configuration)
            if (idEcouteurBouton < 0) {
                idEcouteurBouton = ecran.connectBoutonAppuyeListener { _: String, _: Void? ->
                    runOnUiThread {
                        etat = etat.enregistrerAppui()
                        ecran.etatRetour = etat.etatRetour
                        statutNatif.text = formaterStatutNatif(etat)
                        Log.i(TAG, "Signal QML boutonAppuye reçu dans Kotlin (${etat.nombreAppuis})")
                    }
                }
            }
        }
    }

    private fun estModeSombre(config: Configuration): Boolean =
        (config.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES

    private fun formaterStatutNatif(e: EtatEssaiQt): String =
        if (e.nombreAppuis == 0) {
            "Kotlin prêt : en attente d'un appui depuis QML"
        } else {
            "Kotlin : ${e.etatRetour}"
        }

    private fun ouvrirAncienneInterface(terminer: Boolean) {
        if (terminer && repliEffectue) return
        if (terminer) repliEffectue = true
        startActivity(Intent(this, MainActivity::class.java))
        if (terminer) finish()
    }
}
