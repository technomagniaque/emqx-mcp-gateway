package ca.technomagniaque.agentbus.ui

import android.graphics.Typeface
import android.os.Bundle
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.mqtt.BusService
import java.security.PublicKey

/**
 * Écran « Ma clé d'ordres » (Point 3) :
 * affiche l'empreinte à comparer de vive voix — les 24 premiers chiffres hexadécimaux du SHA-256
 * de la clé publique d'ordres (DER, SubjectPublicKeyInfo), par groupes de 4, en gros caractères,
 * avec description vocale caractère par caractère pour TalkBack.
 */
class MaCleOrdresActivity : AppCompatActivity() {

    companion object {
        internal var fournisseurClePubliquePourTest: ((String) -> PublicKey?)? = null

        fun empreinteVocale(clePublique: PublicKey): String =
            ConfianceLocale.empreinteCourte(ConfianceLocale.empreinteCleSpki(clePublique))

        fun descriptionTalkBack(empreinteGroupee: String): String {
            val groupes = empreinteGroupee.trim().split(' ').filter { it.isNotEmpty() }
            if (groupes.isEmpty()) return ""
            val epeles = groupes.mapIndexed { idx, grp ->
                "Groupe ${idx + 1} : ${grp.toCharArray().joinToString(", ")}"
            }.joinToString(". ")
            return "Empreinte de votre clé d'ordres à comparer de vive voix. $epeles."
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "Ma clé d'ordres"

        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }

        val zone = runCatching { MaZoneStore(this).charger() }.getOrNull()
        val titreView = TextView(this).apply {
            text = "Ma clé d'ordres"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
            setTypeface(null, Typeface.BOLD)
            setPadding(0, 0, 0, pad / 2)
        }
        root.addView(titreView)

        if (zone == null) {
            root.addView(
                TextView(this).apply {
                    text = "Aucune zone n'est configurée sur cet appareil."
                },
            )
        } else {
            val statut = if (BusService.state.value.cleOrdresEnAttenteAccord) {
                "en attente de l'accord d'un administrateur"
            } else {
                "accordée par un administrateur"
            }
            root.addView(
                TextView(this).apply {
                    text = "Zone : ${zone.nomZone} (${zone.zoneId})\n" +
                        "Appareil : ${zone.identiteMachine} | Groupe : ${zone.groupe.groupeId}\n" +
                        "Statut de la clé d'ordres : $statut"
                    setPadding(0, 0, 0, pad)
                },
            )

            val clePub = fournisseurClePubliquePourTest?.invoke(zone.aliasCleOrdres)
                ?: runCatching { KeystoreManager().certificateChain(zone.aliasCleOrdres).firstOrNull()?.publicKey }.getOrNull()

            root.addView(
                TextView(this).apply {
                    text = "Empreinte à comparer de vive voix (24 caractères hexadécimaux, SHA-256 DER de votre clé publique d'ordres) :"
                    setPadding(0, 0, 0, pad / 2)
                },
            )

            val empreinteView = TextView(this).apply {
                typeface = Typeface.MONOSPACE
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 26f)
                setTextIsSelectable(true)
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
                setPadding(0, pad / 2, 0, pad)
                if (clePub != null) {
                    val emp = empreinteVocale(clePub)
                    text = emp
                    contentDescription = descriptionTalkBack(emp)
                } else {
                    text = "(clé publique d'ordres indisponible)"
                    contentDescription = "Clé publique d'ordres indisponible sur cet appareil."
                }
            }
            root.addView(empreinteView)
        }

        val retour = Button(this).apply {
            text = "Retour"
            setOnClickListener { finish() }
        }
        root.addView(retour)

        setContentView(ScrollView(this).apply { addView(root, MATCH_PARENT, WRAP_CONTENT) })
    }
}
