package ca.technomagniaque.agentbus.appareil

import android.os.Bundle
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry

/**
 * Compte rendu lisible par le script : chaque ligne part dans logcat (`AgentBusAdb`) et dans la sortie de
 * `am instrument -r` (`INSTRUMENTATION_STATUS: agentbus=…`).
 */
object Rapport {
    const val TAG = "AgentBusAdb"

    fun ligne(texte: String) {
        Log.i(TAG, texte)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply { putString("agentbus", texte) })
    }

    fun argument(nom: String): String? = InstrumentationRegistry.getArguments().getString(nom)
}
