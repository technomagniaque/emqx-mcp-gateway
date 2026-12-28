package ca.technomagniaque.agentbus.mqtt

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import ca.technomagniaque.agentbus.federation.MaZoneStore

/**
 * Relance le service MQTT au démarrage de l'appareil (`BOOT_COMPLETED`) et après mise à jour
 * de l'application (`MY_PACKAGE_REPLACED`) si une zone est configurée.
 * Ne fait rien si aucune zone n'est jointe ou si la zone enregistrée est illisible.
 */
class DemarrageReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val zone = runCatching { MaZoneStore(context).charger() }.getOrNull() ?: return
        if (zone.zoneId.isNotEmpty()) {
            BusService.start(context)
        }
    }
}
