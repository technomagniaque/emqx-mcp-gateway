package ca.technomagniaque.agentbus.mqtt

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import ca.technomagniaque.agentbus.federation.MaZoneStore

/**
 * Relance le service MQTT au démarrage de l'appareil si une zone est configurée.
 * Ne fait rien si aucune zone n'est jointe ou si la zone enregistrée est illisible.
 */
class DemarrageReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val zone = runCatching { MaZoneStore(context).charger() }.getOrNull() ?: return
        if (zone.zoneId.isNotEmpty()) {
            BusService.start(context)
        }
    }
}
