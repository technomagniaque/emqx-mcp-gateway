package ca.technomagniaque.agentbus.mqtt

import org.bouncycastle.util.IPAddress
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Résolution DNS injectable (système sur le téléphone, faux résolveur dans les tests JVM). */
fun interface HostResolver {
    fun resolve(host: String): List<InetAddress>
}

/**
 * Résolution et sélection d'adresse double pile IPv6 / IPv4 (E2 + R1, RFC 8305 Happy Eyeballs).
 *
 * - Résout le nom (`A` et `AAAA`) via un [HostResolver] injectable.
 * - Ordonne **IPv6 en premier** puis alterne IPv6/IPv4 (sans doublon, aucune IPv4 codée en dur).
 * - Lance l'adresse IPv6 puis, si elle n'a pas abouti au bout de [RESOLUTION_DELAY_MS] (~250 ms) ou a
 *   déjà échoué, lance l'adresse suivante en parallèle ; le premier succès gagne et toutes les autres
 *   tentatives sont annulées / fermées proprement.
 * - Les littéraux IPv4/IPv6 (avec ou sans crochets) ne déclenchent aucun appel DNS.
 * - [targetSocketAddress] lie le nom d'hôte d'origine aux octets IP choisis : Netty ouvre la socket
 *   exactement sur cette famille sans seconde résolution DNS, tout en gardant le SNI et la vérification
 *   HTTPS du certificat sur le nom DNS.
 */
object DualStackResolver {

    /** Délai de départ décalé RFC 8305 §5 entre deux tentatives d'adresses (~250 ms). */
    const val RESOLUTION_DELAY_MS = 250L

    /** Délai court d'établissement TCP par tentative. */
    const val SOCKET_CONNECT_TIMEOUT_S = 3L

    /** Délai accordé à la poignée TLS + MQTT CONNACK après établissement TCP. */
    const val MQTT_CONNECT_TIMEOUT_S = 20L

    /** Borne maximale d'une course Happy Eyeballs complète. */
    const val ATTEMPT_TIMEOUT_MS = MQTT_CONNECT_TIMEOUT_S * 1_000L

    sealed class AttemptResult<out T> {
        data class Connected<T>(val value: T, val address: InetAddress) : AttemptResult<T>()
        data class Failed(val errors: List<String>) : AttemptResult<Nothing>() {
            fun summary(): String = errors.joinToString(" ; ")
        }
    }

    private class AttemptSlot(val index: Int, val address: InetAddress) {
        val cancelled = AtomicBoolean(false)
        @Volatile var error: String? = null
        @Volatile var future: Future<*>? = null
        private val cancelActions = mutableListOf<() -> Unit>()

        fun registerCancel(action: () -> Unit) {
            val runNow = synchronized(this) {
                if (cancelled.get()) true else { cancelActions += action; false }
            }
            if (runNow) runQuietly(action)
        }

        fun cancel() {
            cancelled.set(true)
            val actions = synchronized(this) {
                cancelActions.toList().also { cancelActions.clear() }
            }
            actions.forEach(::runQuietly)
            future?.cancel(true)
        }

        private fun runQuietly(action: () -> Unit) {
            try { action() } catch (_: Exception) { /* fermeture au mieux */ }
        }
    }

    private sealed class AttemptOutcome<out T> {
        class Success<T>(val slot: AttemptSlot, val value: T) : AttemptOutcome<T>()
        class Failure(val slot: AttemptSlot, val error: String) : AttemptOutcome<Nothing>()
    }

    /** Résolveur système par défaut (`InetAddress.getAllByName`, retourne `A` et `AAAA`). */
    fun systemResolver(): HostResolver = HostResolver { host -> InetAddress.getAllByName(host).toList() }

    /** Étiquette courte de famille d'adresse. */
    fun familyLabel(address: InetAddress): String = if (address is Inet6Address) "IPv6" else "IPv4"

    /** Format lisible pour les journaux (crochets autour d'une IPv6). */
    fun formatAddress(address: InetAddress): String {
        val raw = address.hostAddress ?: "?"
        return if (address is Inet6Address) "[$raw]" else raw
    }

    /** Parse un littéral IPv4 ou IPv6 (avec ou sans crochets `[…]` pour IPv6), ou `null` pour un nom DNS. */
    fun parseIpLiteral(host: String): InetAddress? {
        val trimmed = host.trim()
        val hasBrackets = trimmed.startsWith('[') && trimmed.endsWith(']')
        val candidate = if (hasBrackets) trimmed.substring(1, trimmed.length - 1) else trimmed
        if (candidate.isEmpty()) return null
        val ipv6Base = candidate.substringBefore('%')
        val isV6 = IPAddress.isValidIPv6(ipv6Base) && (
            !candidate.contains('%') || candidate.substringAfter('%').matches(Regex("[A-Za-z0-9._-]+"))
        )
        if (isV6) return InetAddress.getByName(candidate)
        if (hasBrackets) throw IllegalArgumentException("crochets réservés à une adresse IPv6 : '$host'")
        if (IPAddress.isValidIPv4(candidate)) return InetAddress.getByName(candidate)
        return null
    }

    /** Déduplique et entrelace IPv6/IPv4 en commençant par IPv6 (RFC 8305 §5). */
    fun interleave(addresses: List<InetAddress>): List<InetAddress> {
        val unique = addresses.distinct()
        val v6 = unique.filterIsInstance<Inet6Address>()
        val v4 = unique.filterIsInstance<Inet4Address>()
        val ordered = ArrayList<InetAddress>(v6.size + v4.size)
        val max = maxOf(v6.size, v4.size)
        for (i in 0 until max) {
            if (i < v6.size) ordered += v6[i]
            if (i < v4.size) ordered += v4[i]
        }
        return ordered
    }

    /** Résout [host] et ordonne les adresses IPv6/IPv4 (sans DNS pour un littéral IP). */
    fun resolveOrdered(host: String, resolver: HostResolver = systemResolver()): List<InetAddress> {
        parseIpLiteral(host)?.let { return listOf(it) }
        return interleave(resolver.resolve(host))
    }

    /** Enveloppe simple autour de [connectHappyEyeballs] pour les appelants sans crochet d'annulation. */
    fun <T> connectFirst(
        host: String,
        resolver: HostResolver,
        attempt: (InetAddress) -> Pair<T?, String?>,
    ): AttemptResult<T> = connectHappyEyeballs(host, resolver) { addr, _, _ -> attempt(addr) }

    /**
     * Happy Eyeballs (RFC 8305) : lance l'adresse IPv6 puis décale chaque tentative suivante de
     * [attemptDelayMs] (ou immédiatement si toutes les tentatives actives ont échoué). Le premier
     * succès gagne ; les autres tentatives sont annulées via `registerCancel` et tout résultat
     * tardif est fermé par [onDiscard].
     */
    fun <T> connectHappyEyeballs(
        host: String,
        resolver: HostResolver,
        attemptDelayMs: Long = RESOLUTION_DELAY_MS,
        attemptTimeoutMs: Long = ATTEMPT_TIMEOUT_MS,
        onDiscard: (T) -> Unit = {},
        onRegisterCancel: (((() -> Unit)) -> Unit)? = null,
        attempt: (InetAddress, isCancelled: () -> Boolean, registerCancel: (() -> Unit) -> Unit) -> Pair<T?, String?>,
    ): AttemptResult<T> {
        require(attemptDelayMs >= 0L) { "délai de décalage négatif : $attemptDelayMs" }
        require(attemptTimeoutMs > 0L) { "délai maximal invalide : $attemptTimeoutMs" }
        val cancelledExternally = AtomicBoolean(false)
        val callerThread = Thread.currentThread()
        onRegisterCancel?.invoke {
            cancelledExternally.set(true)
            callerThread.interrupt()
        }
        if (cancelledExternally.get()) {
            return AttemptResult.Failed(listOf("annulé avant résolution"))
        }
        val addresses = try {
            resolveOrdered(host, resolver)
        } catch (e: Exception) {
            return AttemptResult.Failed(listOf("DNS $host : ${e.javaClass.simpleName}: ${e.message}"))
        }
        if (cancelledExternally.get()) {
            return AttemptResult.Failed(listOf("annulé pendant résolution"))
        }
        if (addresses.isEmpty()) {
            return AttemptResult.Failed(listOf("DNS $host : aucune adresse IPv4 ou IPv6"))
        }
        return runRace(addresses, attemptDelayMs, attemptTimeoutMs, onDiscard, onRegisterCancel, attempt)
    }

    private fun <T> runRace(
        addresses: List<InetAddress>,
        attemptDelayMs: Long,
        attemptTimeoutMs: Long,
        onDiscard: (T) -> Unit,
        onRegisterCancel: (((() -> Unit)) -> Unit)?,
        attempt: (InetAddress, () -> Boolean, (() -> Unit) -> Unit) -> Pair<T?, String?>,
    ): AttemptResult<T> {
        val slots = addresses.mapIndexed { idx, addr -> AttemptSlot(idx, addr) }
        val queue = LinkedBlockingQueue<AttemptOutcome<T>>()
        val won = AtomicBoolean(false)
        val seq = AtomicInteger(0)
        val pool = Executors.newCachedThreadPool { r ->
            Thread(r, "agentbus-happy-${seq.getAndIncrement()}").apply { isDaemon = true }
        }
        val raceThread = Thread.currentThread()
        onRegisterCancel?.invoke {
            won.set(true)
            slots.forEach { it.cancel() }
            pool.shutdownNow()
            raceThread.interrupt()
        }
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(attemptTimeoutMs)
        val delayNs = TimeUnit.MILLISECONDS.toNanos(attemptDelayMs)
        var nextIdx = 0
        var active = 0
        var completed = 0
        var nextLaunchNs = System.nanoTime()

        try {
            while (completed < slots.size) {
                val nowNs = System.nanoTime()
                if (nowNs >= deadlineNs) break
                if (nextIdx < slots.size && (active == 0 || nowNs >= nextLaunchNs)) {
                    val slot = slots[nextIdx++]
                    active++
                    nextLaunchNs = nowNs + delayNs
                    slot.future = pool.submit {
                        val (value, err) = try {
                            attempt(slot.address, { slot.cancelled.get() }, slot::registerCancel)
                        } catch (e: Exception) {
                            null to "${e.javaClass.simpleName}: ${e.message}"
                        }
                        if (err == null && value != null) {
                            if (won.get()) discardQuietly(onDiscard, value)
                            else queue.offer(AttemptOutcome.Success(slot, value))
                        } else {
                            queue.offer(AttemptOutcome.Failure(slot, err ?: "échec inconnu"))
                        }
                    }
                }
                val remainingNs = (deadlineNs - System.nanoTime()).coerceAtLeast(0L)
                val waitNs = if (nextIdx < slots.size) {
                    minOf(remainingNs, (nextLaunchNs - System.nanoTime()).coerceAtLeast(0L))
                } else remainingNs
                val outcome = queue.poll(waitNs, TimeUnit.NANOSECONDS) ?: continue
                when (outcome) {
                    is AttemptOutcome.Success -> {
                        if (won.compareAndSet(false, true)) {
                            slots.forEach { if (it !== outcome.slot) it.cancel() }
                            drainExtraSuccesses(queue, onDiscard)
                            return AttemptResult.Connected(outcome.value, outcome.slot.address)
                        }
                        discardQuietly(onDiscard, outcome.value)
                    }
                    is AttemptOutcome.Failure -> {
                        outcome.slot.error = outcome.error
                        active--
                        completed++
                    }
                }
            }
            won.set(true)
            slots.forEach { it.cancel() }
            drainExtraSuccesses(queue, onDiscard)
            val errors = slots.map { slot ->
                val detail = slot.error ?: "délai dépassé (${attemptTimeoutMs} ms)"
                "${formatAddress(slot.address)} (${familyLabel(slot.address)}) : $detail"
            }
            return AttemptResult.Failed(errors)
        } catch (e: InterruptedException) {
            won.set(true)
            slots.forEach { it.cancel() }
            pool.shutdownNow()
            Thread.currentThread().interrupt()
            return AttemptResult.Failed(listOf("interrompu : ${e.message}"))
        } finally {
            pool.shutdown()
        }
    }

    private fun <T> drainExtraSuccesses(queue: LinkedBlockingQueue<AttemptOutcome<T>>, onDiscard: (T) -> Unit) {
        while (true) {
            val extra = queue.poll() ?: return
            if (extra is AttemptOutcome.Success) discardQuietly(onDiscard, extra.value)
        }
    }

    private fun <T> discardQuietly(onDiscard: (T) -> Unit, value: T) {
        try { onDiscard(value) } catch (_: Exception) { /* fermeture au mieux */ }
    }

    /**
     * Associe les octets de [address] au nom [Endpoint.host] : `socketAddress.address` cible la famille
     * choisie sans seconde résolution DNS, `socketAddress.hostString` conserve le nom DNS pour SNI/HTTPS.
     */
    fun targetSocketAddress(endpoint: Endpoint, address: InetAddress): InetSocketAddress {
        val bound = if (address is Inet6Address && address.scopeId != 0) {
            Inet6Address.getByAddress(endpoint.host, address.address, address.scopeId)
        } else {
            InetAddress.getByAddress(endpoint.host, address.address)
        }
        return InetSocketAddress(bound, endpoint.port)
    }
}
