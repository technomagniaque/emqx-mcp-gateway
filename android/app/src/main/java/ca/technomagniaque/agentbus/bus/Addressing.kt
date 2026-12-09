package ca.technomagniaque.agentbus.bus

/**
 * Adresses d'agents et topics MQTT : portage exact de `agent-bus/src/mqtt_agent_bus/addressing.py`.
 *
 * Une adresse s'écrit `kind@host/instance` ; `*` désigne « tous ».
 */
class AddressError(message: String) : IllegalArgumentException(message)

data class Address(val kind: String, val host: String, val instance: String) {
    override fun toString(): String = "$kind@$host/$instance"
    val isExact: Boolean get() = Addressing.WILDCARD !in listOf(kind, host, instance)
}

object Addressing {
    const val WILDCARD = "*"
    const val DEFAULT_PREFIX = "agents"
    private val ALIASES_ALL = setOf("*", "all", "tous", "everyone", "broadcast")
    private val SEGMENT_RE = Regex("[^a-z0-9._-]+")
    private const val MAX_SEGMENT_LEN = 64

    /** Combinaisons autorisées (host précis, kind précis, instance précise). */
    private val ALLOWED_PATTERNS = setOf(
        Triple(true, true, true),
        Triple(true, true, false),
        Triple(true, false, false),
        Triple(false, true, false),
        Triple(false, false, false),
    )

    /** Équivalent de `str.strip()` de Python (espaces Unicode). */
    internal fun pyStrip(s: String): String = s.trim { it.isWhitespace() }

    fun sanitizeSegment(value: String): String {
        var cleaned = SEGMENT_RE.replace(pyStrip(value).lowercase(), "-").trim('-', '.')
        if (cleaned.length > MAX_SEGMENT_LEN) cleaned = cleaned.substring(0, MAX_SEGMENT_LEN)
        if (cleaned.isEmpty()) throw AddressError("segment vide ou invalide : '$value'")
        return cleaned
    }

    private fun segmentOrWildcard(value: String): String {
        val v = pyStrip(value)
        return if (v.isEmpty() || v.lowercase() in ALIASES_ALL) WILDCARD else sanitizeSegment(v)
    }

    fun parseAddress(raw: String): Address {
        val text = pyStrip(raw)
        if (text.isEmpty()) throw AddressError("adresse vide")
        if (text.lowercase() in ALIASES_ALL) return Address(WILDCARD, WILDCARD, WILDCARD)
        val kindPart = text.substringBefore('@')
        val rest = if ('@' in text) text.substringAfter('@') else ""
        val hostPart = rest.substringBefore('/')
        val instancePart = if ('/' in rest) rest.substringAfter('/') else ""
        val address = Address(
            kind = segmentOrWildcard(kindPart),
            host = segmentOrWildcard(hostPart),
            instance = segmentOrWildcard(instancePart),
        )
        val pattern = Triple(address.host != WILDCARD, address.kind != WILDCARD, address.instance != WILDCARD)
        if (pattern !in ALLOWED_PATTERNS) {
            throw AddressError(
                "adresse '$raw' non routable : une instance exige kind et host, " +
                    "et un host précis avec kind '*' exige instance '*'"
            )
        }
        return address
    }

    /** Le dernier niveau est le compte MQTT de l'émetteur (`anonymous` sur le port LAN 8885). */
    fun messageTopic(prefix: String, address: Address, senderAccount: String): String =
        "$prefix/msg/${address.host}/${address.kind}/${address.instance}/$senderAccount"

    fun senderAccountFromTopic(topic: String): String = topic.substringAfterLast('/')

    fun accountForHost(host: String): String = "agent-$host"

    fun presenceTopic(prefix: String, address: Address): String {
        if (!address.isExact) throw AddressError("la présence exige une adresse exacte")
        return "$prefix/presence/${address.host}/${address.kind}/${address.instance}"
    }

    fun presenceFilter(prefix: String): String = "$prefix/presence/+/+/+"

    /** Les cinq filtres auxquels une instance s'abonne pour recevoir son courrier. */
    fun inboxTopics(prefix: String, me: Address): List<String> {
        if (!me.isExact) throw AddressError("une instance doit avoir une adresse exacte")
        val w = WILDCARD
        return listOf(
            Triple(me.host, me.kind, me.instance),
            Triple(me.host, me.kind, w),
            Triple(me.host, w, w),
            Triple(w, me.kind, w),
            Triple(w, w, w),
        ).map { (h, k, i) -> "$prefix/msg/$h/$k/$i/+" }
    }

    /** `mqtt.topic_matches_sub` : correspondance d'un topic avec un filtre (`+`, `#`). */
    fun topicMatches(filter: String, topic: String): Boolean {
        val f = filter.split('/')
        val t = topic.split('/')
        for ((i, part) in f.withIndex()) {
            if (part == "#") return true
            if (i >= t.size) return false
            if (part != "+" && part != t[i]) return false
        }
        return f.size == t.size
    }
}
