package ca.technomagniaque.agentbus.bus

import java.math.BigDecimal
import java.math.BigInteger
import java.security.MessageDigest

/**
 * JSON du bus, avec une sortie **identique octet pour octet** à celle de Python :
 *
 * - `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` → [canonical]
 *   (JSON canonique signé, voir `signature_ordres.py`) ;
 * - `json.dumps(obj, ensure_ascii=False, separators=(",", ":"))` → [compact] (charge publiée, `transport.dumps`).
 *
 * Modèle : `null`, [Boolean], [String], [BigInteger] (entier JSON → `int` Python),
 * [Double] (nombre à virgule ou exposant → `float` Python), [List], [Map] (clés [String]).
 * Les clés sont triées par **point de code** Unicode, comme `sorted()` de Python
 * (et non par unité UTF-16 comme `String.compareTo`).
 */
object CanonicalJson {

    class JsonError(message: String) : IllegalArgumentException(message)

    fun canonical(value: Any?): String = StringBuilder().also { write(it, normalize(value), true) }.toString()

    fun compact(value: Any?): String = StringBuilder().also { write(it, normalize(value), false) }.toString()

    fun sha256Hex(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    fun parse(text: String): Any? = Parser(text, strict = false).parseDocument()

    /**
     * Analyseur JSON strict conforme au contrat `lecture.py` (`federation-v1.json`) :
     * refuse BOM UTF-8, clés en double (même échappées), profondeur > 16, entiers hors 64 bits
     * signés, flottants non finis (`NaN`/`Infinity`), caractère NUL et demi-caractères UTF-16.
     */
    fun parseStrictObject(
        text: String,
        maxBytes: Int = 64 * 1024,
        maxDepth: Int = Parser.MAX_PROFONDEUR,
    ): Map<String, Any?> {
        require(text.toByteArray(Charsets.UTF_8).size <= maxBytes) {
            "objet JSON trop volumineux (> $maxBytes octets)"
        }
        val doc = Parser(text, strict = true, maxDepth = maxDepth).parseDocument()
        @Suppress("UNCHECKED_CAST")
        return doc as? Map<String, Any?> ?: throw JsonError("un objet JSON est attendu")
    }

    /** Ramène les entiers Kotlin à [BigInteger] et les flottants à [Double]. */
    private fun normalize(v: Any?): Any? = when (v) {
        null, is Boolean, is String, is BigInteger, is Double -> v
        is Int -> BigInteger.valueOf(v.toLong())
        is Long -> BigInteger.valueOf(v)
        is Short -> BigInteger.valueOf(v.toLong())
        is Byte -> BigInteger.valueOf(v.toLong())
        is Float -> v.toDouble()
        is List<*> -> v.map { normalize(it) }
        is Map<*, *> -> v.entries.associate { (k, x) ->
            (k as? String ?: throw JsonError("clé JSON non textuelle : $k")) to normalize(x)
        }
        else -> throw JsonError("type JSON non pris en charge : ${v::class.java.name}")
    }

    private fun write(sb: StringBuilder, v: Any?, sortKeys: Boolean) {
        when (v) {
            null -> sb.append("null")
            true -> sb.append("true")
            false -> sb.append("false")
            is String -> writeString(sb, v)
            is BigInteger -> sb.append(v.toString())
            is Double -> sb.append(pythonFloatRepr(v))
            is List<*> -> {
                sb.append('[')
                v.forEachIndexed { i, x -> if (i > 0) sb.append(','); write(sb, x, sortKeys) }
                sb.append(']')
            }
            is Map<*, *> -> {
                @Suppress("UNCHECKED_CAST")
                val entries = (v as Map<String, Any?>).entries.toList()
                    .let { if (sortKeys) it.sortedWith { a, b -> compareCodePoints(a.key, b.key) } else it }
                sb.append('{')
                entries.forEachIndexed { i, (k, x) ->
                    if (i > 0) sb.append(',')
                    writeString(sb, k); sb.append(':'); write(sb, x, sortKeys)
                }
                sb.append('}')
            }
            else -> throw JsonError("type JSON non pris en charge : ${v::class.java.name}")
        }
    }

    /** Ordre de `sorted()` de Python sur des `str` : par point de code. */
    fun compareCodePoints(a: String, b: String): Int {
        var i = 0
        var j = 0
        while (i < a.length && j < b.length) {
            val ca = a.codePointAt(i)
            val cb = b.codePointAt(j)
            if (ca != cb) return ca.compareTo(cb)
            i += Character.charCount(ca)
            j += Character.charCount(cb)
        }
        return (a.length - i).compareTo(b.length - j)
    }

    /** Échappement de `json.dumps(..., ensure_ascii=False)`. */
    private fun writeString(sb: StringBuilder, s: String) {
        sb.append('"')
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> if (c.code < 0x20) sb.append("\\u%04x".format(c.code)) else sb.append(c)
            }
        }
        sb.append('"')
    }

    /**
     * `repr(float)` de Python : plus courte écriture décimale qui redonne le même double ;
     * notation fixe si l'exposant décimal est dans [-4, 16[, sinon scientifique (`1e+16`, `1e-05`).
     */
    fun pythonFloatRepr(d: Double): String {
        if (d.isNaN()) return "NaN"
        if (d.isInfinite()) return if (d > 0) "Infinity" else "-Infinity"
        if (d == 0.0) return if (1.0 / d < 0) "-0.0" else "0.0"
        val (negative, digits, exp10) = shortestDigits(d)
        // valeur = 0.digits × 10^exp10 ; exposant scientifique = exp10 - 1
        val sciExp = exp10 - 1
        val sign = if (negative) "-" else ""
        return if (sciExp in -4 until 16) {
            val body = when {
                exp10 <= 0 -> "0." + "0".repeat(-exp10) + digits
                exp10 >= digits.length -> digits + "0".repeat(exp10 - digits.length) + ".0"
                else -> digits.substring(0, exp10) + "." + digits.substring(exp10)
            }
            sign + body
        } else {
            val mantissa = if (digits.length == 1) digits else digits[0] + "." + digits.substring(1)
            val e = if (sciExp < 0) "-" + "%02d".format(-sciExp) else "+" + "%02d".format(sciExp)
            "$sign${mantissa}e$e"
        }
    }

    /** Chiffres significatifs les plus courts (sans zéros de fin) et exposant tels que d = 0.D × 10^exp. */
    private fun shortestDigits(d: Double): Triple<Boolean, String, Int> {
        val negative = d < 0
        val a = Math.abs(d)
        for (precision in 1..17) {
            val bd = BigDecimal(a).round(java.math.MathContext(precision, java.math.RoundingMode.HALF_EVEN))
            if (bd.toDouble() == a) {
                val stripped = bd.stripTrailingZeros()
                val unscaled = stripped.unscaledValue().toString()
                // stripped = unscaled × 10^(-scale) ; 0.unscaled × 10^(len - scale)
                return Triple(negative, unscaled, unscaled.length - stripped.scale())
            }
        }
        throw JsonError("flottant non représentable : $d")
    }

    /** Analyseur JSON strict (RFC 8259), entiers → [BigInteger], autres nombres → [Double]. */
    private class Parser(
        private val s: String,
        private val strict: Boolean,
        private val maxDepth: Int = MAX_PROFONDEUR,
    ) {
        companion object {
            const val MAX_PROFONDEUR = 16
        }

        init {
            require(maxDepth >= 1) { "maxDepth invalide : $maxDepth" }
        }

        private var p = 0
        private var depth = 0

        fun parseDocument(): Any? {
            if (strict && s.startsWith("\uFEFF")) throw JsonError("BOM UTF-8 interdit")
            skipWs()
            val v = parseValue()
            skipWs()
            if (p != s.length) throw JsonError("données après la fin du JSON (position $p)")
            return v
        }

        private fun skipWs() {
            while (p < s.length && s[p] in " \t\n\r") p++
        }

        private fun parseValue(): Any? {
            if (p >= s.length) throw JsonError("JSON tronqué")
            return when (s[p]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> parseNumber()
            }
        }

        private fun literal(word: String, value: Any?): Any? {
            if (!s.startsWith(word, p)) throw JsonError("littéral invalide (position $p)")
            p += word.length
            return value
        }

        private fun parseObject(): Map<String, Any?> {
            if (++depth > maxDepth) throw JsonError("JSON trop imbriqué (> $maxDepth)")
            p++
            val out = LinkedHashMap<String, Any?>()
            skipWs()
            if (p < s.length && s[p] == '}') {
                p++
                depth--
                return out
            }
            while (true) {
                skipWs()
                if (p >= s.length || s[p] != '"') throw JsonError("clé attendue (position $p)")
                val k = parseString()
                if (strict && out.containsKey(k)) throw JsonError("clé en double : '$k'")
                skipWs()
                if (p >= s.length || s[p] != ':') throw JsonError("':' attendu (position $p)")
                p++
                skipWs()
                out[k] = parseValue()
                skipWs()
                if (p >= s.length) throw JsonError("objet tronqué")
                when (s[p]) {
                    ',' -> p++
                    '}' -> {
                        p++
                        depth--
                        return out
                    }
                    else -> throw JsonError("',' ou '}' attendu (position $p)")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            if (++depth > maxDepth) throw JsonError("JSON trop imbriqué (> $maxDepth)")
            p++
            val out = ArrayList<Any?>()
            skipWs()
            if (p < s.length && s[p] == ']') {
                p++
                depth--
                return out
            }
            while (true) {
                skipWs()
                out.add(parseValue())
                skipWs()
                if (p >= s.length) throw JsonError("tableau tronqué")
                when (s[p]) {
                    ',' -> p++
                    ']' -> {
                        p++
                        depth--
                        return out
                    }
                    else -> throw JsonError("',' ou ']' attendu (position $p)")
                }
            }
        }

        private fun parseString(): String {
            p++
            val sb = StringBuilder()
            while (true) {
                if (p >= s.length) throw JsonError("chaîne tronquée")
                val c = s[p++]
                when {
                    c == '"' -> {
                        val res = sb.toString()
                        if (strict) verifierUnicodeStrict(res)
                        return res
                    }
                    c == '\\' -> {
                        if (p >= s.length) throw JsonError("échappement tronqué")
                        when (val e = s[p++]) {
                            '"' -> sb.append('"'); '\\' -> sb.append('\\'); '/' -> sb.append('/')
                            'b' -> sb.append('\b'); 'f' -> sb.append('\u000C'); 'n' -> sb.append('\n')
                            'r' -> sb.append('\r'); 't' -> sb.append('\t')
                            'u' -> {
                                if (p + 4 > s.length) throw JsonError("\\u tronqué")
                                val hex = s.substring(p, p + 4)
                                if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                                    throw JsonError("échappement \\u invalide : '$hex'")
                                }
                                sb.append(hex.toInt(16).toChar())
                                p += 4
                            }
                            else -> throw JsonError("échappement invalide \\$e")
                        }
                    }
                    c.code < 0x20 -> throw JsonError("caractère de contrôle non échappé")
                    else -> sb.append(c)
                }
            }
        }

        private fun verifierUnicodeStrict(res: String) {
            var i = 0
            while (i < res.length) {
                val c = res[i]
                if (c.code == 0) throw JsonError("caractère NUL interdit dans le JSON")
                if (Character.isHighSurrogate(c)) {
                    if (i + 1 >= res.length || !Character.isLowSurrogate(res[i + 1])) {
                        throw JsonError("demi-caractère UTF-16 isolé interdit")
                    }
                    i += 2
                    continue
                }
                if (Character.isLowSurrogate(c)) {
                    throw JsonError("demi-caractère UTF-16 isolé interdit")
                }
                i++
            }
        }

        private fun parseNumber(): Any {
            val start = p
            if (p < s.length && s[p] == '-') p++
            if (p >= s.length || !s[p].isDigit()) throw JsonError("nombre invalide (position $start)")
            if (s[p] == '0') {
                p++
                if (p < s.length && s[p].isDigit()) throw JsonError("zéro en tête interdit (position $start)")
            } else {
                while (p < s.length && s[p].isDigit()) p++
            }
            var isFloat = false
            if (p < s.length && s[p] == '.') {
                isFloat = true; p++
                if (p >= s.length || !s[p].isDigit()) throw JsonError("nombre invalide (position $start)")
                while (p < s.length && s[p].isDigit()) p++
            }
            if (p < s.length && (s[p] == 'e' || s[p] == 'E')) {
                isFloat = true; p++
                if (p < s.length && (s[p] == '+' || s[p] == '-')) p++
                if (p >= s.length || !s[p].isDigit()) throw JsonError("nombre invalide (position $start)")
                while (p < s.length && s[p].isDigit()) p++
            }
            val raw = s.substring(start, p)
            if (isFloat) {
                val d = raw.toDouble()
                if (strict && !d.isFinite()) throw JsonError("nombre flottant infini interdit : '$raw'")
                return d
            }
            val bi = BigInteger(raw)
            if (strict && (bi < BigInteger.valueOf(Long.MIN_VALUE) || bi > BigInteger.valueOf(Long.MAX_VALUE))) {
                throw JsonError("entier hors 64 bits : '$raw'")
            }
            return bi
        }
    }
}
