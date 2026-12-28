package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.CanonicalJson
import java.math.BigInteger
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.ResolverStyle
import java.util.Base64

/** Erreur protocolaire portant exactement le code § 4 / § 2 de `PROTOCOLE-PASSERELLE.md`. */
class ErreurFederationProtocole(
    val code: String,
    override val message: String,
) : IllegalArgumentException(message)

enum class TypeMembre(val libelle: String) {
    AGENT("agent"),
    CONTROLEUR("controleur"),
    SOUSCONTROLEUR("souscontroleur"),
    TELEPHONE("telephone"),
    CONNECTEUR("connecteur"),
    PASSERELLE("passerelle"),
    ADMIN("admin");

    companion object {
        val CLIENTS: Set<TypeMembre> = setOf(AGENT, CONTROLEUR, SOUSCONTROLEUR, TELEPHONE)
        val RELAIS: Set<TypeMembre> = setOf(CONNECTEUR, PASSERELLE)
        val DE_GROUPE: Set<TypeMembre> = setOf(AGENT, TELEPHONE)
        val MACHINES: Set<TypeMembre> = setOf(AGENT, SOUSCONTROLEUR, TELEPHONE)

        fun parLibelle(libelle: String): TypeMembre? = entries.firstOrNull { it.libelle == libelle }
    }
}

data class MembreProtocole(
    val type: TypeMembre,
    val nom: String,
    val cleOrdres: Boolean = false,
) {
    val cn: String get() = "${type.libelle}-$nom"
    val estMachine: Boolean get() = type in TypeMembre.MACHINES
}

data class AdresseStricte(
    val kind: String,
    val machine: String,
    val instance: String? = null,
) {
    override fun toString(): String =
        if (instance != null) "$kind@$machine/$instance" else "$kind@$machine"
}

/**
 * Validateurs stricts conformes à `lecture.py`, `adresses.py` et `membres.py` (`federation-v1.json`, § 4).
 */
object LectureStricteProtocole {
    const val MAX_ENVELOPPE = 60 * 1024
    const val MAX_SAUTS = 8
    const val DUREE_MAX_S = 600L
    const val TOLERANCE_HORLOGE_S = 120L
    const val MAX_CERT_PEM = 8192
    const val MAX_SIGNATURE = 80
    const val PRINCIPAL = "principal"
    const val SUFFIXE_ORDRES = "-ordres"

    private val IDENTIFIANT_RE = Regex("^[a-z0-9](?:[a-z0-9._-]*[a-z0-9_])?$")
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")
    private val MESSAGE_ID_RE = Regex("^[A-Za-z0-9_-]{8,64}$")
    private val SUJET_RE = Regex("^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
    private val DATE_UTC_RE = Regex("^(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}):(\\d{2}):(\\d{2})Z$")
    private val DATE_FORMAT = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss").withResolverStyle(ResolverStyle.STRICT)
    private val ISO_ECRITURE = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC)
    private val ALIASES_ALL = setOf("*", "all", "tous", "everyone", "broadcast")

    fun refus(message: String, code: String = "champ_invalide"): Nothing =
        throw ErreurFederationProtocole(code, message)

    fun lireObjetJsonStrict(brut: String, maxBytes: Int): Map<String, Any?> {
        if (brut.toByteArray(Charsets.UTF_8).size > maxBytes) {
            refus("objet JSON trop volumineux (> $maxBytes octets)", "trop_gros")
        }
        return try {
            CanonicalJson.parseStrictObject(brut, maxBytes)
        } catch (e: Exception) {
            val msg = e.message.orEmpty()
            if (msg.startsWith("clé en double")) {
                refus(msg, "cle_en_double")
            }
            refus(msg.ifEmpty { "JSON invalide" }, "json_invalide")
        }
    }

    fun exigerChampsExacts(valeur: Any?, clesAttendues: Set<String>, contexte: String): Map<String, Any?> {
        @Suppress("UNCHECKED_CAST")
        val obj = valeur as? Map<String, Any?> ?: refus("$contexte : objet attendu")
        val absents = (clesAttendues - obj.keys).sorted()
        val inconnus = (obj.keys - clesAttendues).sorted()
        if (absents.isNotEmpty()) {
            refus("$contexte : champ absent (${absents.joinToString(", ")})")
        }
        if (inconnus.isNotEmpty()) {
            refus("$contexte : champ inconnu")
        }
        return obj
    }

    fun version1(valeur: Any?, nom: String): Int {
        if (valeur !is BigInteger || valeur != BigInteger.ONE) {
            refus("$nom : seule la version 1 est connue", "version_inconnue")
        }
        return 1
    }

    fun entierPositif(valeur: Any?, nom: String): Long {
        if (valeur !is BigInteger || valeur < BigInteger.ONE || valeur > BigInteger.valueOf(Long.MAX_VALUE)) {
            refus("$nom : entier positif attendu")
        }
        return valeur.toLong()
    }

    fun estSecours(cn: String, organisation: String): Boolean {
        val base = "${TypeMembre.ADMIN.libelle}-$organisation"
        return cn == base || cn == "$base-1" || cn == "$base-2" || cn == "$base-3"
    }

    fun controlerDates(emis: Instant, maintenant: Instant, vararg numeros: Long) {
        if (emis.isAfter(maintenant.plusSeconds(TOLERANCE_HORLOGE_S))) {
            refus("document daté dans le futur", "dates_incoherentes")
        }
        val maxNum = numeros.maxOrNull() ?: return
        if (maxNum > emis.epochSecond) {
            refus("numéro de version ou de mandat trop grand pour sa date", "version_excessive")
        }
    }

    fun chaine(valeur: Any?, maximum: Int, nom: String, vide: Boolean = false): String {
        if (valeur !is String || valeur.length > maximum || (!vide && valeur.isEmpty())) {
            refus("$nom : chaîne de $maximum caractères au plus attendue")
        }
        return valeur
    }

    fun facultatifChaine(valeur: Any?, maximum: Int, nom: String): String? =
        if (valeur == null) null else chaine(valeur, maximum, nom)

    fun identifiant(valeur: Any?, nom: String): String {
        val v = valeur as? String ?: refus("$nom : identifiant invalide")
        if (v.length !in 1..48 || !IDENTIFIANT_RE.matches(v)) {
            refus("$nom : identifiant invalide")
        }
        return v
    }

    fun machine(valeur: Any?, nom: String): String {
        val v = valeur as? String ?: refus("$nom : nom de machine invalide")
        if (v.length !in 1..64 || !IDENTIFIANT_RE.matches(v)) {
            refus("$nom : nom de machine invalide")
        }
        try {
            IdentifiantsZone.separerNumero(v)
        } catch (e: IllegalArgumentException) {
            refus(e.message ?: "$nom : fin de nom invalide")
        }
        return v
    }

    fun machineOrigine(valeur: Any?, nom: String): String {
        val m = machine(valeur, nom)
        val (_, num) = IdentifiantsZone.separerNumero(m)
        if (num != 1) {
            refus("$nom : nom d'origine attendu, sans numéro de remplaçant")
        }
        return m
    }

    fun nomQualifie(valeur: Any?, nom: String): String {
        val v = valeur as? String ?: refus("$nom : nom <organisation>/<certificat> attendu")
        val idx = v.indexOf('/')
        if (idx <= 0 || idx >= v.length - 1) {
            refus("$nom : nom <organisation>/<certificat> attendu")
        }
        val org = v.substring(0, idx)
        val cn = v.substring(idx + 1)
        if (cn.length > 64 || !IDENTIFIANT_RE.matches(cn)) {
            refus("$nom : nom <organisation>/<certificat> attendu")
        }
        identifiant(org, nom)
        return v
    }

    fun nomDeMembre(valeur: Any?, permis: Set<TypeMembre>, nom: String, numero: Boolean = false): String {
        val q = nomQualifie(valeur, nom)
        val org = q.substringBefore('/')
        val cn = q.substringAfter('/')
        val membre = try {
            lireCnMembre(cn, permis)
        } catch (_: ErreurFederationProtocole) {
            refus("$nom : ce type de membre n'est pas admis ici")
        }
        if (membre.cn == cn && (numero || !membre.estMachine || IdentifiantsZone.separerNumero(membre.nom).second == 1)) {
            return "$org/$cn"
        }
        refus("$nom : ce type de membre n'est pas admis ici")
    }

    fun lireCnMembre(cn: String, permis: Set<TypeMembre> = TypeMembre.entries.toSet()): MembreProtocole {
        val idx = cn.indexOf('-')
        if (idx <= 0) refus("type de membre inconnu ou inattendu ici", "type_inconnu")
        val prefixe = cn.substring(0, idx)
        var nom = cn.substring(idx + 1)
        val type = TypeMembre.parLibelle(prefixe)
        if (type == null || type !in permis || nom.isEmpty()) {
            refus("type de membre inconnu ou inattendu ici", "type_inconnu")
        }
        val ordres = type == TypeMembre.TELEPHONE && nom.endsWith(SUFFIXE_ORDRES)
        if (ordres) {
            nom = nom.removeSuffix(SUFFIXE_ORDRES)
        }
        if (type == TypeMembre.TELEPHONE && nom.endsWith(SUFFIXE_ORDRES)) {
            refus("nom de téléphone réservé", "type_inconnu")
        }
        if (type == TypeMembre.SOUSCONTROLEUR && nom == PRINCIPAL) {
            refus("« principal » désigne le contrôleur de la zone", "type_inconnu")
        }
        if (type in TypeMembre.MACHINES || type == TypeMembre.ADMIN) {
            machine(nom, "machine")
        } else {
            identifiant(nom, "membre")
        }
        return MembreProtocole(type, nom, ordres)
    }

    fun empreinteSha256(valeur: Any?, nom: String): String {
        if (valeur !is String || !HEX64_RE.matches(valeur)) {
            refus("$nom : empreinte SHA-256 en minuscules attendue")
        }
        return valeur
    }

    fun messageId(valeur: Any?, nom: String): String {
        if (valeur !is String || !MESSAGE_ID_RE.matches(valeur)) {
            refus("$nom : identifiant de message invalide")
        }
        return valeur
    }

    fun sujet(valeur: Any?, nom: String): String {
        if (valeur !is String || valeur.length > 128 || !SUJET_RE.matches(valeur)) {
            refus("$nom : sujet invalide")
        }
        return valeur
    }

    fun nature(valeur: Any?, nom: String): String {
        if (valeur != "donnee" && valeur != "ordre") {
            refus("$nom : « donnee » ou « ordre » attendu")
        }
        return valeur as String
    }

    fun dateUtcStrict(valeur: Any?, nom: String): Instant {
        if (valeur !is String || !DATE_UTC_RE.matches(valeur)) {
            refus("$nom : date AAAA-MM-JJTHH:MM:SSZ attendue")
        }
        return try {
            val ldt = LocalDateTime.parse(valeur.removeSuffix("Z"), DATE_FORMAT)
            ldt.toInstant(ZoneOffset.UTC)
        } catch (_: Exception) {
            refus("$nom : date impossible")
        }
    }

    fun ecrireDateUtc(instant: Instant): String = ISO_ECRITURE.format(instant)

    fun base64Strict(valeur: Any?, maximumOctets: Int, nom: String, exact: Int? = null): ByteArray {
        val v = valeur as? String ?: refus("$nom : base64 invalide")
        val maxLen = maximumOctets * 4 / 3 + 4
        if (v.isEmpty() || v.length > maxLen) {
            refus("$nom : base64 invalide")
        }
        val octets = try {
            Base64.getDecoder().decode(v)
        } catch (_: Exception) {
            refus("$nom : base64 invalide")
        }
        if (Base64.getEncoder().encodeToString(octets) != v) {
            refus("$nom : base64 invalide")
        }
        if (octets.size > maximumOctets || (exact != null && octets.size != exact)) {
            refus("$nom : longueur inattendue")
        }
        return octets
    }

    fun lireAdresseStricte(valeur: Any?, nom: String): AdresseStricte {
        val v = valeur as? String ?: refus("$nom : adresse invalide")
        if (v.length > 200) refus("$nom : adresse invalide")
        if (v in ALIASES_ALL) {
            refus("$nom : un destinataire précis est obligatoire", "destinataire_joker")
        }
        val arobase = v.indexOf('@')
        if (arobase < 0) refus("$nom : forme kind@machine/instance attendue")
        val kindPart = v.substring(0, arobase)
        val reste = v.substring(arobase + 1)
        val barre = reste.indexOf('/')
        val machinePart = if (barre >= 0) reste.substring(0, barre) else reste
        val instancePart = if (barre >= 0) reste.substring(barre + 1) else null
        if (barre >= 0 && instancePart.isNullOrEmpty()) {
            refus("$nom : forme kind@machine/instance attendue")
        }
        val k = exigerSegmentAdresse(kindPart, nom)
        val m = exigerSegmentAdresse(machinePart, nom)
        try {
            IdentifiantsZone.separerNumero(m)
        } catch (e: IllegalArgumentException) {
            refus(e.message ?: "$nom : adresse invalide")
        }
        val i = instancePart?.let { exigerSegmentAdresse(it, nom) }
        return AdresseStricte(k, m, i)
    }

    private fun exigerSegmentAdresse(seg: String, nom: String): String {
        if (seg in ALIASES_ALL) {
            refus("$nom : un destinataire précis est obligatoire", "destinataire_joker")
        }
        val nettoye = try {
            Addressing.sanitizeSegment(seg)
        } catch (_: Exception) {
            refus("$nom : adresse invalide")
        }
        if (nettoye != seg) {
            refus("$nom : adresse invalide")
        }
        return seg
    }
}
