package ca.technomagniaque.agentbus.federation

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.provisionnement.QrInscription
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Tests du modèle unique « ma zone » et de son stockage sûr (A5, A6, A13, Quitter cette zone). */
class MaZoneStoreTest {

    private class FakeSharedPreferences(initial: Map<String, String> = emptyMap()) : SharedPreferences {
        private val valeurs = initial.toMutableMap()
        var ecritures = 0
            private set

        fun contenuBrut(cle: String): String? = valeurs[cle]

        override fun getAll(): MutableMap<String, *> = valeurs.toMutableMap()
        override fun getString(key: String?, defValue: String?): String? = valeurs[key] ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = defValue
        override fun getLong(key: String?, defValue: Long): Long = defValue
        override fun getFloat(key: String?, defValue: Float): Float = defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = defValue
        override fun contains(key: String?): Boolean = valeurs.containsKey(key)
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val ajouts = linkedMapOf<String, String?>()
            private val suppressions = mutableSetOf<String>()
            private var vider = false

            override fun putString(key: String?, value: String?): SharedPreferences.Editor = apply {
                if (key != null) ajouts[key] = value
            }
            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = this
            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = this
            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = this
            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = this
            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = this
            override fun remove(key: String?): SharedPreferences.Editor = apply {
                if (key != null) suppressions += key
            }
            override fun clear(): SharedPreferences.Editor = apply { vider = true }
            override fun commit(): Boolean {
                apply()
                return true
            }
            override fun apply() {
                ecritures++
                if (vider) valeurs.clear()
                suppressions.forEach { valeurs.remove(it) }
                ajouts.forEach { (k, v) -> if (v == null) valeurs.remove(k) else valeurs[k] = v }
            }
        }
    }

    private fun contexteAvecPrefs(prefs: SharedPreferences): Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = prefs
    }

    private fun creerZoneExemple(zoneId: String = "exemple-zone", nomZone: String = "Zone Exemple"): MaZone {
        val pki = TestPki("CA $nomZone")
        val caPem = CertificateChainValidator.toPem(listOf(pki.caCert))
        return MaZone(
            zoneId = zoneId,
            nomZone = nomZone,
            organisationId = "org-$zoneId",
            nomOrganisation = "Organisation $nomZone",
            caPem = caPem,
            caSha256 = QrInscription.sha256Certificat(pki.caCert),
            identiteMachine = "telephone-x7k2",
            typeClient = TypeClientZone.TELEPHONE,
            groupe = RattachementGroupe(
                groupeId = "groupe-principal",
                typeControleur = TypeControleur.PRINCIPAL,
                controleurAdresse = "controleur@coord-$zoneId",
            ),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(
                AccesPasserelle("gw.$zoneId.example", 8883, CheminLien.WAN_SANS_VPN, priorite = 1),
                AccesPasserelle("2001:db8:2::10", 8883, CheminLien.VPN, priorite = 2),
            ),
            inscritLe = "2026-12-22T23:00:00Z",
        )
    }

    @Test
    fun applicationNeuveEstVideSansZoneNiEcriture() {
        val prefs = FakeSharedPreferences()
        val store = MaZoneStore(contexteAvecPrefs(prefs))
        assertNull("A17 : une app neuve ne doit contenir aucune zone", store.charger())
        assertEquals(0, prefs.ecritures)
    }

    @Test
    fun enregistreRelitEtRefuseSecondeZoneSansRienModifier() {
        val prefs = FakeSharedPreferences()
        val store = MaZoneStore(contexteAvecPrefs(prefs))
        val zone1 = creerZoneExemple("zone-a", "Zone A")
        val zone2 = creerZoneExemple("zone-b", "Zone B")

        store.enregistrerNouvelleZone(zone1)
        val jsonAvant = prefs.contenuBrut("ma_zone_json_v1")
        assertNotNull(jsonAvant)
        assertEquals(zone1, store.charger())
        assertFalse("aucune table de droits locaux ne doit exister", jsonAvant!!.contains("regles"))
        assertFalse(jsonAvant.contains("sujets_autorises"))

        // A6 : seconde invitation refusée sans rien modifier
        var refuse = false
        try {
            store.enregistrerNouvelleZone(zone2)
        } catch (_: ZoneDejaJointeException) {
            refuse = true
        }
        assertTrue("A6 : une seconde zone doit être refusée", refuse)
        assertEquals(jsonAvant, prefs.contenuBrut("ma_zone_json_v1"))
        assertEquals(zone1, store.charger())
    }

    @Test
    fun quitterCetteZoneExigeConfirmationEtEffaceClesEtReglages() {
        val prefs = FakeSharedPreferences()
        val store = MaZoneStore(contexteAvecPrefs(prefs))
        val zone1 = creerZoneExemple("zone-a", "Zone A")
        store.enregistrerNouvelleZone(zone1)

        var clesEffacees = false
        var reglagesEffaces = false

        // Sans confirmation explicite : refusé, rien n'est effacé
        var refuseSansConf = false
        try {
            store.quitterZone(
                confirmationExplicite = false,
                effacerCles = { clesEffacees = true },
                effacerReglages = { reglagesEffaces = true },
            )
        } catch (_: IllegalArgumentException) {
            refuseSansConf = true
        }
        assertTrue(refuseSansConf)
        assertFalse(clesEffacees)
        assertFalse(reglagesEffaces)
        assertNotNull(store.charger())

        // Avec confirmation explicite : clés, réglages et zone effacés
        store.quitterZone(
            confirmationExplicite = true,
            effacerCles = { z -> assertEquals(zone1, z); clesEffacees = true },
            effacerReglages = { reglagesEffaces = true },
        )
        assertTrue(clesEffacees)
        assertTrue(reglagesEffaces)
        assertNull(store.charger())

        // Après avoir quitté, on peut rejoindre une nouvelle zone
        val zone2 = creerZoneExemple("zone-b", "Zone B")
        store.enregistrerNouvelleZone(zone2)
        assertEquals(zone2, store.charger())
    }

    @Test
    fun configurationZoneIllisibleLeveErreurEtPreserveFichier() {
        val corrompu = "{json-corrompu"
        val prefs = FakeSharedPreferences(mapOf("ma_zone_json_v1" to corrompu))
        val store = MaZoneStore(contexteAvecPrefs(prefs))

        var errChargement = false
        try {
            store.charger()
        } catch (_: ZoneIllisibleException) {
            errChargement = true
        }
        assertTrue("A13 : zone illisible doit lever ZoneIllisibleException", errChargement)

        var errEcrasement = false
        try {
            store.enregistrerNouvelleZone(creerZoneExemple())
        } catch (_: ZoneIllisibleException) {
            errEcrasement = true
        }
        assertTrue("A13 : enregistrerNouvelleZone ne doit pas écraser une config illisible", errEcrasement)
        assertEquals(corrompu, prefs.contenuBrut("ma_zone_json_v1"))
        assertEquals(0, prefs.ecritures)
    }
}
