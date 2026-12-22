package ca.technomagniaque.agentbus.federation

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Tests de persistance sûre de la configuration de fédération (lot 4a — A13). */
class FederationStoreTest {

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

    @Test
    fun configurationIllisibleLeveUneErreurEtConserveLeFichierSansRemplacementSilencieux() {
        val corrompu = "{json-corrompu-avec-revocation"
        val prefs = FakeSharedPreferences(mapOf("config_json_v1" to corrompu))
        val store = FederationStore(contexteAvecPrefs(prefs))
        val ca = TestPki("CA Test").caCert

        var erreurLevee = false
        try {
            store.chargerOuDefaut(ca, EndpointSelector.uniqueEndpoint("gw.test.example", 8883))
        } catch (_: FederationIllisibleException) {
            erreurLevee = true
        }
        assertTrue("A13 : une configuration illisible ne doit jamais être remplacée en silence par le défaut", erreurLevee)
        assertEquals(corrompu, prefs.contenuBrut("config_json_v1"))
        assertEquals(0, prefs.ecritures)

        // L'enregistrement refuse aussi d'écraser une configuration illisible (préserve les révocations potentielles).
        var ecrasementRefuse = false
        try {
            store.enregistrer(ConfigurationFederation.localeParDefaut(caSha256 = "a".repeat(64)))
        } catch (_: FederationIllisibleException) {
            ecrasementRefuse = true
        }
        assertTrue("A13 : enregistrer ne doit pas écraser une configuration illisible", ecrasementRefuse)
        assertEquals(corrompu, prefs.contenuBrut("config_json_v1"))
        assertEquals(0, prefs.ecritures)
    }

    @Test
    fun configurationBlancheCorrompueLeveUneErreurEtConserveLeFichier() {
        val prefs = FakeSharedPreferences(mapOf("config_json_v1" to "   "))
        val store = FederationStore(contexteAvecPrefs(prefs))
        val ca = TestPki("CA Test").caCert

        var erreurLevee = false
        try {
            store.chargerOuDefaut(ca, EndpointSelector.uniqueEndpoint("gw.test.example", 8883))
        } catch (_: FederationIllisibleException) {
            erreurLevee = true
        }
        assertTrue("A13 : une configuration vide/blanche déjà présente doit signaler une erreur", erreurLevee)
        assertEquals("   ", prefs.contenuBrut("config_json_v1"))
        assertEquals(0, prefs.ecritures)
    }

    @Test
    fun configurationValideAvecRevocationEstRelueIntacte() {
        val base = ConfigurationFederation.localeParDefaut(caSha256 = "a".repeat(64))
        val revoquee = base.copy(organisations = base.organisations.map { it.copy(revoquee = true) })
        val prefs = FakeSharedPreferences(mapOf("config_json_v1" to revoquee.toJson()))
        val store = FederationStore(contexteAvecPrefs(prefs))
        val ca = TestPki("CA Test").caCert

        val relue = store.chargerOuDefaut(ca, EndpointSelector.uniqueEndpoint("gw.test.example", 8883))
        assertTrue(relue.organisation("org-locale")!!.revoquee)
    }

    @Test
    fun configurationAbsenteRetourneLeDefautSansEcriture() {
        val prefs = FakeSharedPreferences()
        val store = FederationStore(contexteAvecPrefs(prefs))
        val ca = TestPki("CA Test").caCert

        val cfg = store.chargerOuDefaut(ca, EndpointSelector.uniqueEndpoint("gw.test.example", 8883))
        assertEquals("apart-lab", cfg.zoneLocale)
        assertEquals(0, prefs.ecritures)
        assertFalse(prefs.contains("config_json_v1"))
    }
}
