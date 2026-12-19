package ca.technomagniaque.agentbus.tls

import java.security.InvalidKeyException
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureSpi
import java.util.concurrent.atomic.AtomicInteger

/**
 * Imite une clé StrongBox de l'Android Keystore sur la JVM :
 * - [OpaqueKey] : clé EC opaque (aucun encodage, aucun paramètre lisible), que le fournisseur Bouncy
 *   Castle refuse (`InvalidKeyException`) exactement comme une clé du Keystore ;
 * - [provider] : seul fournisseur qui sait l'utiliser, et **uniquement en `NONEwithECDSA`**
 *   (comme une clé créée avec `DIGEST_NONE`) ; chaque signature est comptée dans [signatures].
 */
object FakeStrongBox {

    class OpaqueKey(internal val inner: PrivateKey) : PrivateKey {
        override fun getAlgorithm() = "EC"
        override fun getFormat(): String? = null
        override fun getEncoded(): ByteArray? = null
    }

    val signatures = AtomicInteger()

    @Suppress("DEPRECATION")   // constructeur (String, double, String) : seul présent dans android.jar
    val provider: Provider = object : Provider("FakeStrongBox", 1.0, "clé opaque, NONEwithECDSA seulement") {
        init {
            put("Signature.NONEwithECDSA", NoneWithEcdsa::class.java.name)
        }
    }

    class NoneWithEcdsa : SignatureSpi() {
        private var delegate: Signature? = null

        override fun engineInitSign(privateKey: PrivateKey?) {
            val key = privateKey as? OpaqueKey ?: throw InvalidKeyException("clé non opaque refusée")
            delegate = Signature.getInstance("NONEwithECDSA", "SunEC").apply { initSign(key.inner) }
        }

        override fun engineInitVerify(publicKey: PublicKey?) = throw InvalidKeyException("signature seulement")
        override fun engineUpdate(b: Byte) = delegate!!.update(b)
        override fun engineUpdate(b: ByteArray, off: Int, len: Int) = delegate!!.update(b, off, len)
        override fun engineSign(): ByteArray = delegate!!.sign().also { signatures.incrementAndGet() }
        override fun engineVerify(sigBytes: ByteArray?) = throw UnsupportedOperationException()
        @Deprecated("API JCA") override fun engineSetParameter(param: String?, value: Any?) = throw UnsupportedOperationException()
        @Deprecated("API JCA") override fun engineGetParameter(param: String?): Any = throw UnsupportedOperationException()
    }
}
