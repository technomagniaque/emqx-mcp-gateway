package ca.technomagniaque.agentbus.bus

/** Lecture des vecteurs produits par le code Python (`src/test/resources`). */
object TestVectors {
    fun load(name: String): Any? {
        val text = TestVectors::class.java.classLoader!!.getResourceAsStream(name)!!
            .readBytes().toString(Charsets.UTF_8)
        return CanonicalJson.parse(text)
    }

    @Suppress("UNCHECKED_CAST")
    fun obj(v: Any?): Map<String, Any?> = v as Map<String, Any?>

    @Suppress("UNCHECKED_CAST")
    fun list(v: Any?): List<Any?> = v as List<Any?>
}
