package com.skal.deadbolt.core.generator.passphrase

/**
 * Indexed dictionary contract for Diceware passphrase generation.
 */
interface Wordlist {
    val size: Int
    operator fun get(index: Int): String
}

/**
 * Official EFF Large Wordlist (7,776 distinct English words, ~12.9248 bits/word).
 * Stored in 8 bytecode-safe chunks and lazily unpacked into a flat indexed array on first use.
 */
object EffLargeWordlist : Wordlist {

    private val words: Array<String> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        val list = ArrayList<String>(EffLargeWordlistData.WORD_COUNT)
        for (chunk in EffLargeWordlistData.CHUNKS) {
            var start = 0
            while (start <= chunk.length) {
                val nl = chunk.indexOf('\n', start)
                if (nl < 0) {
                    if (start < chunk.length) list.add(chunk.substring(start))
                    break
                } else {
                    list.add(chunk.substring(start, nl))
                    start = nl + 1
                }
            }
        }
        check(list.size == EffLargeWordlistData.WORD_COUNT) {
            "EFF Large Wordlist integrity error: expected ${EffLargeWordlistData.WORD_COUNT} words, got ${list.size}."
        }
        list.toTypedArray()
    }

    override val size: Int
        get() = EffLargeWordlistData.WORD_COUNT

    override operator fun get(index: Int): String = words[index]

    internal val expectedCanonicalSha256: String
        get() = EffLargeWordlistData.CANONICAL_WORDS_SHA256
}
