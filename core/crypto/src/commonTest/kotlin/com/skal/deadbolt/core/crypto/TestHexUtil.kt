package com.skal.deadbolt.core.crypto

internal fun String.hexToBytes(): ByteArray {
    val clean = replace(" ", "").replace("\n", "").replace("\r", "")
    require(clean.length % 2 == 0) { "Hex string must have even length: ${clean.length}" }
    return ByteArray(clean.length / 2) { i ->
        val high = hexNibble(clean[i * 2])
        val low = hexNibble(clean[i * 2 + 1])
        ((high shl 4) or low).toByte()
    }
}

internal fun ByteArray.toHexLower(): String {
    val hexChars = "0123456789abcdef"
    val out = CharArray(size * 2)
    for (i in indices) {
        val v = this[i].toInt() and 0xFF
        out[i * 2] = hexChars[v ushr 4]
        out[i * 2 + 1] = hexChars[v and 0x0F]
    }
    return out.concatToString()
}

private fun hexNibble(ch: Char): Int = when (ch) {
    in '0'..'9' -> ch.code - '0'.code
    in 'a'..'f' -> 10 + (ch.code - 'a'.code)
    in 'A'..'F' -> 10 + (ch.code - 'A'.code)
    else -> throw IllegalArgumentException("Invalid hex character: $ch")
}
