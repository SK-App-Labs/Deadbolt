package com.skal.deadbolt.core.vault.codec

import com.skal.deadbolt.core.vault.VaultFormatException

/**
 * Lightweight, immutable XML element node for KDBX 4 and KeePass Key File XML documents.
 */
data class XmlElement(
    val name: String,
    val attributes: Map<String, String> = emptyMap(),
    val children: List<XmlElement> = emptyList(),
    val text: String? = null
) {
    fun child(tagName: String): XmlElement? = children.firstOrNull { it.name == tagName }

    fun childrenNamed(tagName: String): List<XmlElement> = children.filter { it.name == tagName }

    fun childText(tagName: String): String? = child(tagName)?.text
}

/**
 * Pure-Kotlin, zero-dependency, XXE-proof strict XML parser and writer tailored for KDBX 4.
 *
 * Security guarantees:
 * - Unconditionally rejects `<!DOCTYPE` and `<!ENTITY` declarations (immune to XXE / Billion Laughs).
 * - Enforces maximum nesting depth ([MAX_DEPTH]) and maximum element count ([MAX_ELEMENTS]).
 * - Properly escapes and unescapes XML predefined entities and decimal/hex numeric character references.
 */
object StrictXmlCodec {

    const val MAX_DEPTH: Int = 128
    const val MAX_ELEMENTS: Int = 500_000

    fun parse(xml: String): XmlElement {
        val parser = Parser(xml)
        return parser.parseDocument()
    }

    fun serialize(root: XmlElement, includeXmlDeclaration: Boolean = true): String {
        val sb = StringBuilder(4096)
        if (includeXmlDeclaration) {
            sb.append("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n")
        }
        writeElement(sb, root, indent = 0)
        return sb.toString()
    }

    fun escapeText(raw: String): String {
        val sb = StringBuilder(raw.length + 16)
        for (ch in raw) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&apos;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun writeElement(sb: StringBuilder, element: XmlElement, indent: Int) {
        repeat(indent) { sb.append("  ") }
        sb.append('<').append(element.name)
        for ((k, v) in element.attributes) {
            sb.append(' ').append(k).append("=\"").append(escapeText(v)).append('"')
        }
        if (element.children.isEmpty() && element.text == null) {
            sb.append(" />\n")
            return
        }
        sb.append('>')
        if (element.children.isNotEmpty()) {
            sb.append('\n')
            for (child in element.children) {
                writeElement(sb, child, indent + 1)
            }
            repeat(indent) { sb.append("  ") }
        } else if (element.text != null) {
            sb.append(escapeText(element.text))
        }
        sb.append("</").append(element.name).append(">\n")
    }

    private class Parser(private val src: String) {
        private var pos: Int = 0
        private var elementCount: Int = 0

        fun parseDocument(): XmlElement {
            // Strip optional UTF-8 BOM
            if (src.isNotEmpty() && src[0] == '\uFEFF') {
                pos = 1
            }
            skipPrologAndComments()
            if (pos >= src.length || src[pos] != '<') {
                throw VaultFormatException("Expected root XML element.")
            }
            val root = parseElement(depth = 1)
            skipTrailingWhitespaceAndComments()
            if (pos < src.length) {
                throw VaultFormatException("Unexpected trailing content after root XML element.")
            }
            return root
        }

        private fun skipPrologAndComments() {
            while (pos < src.length) {
                skipWhitespace()
                when {
                    startsWith("<?") -> skipProcessingInstruction()
                    startsWith("<!--") -> skipComment()
                    startsWithIgnoreCase("<!DOCTYPE") || startsWithIgnoreCase("<!ENTITY") -> {
                        throw VaultFormatException(
                            "Forbidden XML declaration (DOCTYPE/ENTITY rejected for XXE protection)."
                        )
                    }
                    else -> return
                }
            }
        }

        private fun skipTrailingWhitespaceAndComments() {
            while (pos < src.length) {
                skipWhitespace()
                when {
                    startsWith("<!--") -> skipComment()
                    startsWith("<?") -> skipProcessingInstruction()
                    else -> return
                }
            }
        }

        private fun parseElement(depth: Int): XmlElement {
            if (depth > MAX_DEPTH) {
                throw VaultFormatException("XML nesting depth exceeds maximum limit of $MAX_DEPTH.")
            }
            elementCount++
            if (elementCount > MAX_ELEMENTS) {
                throw VaultFormatException("XML element count exceeds maximum limit of $MAX_ELEMENTS.")
            }

            expect('<')
            if (startsWithIgnoreCase("!DOCTYPE") || startsWithIgnoreCase("!ENTITY")) {
                throw VaultFormatException(
                    "Forbidden XML declaration (DOCTYPE/ENTITY rejected for XXE protection)."
                )
            }

            val name = parseName()
            if (name.isEmpty()) {
                throw VaultFormatException("Empty XML tag name at position $pos.")
            }

            val attributes = linkedMapOf<String, String>()
            while (true) {
                skipWhitespace()
                if (pos >= src.length) {
                    throw VaultFormatException("Unterminated XML start tag <$name>.")
                }
                if (startsWith("/>")) {
                    pos += 2
                    return XmlElement(name = name, attributes = attributes)
                }
                if (src[pos] == '>') {
                    pos++
                    break
                }
                val attrName = parseName()
                if (attrName.isEmpty()) {
                    throw VaultFormatException("Expected attribute name in <$name> at position $pos.")
                }
                skipWhitespace()
                expect('=')
                skipWhitespace()
                val attrVal = parseQuotedValue()
                attributes[attrName] = unescapeEntities(attrVal)
            }

            val children = mutableListOf<XmlElement>()
            val textBuilder = StringBuilder()
            var hasNonElementText = false

            while (true) {
                if (pos >= src.length) {
                    throw VaultFormatException("Unterminated XML element <$name>.")
                }
                if (startsWith("</")) {
                    pos += 2
                    val closingName = parseName()
                    skipWhitespace()
                    expect('>')
                    if (closingName != name) {
                        throw VaultFormatException("Mismatched XML closing tag: expected </$name>, got </$closingName>.")
                    }
                    break
                } else if (startsWith("<!--")) {
                    skipComment()
                } else if (startsWith("<![CDATA[")) {
                    textBuilder.append(parseCdata())
                    hasNonElementText = true
                } else if (startsWithIgnoreCase("<!DOCTYPE") || startsWithIgnoreCase("<!ENTITY")) {
                    throw VaultFormatException(
                        "Forbidden XML declaration (DOCTYPE/ENTITY rejected for XXE protection)."
                    )
                } else if (startsWith("<?")) {
                    skipProcessingInstruction()
                } else if (src[pos] == '<') {
                    children.add(parseElement(depth + 1))
                } else {
                    val start = pos
                    while (pos < src.length && src[pos] != '<') {
                        pos++
                    }
                    val rawSegment = src.substring(start, pos)
                    if (children.isEmpty()) {
                        textBuilder.append(unescapeEntities(rawSegment))
                        hasNonElementText = true
                    } else if (rawSegment.any { !it.isWhitespace() }) {
                        textBuilder.append(unescapeEntities(rawSegment))
                        hasNonElementText = true
                    }
                }
            }

            val finalText = when {
                children.isNotEmpty() -> null
                hasNonElementText -> textBuilder.toString()
                else -> ""
            }
            return XmlElement(
                name = name,
                attributes = attributes,
                children = children,
                text = finalText
            )
        }

        private fun parseCdata(): String {
            pos += "<![CDATA[".length
            val end = src.indexOf("]]>", pos)
            if (end < 0) {
                throw VaultFormatException("Unterminated CDATA section.")
            }
            val content = src.substring(pos, end)
            pos = end + 3
            return content
        }

        private fun skipComment() {
            pos += 4
            val end = src.indexOf("-->", pos)
            if (end < 0) {
                throw VaultFormatException("Unterminated XML comment.")
            }
            pos = end + 3
        }

        private fun skipProcessingInstruction() {
            pos += 2
            val end = src.indexOf("?>", pos)
            if (end < 0) {
                throw VaultFormatException("Unterminated XML processing instruction.")
            }
            pos = end + 2
        }

        private fun parseName(): String {
            val start = pos
            while (pos < src.length) {
                val ch = src[pos]
                if (ch.isLetterOrDigit() || ch == '_' || ch == '-' || ch == ':' || ch == '.') {
                    pos++
                } else {
                    break
                }
            }
            return src.substring(start, pos)
        }

        private fun parseQuotedValue(): String {
            if (pos >= src.length || (src[pos] != '"' && src[pos] != '\'')) {
                throw VaultFormatException("Expected quoted XML attribute value at position $pos.")
            }
            val quote = src[pos++]
            val start = pos
            while (pos < src.length && src[pos] != quote) {
                pos++
            }
            if (pos >= src.length) {
                throw VaultFormatException("Unterminated XML attribute value.")
            }
            val value = src.substring(start, pos)
            pos++ // consume closing quote
            return value
        }

        private fun expect(ch: Char) {
            if (pos >= src.length || src[pos] != ch) {
                throw VaultFormatException("Expected '$ch' in XML at position $pos.")
            }
            pos++
        }

        private fun skipWhitespace() {
            while (pos < src.length && src[pos].isWhitespace()) {
                pos++
            }
        }

        private fun startsWith(prefix: String): Boolean =
            src.regionMatches(pos, prefix, 0, prefix.length, ignoreCase = false)

        private fun startsWithIgnoreCase(prefix: String): Boolean =
            src.regionMatches(pos, prefix, 0, prefix.length, ignoreCase = true)

        private fun unescapeEntities(raw: String): String {
            if (!raw.contains('&')) return raw
            val out = StringBuilder(raw.length)
            var i = 0
            while (i < raw.length) {
                val ch = raw[i]
                if (ch != '&') {
                    out.append(ch)
                    i++
                    continue
                }
                val semi = raw.indexOf(';', i + 1)
                if (semi < 0) {
                    throw VaultFormatException("Unterminated XML entity reference.")
                }
                val entity = raw.substring(i + 1, semi)
                when {
                    entity == "amp" -> out.append('&')
                    entity == "lt" -> out.append('<')
                    entity == "gt" -> out.append('>')
                    entity == "quot" -> out.append('"')
                    entity == "apos" -> out.append('\'')
                    entity.startsWith("#x") || entity.startsWith("#X") -> {
                        val cp = entity.substring(2).toIntOrNull(16)
                            ?: throw VaultFormatException("Invalid hex XML character reference: &$entity;")
                        appendCodePoint(out, cp)
                    }
                    entity.startsWith("#") -> {
                        val cp = entity.substring(1).toIntOrNull(10)
                            ?: throw VaultFormatException("Invalid decimal XML character reference: &$entity;")
                        appendCodePoint(out, cp)
                    }
                    else -> throw VaultFormatException("Unsupported or external XML entity reference: &$entity;")
                }
                i = semi + 1
            }
            return out.toString()
        }

        private fun appendCodePoint(out: StringBuilder, codePoint: Int) {
            if (codePoint !in 0..0x10FFFF) {
                throw VaultFormatException("XML character reference out of Unicode range: $codePoint")
            }
            if (codePoint <= 0xFFFF) {
                out.append(codePoint.toChar())
            } else {
                val offset = codePoint - 0x10000
                out.append((0xD800 + (offset ushr 10)).toChar())
                out.append((0xDC00 + (offset and 0x3FF)).toChar())
            }
        }
    }
}
