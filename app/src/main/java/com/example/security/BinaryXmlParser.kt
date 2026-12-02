package com.example.security

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * Pure-Kotlin Android Binary XML (AXML) parser for inspecting compiled AndroidManifest.xml
 * and XML configuration files inside APK archives without external native dependencies.
 */
object BinaryXmlParser {

    private const val CHUNK_AXML_FILE = 0x00080003
    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_RESOURCE_IDS = 0x0180
    private const val CHUNK_START_NAMESPACE = 0x0100
    private const val CHUNK_END_NAMESPACE = 0x0101
    private const val CHUNK_START_TAG = 0x0102
    private const val CHUNK_END_TAG = 0x0103
    private const val CHUNK_TEXT = 0x0104

    private const val ATTR_TYPE_STRING = 0x03
    private const val ATTR_TYPE_INT_DEC = 0x10
    private const val ATTR_TYPE_INT_HEX = 0x11
    private const val ATTR_TYPE_INT_BOOLEAN = 0x12
    private const val ATTR_TYPE_REFERENCE = 0x01

    data class XmlNode(
        val name: String,
        val attributes: Map<String, String>,
        val children: MutableList<XmlNode> = mutableListOf()
    )

    fun parse(bytes: ByteArray): XmlNode? {
        if (bytes.size < 8) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val fileMagic = buf.getInt(0)
        if (fileMagic != CHUNK_AXML_FILE) {
            // Check if it happens to be plaintext UTF-8 XML
            val head = String(bytes, 0, minOf(bytes.size, 64), StandardCharsets.UTF_8).trimStart()
            return if (head.startsWith("<")) parsePlainXmlFallback(String(bytes, StandardCharsets.UTF_8)) else null
        }

        val fileSize = buf.getInt(4).coerceAtMost(bytes.size)
        var offset = 8
        var strings: List<String> = emptyList()
        val stack = ArrayDeque<XmlNode>()
        var root: XmlNode? = null

        while (offset + 8 <= fileSize) {
            val chunkType = buf.getShort(offset).toInt() and 0xFFFF
            val headerSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize < 8 || offset + chunkSize > fileSize) break

            when (chunkType) {
                CHUNK_STRING_POOL -> {
                    strings = parseStringPool(bytes, offset, chunkSize)
                }
                CHUNK_RESOURCE_IDS, CHUNK_START_NAMESPACE, CHUNK_END_NAMESPACE, CHUNK_TEXT -> {
                    // Handled / skipped cleanly
                }
                CHUNK_START_TAG -> {
                    if (offset + 36 <= fileSize) {
                        val nameIdx = buf.getInt(offset + 20)
                        val attrStart = buf.getShort(offset + 24).toInt() and 0xFFFF
                        val attrSize = (buf.getShort(offset + 26).toInt() and 0xFFFF).coerceAtLeast(20)
                        val attrCount = buf.getShort(offset + 28).toInt() and 0xFFFF
                        val tagName = strings.getOrElse(nameIdx) { "unknown" }
                        val attrs = linkedMapOf<String, String>()

                        var attrOffset = offset + 16 + attrStart
                        for (i in 0 until attrCount) {
                            if (attrOffset + 20 > offset + chunkSize) break
                            val attrNameIdx = buf.getInt(attrOffset + 4)
                            val rawValueIdx = buf.getInt(attrOffset + 8)
                            val valueType = (buf.get(attrOffset + 15).toInt() and 0xFF)
                            val valueData = buf.getInt(attrOffset + 16)

                            val attrName = strings.getOrElse(attrNameIdx) { "attr_$i" }
                            val attrValue = when (valueType) {
                                ATTR_TYPE_STRING -> {
                                    if (rawValueIdx >= 0 && rawValueIdx < strings.size) strings[rawValueIdx]
                                    else strings.getOrElse(valueData) { "" }
                                }
                                ATTR_TYPE_INT_BOOLEAN -> if (valueData != 0) "true" else "false"
                                ATTR_TYPE_INT_DEC -> valueData.toString()
                                ATTR_TYPE_INT_HEX -> "0x${valueData.toUInt().toString(16)}"
                                ATTR_TYPE_REFERENCE -> "@0x${valueData.toUInt().toString(16)}"
                                else -> {
                                    if (rawValueIdx >= 0 && rawValueIdx < strings.size) strings[rawValueIdx]
                                    else valueData.toString()
                                }
                            }
                            attrs[attrName] = attrValue
                            attrOffset += attrSize
                        }

                        val node = XmlNode(name = tagName, attributes = attrs)
                        if (root == null) root = node
                        stack.lastOrNull()?.children?.add(node)
                        stack.addLast(node)
                    }
                }
                CHUNK_END_TAG -> {
                    if (stack.isNotEmpty()) {
                        stack.removeLast()
                    }
                }
            }
            offset += chunkSize
        }
        return root
    }

    private fun parseStringPool(bytes: ByteArray, offset: Int, chunkSize: Int): List<String> {
        if (offset + 28 > bytes.size) return emptyList()
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringCount = buf.getInt(offset + 8).coerceAtLeast(0)
        val flags = buf.getInt(offset + 16)
        val stringsStart = buf.getInt(offset + 20)
        val isUtf8 = (flags and (1 shl 8)) != 0
        val poolStart = offset + stringsStart
        val offsetsBase = offset + 28

        val result = ArrayList<String>(minOf(stringCount, 20000))
        for (i in 0 until minOf(stringCount, 20000)) {
            if (offsetsBase + i * 4 + 4 > offset + chunkSize) break
            val strRelOffset = buf.getInt(offsetsBase + i * 4)
            val pos = poolStart + strRelOffset
            if (pos < 0 || pos >= offset + chunkSize) {
                result.add("")
                continue
            }
            val str = if (isUtf8) readUtf8String(bytes, pos, offset + chunkSize)
            else readUtf16String(bytes, pos, offset + chunkSize)
            result.add(str)
        }
        return result
    }

    private fun readUtf8String(bytes: ByteArray, start: Int, limit: Int): String {
        var pos = start
        if (pos >= limit) return ""
        // Skip char length (1 or 2 bytes)
        val cLen = bytes[pos].toInt() and 0xFF
        pos += if ((cLen and 0x80) != 0) 2 else 1
        if (pos >= limit) return ""
        var byteLen = bytes[pos].toInt() and 0xFF
        pos += 1
        if ((byteLen and 0x80) != 0) {
            if (pos >= limit) return ""
            byteLen = ((byteLen and 0x7F) shl 8) or (bytes[pos].toInt() and 0xFF)
            pos += 1
        }
        val safeLen = byteLen.coerceIn(0, (limit - pos).coerceAtLeast(0))
        return String(bytes, pos, safeLen, StandardCharsets.UTF_8)
    }

    private fun readUtf16String(bytes: ByteArray, start: Int, limit: Int): String {
        if (start + 2 > limit) return ""
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        var pos = start
        var charLen = buf.getShort(pos).toInt() and 0xFFFF
        pos += 2
        if ((charLen and 0x8000) != 0) {
            if (pos + 2 > limit) return ""
            charLen = ((charLen and 0x7FFF) shl 16) or (buf.getShort(pos).toInt() and 0xFFFF)
            pos += 2
        }
        val byteLen = (charLen * 2).coerceIn(0, (limit - pos).coerceAtLeast(0))
        return String(bytes, pos, byteLen, StandardCharsets.UTF_16LE)
    }

    private fun parsePlainXmlFallback(xml: String): XmlNode? {
        // Lightweight fallback for unit tests or plaintext XML configs
        val tagRegex = Regex("""<(/?)([A-Za-z0-9_:-]+)([^>]*)>""")
        val attrRegex = Regex("""([A-Za-z0-9_:-]+)\s*=\s*["']([^"']*)["']""")
        val stack = ArrayDeque<XmlNode>()
        var root: XmlNode? = null
        for (match in tagRegex.findAll(xml)) {
            val isClosing = match.groupValues[1] == "/"
            val name = match.groupValues[2]
            val rest = match.groupValues[3]
            val isSelfClosing = rest.trimEnd().endsWith("/")
            if (isClosing) {
                if (stack.isNotEmpty()) stack.removeLast()
            } else {
                val attrs = linkedMapOf<String, String>()
                for (a in attrRegex.findAll(rest)) {
                    val key = a.groupValues[1].substringAfter(":")
                    attrs[key] = a.groupValues[2]
                }
                val node = XmlNode(name = name, attributes = attrs)
                if (root == null) root = node
                stack.lastOrNull()?.children?.add(node)
                if (!isSelfClosing) stack.addLast(node)
            }
        }
        return root
    }
}
