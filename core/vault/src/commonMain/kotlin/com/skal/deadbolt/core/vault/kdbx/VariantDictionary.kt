package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.codec.LittleEndianReader
import com.skal.deadbolt.core.vault.codec.LittleEndianWriter

/**
 * KDBX 4 VariantDictionary binary serializer and parser (version 1.0).
 */
class VariantDictionary private constructor(
    private val entries: LinkedHashMap<String, VariantValue>
) {

    constructor() : this(linkedMapOf())

    sealed class VariantValue {
        abstract fun deepCopy(): VariantValue

        data class UInt32(val value: UInt) : VariantValue() {
            override fun deepCopy(): VariantValue = this
        }
        data class UInt64(val value: ULong) : VariantValue() {
            override fun deepCopy(): VariantValue = this
        }
        data class Bool(val value: Boolean) : VariantValue() {
            override fun deepCopy(): VariantValue = this
        }
        data class Int32(val value: Int) : VariantValue() {
            override fun deepCopy(): VariantValue = this
        }
        data class Int64(val value: Long) : VariantValue() {
            override fun deepCopy(): VariantValue = this
        }
        data class Str(val value: String) : VariantValue() {
            override fun deepCopy(): VariantValue = this
        }
        class Bytes(val value: ByteArray) : VariantValue() {
            override fun deepCopy(): VariantValue = Bytes(value.copyOf())

            override fun equals(other: Any?): Boolean =
                this === other || (other is Bytes && value.contentEquals(other.value))

            override fun hashCode(): Int = value.contentHashCode()
        }
    }

    fun keys(): Set<String> = entries.keys

    fun getValue(key: String): VariantValue? = entries[key]

    fun getUInt32(key: String): UInt? = (entries[key] as? VariantValue.UInt32)?.value

    fun getUInt64(key: String): ULong? = (entries[key] as? VariantValue.UInt64)?.value

    fun getBool(key: String): Boolean? = (entries[key] as? VariantValue.Bool)?.value

    fun getInt32(key: String): Int? = (entries[key] as? VariantValue.Int32)?.value

    fun getInt64(key: String): Long? = (entries[key] as? VariantValue.Int64)?.value

    fun getString(key: String): String? = (entries[key] as? VariantValue.Str)?.value

    fun getBytes(key: String): ByteArray? = (entries[key] as? VariantValue.Bytes)?.value?.copyOf()

    fun putUInt32(key: String, value: UInt) {
        entries[key] = VariantValue.UInt32(value)
    }

    fun putUInt64(key: String, value: ULong) {
        entries[key] = VariantValue.UInt64(value)
    }

    fun putBool(key: String, value: Boolean) {
        entries[key] = VariantValue.Bool(value)
    }

    fun putInt32(key: String, value: Int) {
        entries[key] = VariantValue.Int32(value)
    }

    fun putInt64(key: String, value: Long) {
        entries[key] = VariantValue.Int64(value)
    }

    fun putString(key: String, value: String) {
        entries[key] = VariantValue.Str(value)
    }

    fun putBytes(key: String, value: ByteArray) {
        entries[key] = VariantValue.Bytes(value.copyOf())
    }

    fun asByteMap(): Map<String, ByteArray> {
        val out = linkedMapOf<String, ByteArray>()
        for ((k, v) in entries) {
            if (v is VariantValue.Bytes) {
                out[k] = v.value.copyOf()
            }
        }
        return out
    }

    fun isEmpty(): Boolean = entries.isEmpty()

    fun putValue(key: String, value: VariantValue) {
        entries[key] = value.deepCopy()
    }

    fun asValueMap(): Map<String, VariantValue> {
        val out = linkedMapOf<String, VariantValue>()
        for ((k, v) in entries) {
            out[k] = v.deepCopy()
        }
        return out
    }

    fun deepCopy(): VariantDictionary {
        val copy = linkedMapOf<String, VariantValue>()
        for ((k, v) in entries) {
            copy[k] = v.deepCopy()
        }
        return VariantDictionary(copy)
    }

    fun serialize(): ByteArray {
        val writer = LittleEndianWriter(256)
        try {
            writer.writeUShortLE(VERSION_1_0)
            for ((key, value) in entries) {
                val keyBytes = key.encodeToByteArray()
                when (value) {
                    is VariantValue.UInt32 -> {
                        writer.writeByte(TYPE_UINT32)
                        writer.writeIntLE(keyBytes.size)
                        writer.writeBytes(keyBytes)
                        writer.writeIntLE(4)
                        writer.writeUIntLE(value.value)
                    }
                    is VariantValue.UInt64 -> {
                        writer.writeByte(TYPE_UINT64)
                        writer.writeIntLE(keyBytes.size)
                        writer.writeBytes(keyBytes)
                        writer.writeIntLE(8)
                        writer.writeULongLE(value.value)
                    }
                    is VariantValue.Bool -> {
                        writer.writeByte(TYPE_BOOL)
                        writer.writeIntLE(keyBytes.size)
                        writer.writeBytes(keyBytes)
                        writer.writeIntLE(1)
                        writer.writeByte(if (value.value) 1 else 0)
                    }
                    is VariantValue.Int32 -> {
                        writer.writeByte(TYPE_INT32)
                        writer.writeIntLE(keyBytes.size)
                        writer.writeBytes(keyBytes)
                        writer.writeIntLE(4)
                        writer.writeIntLE(value.value)
                    }
                    is VariantValue.Int64 -> {
                        writer.writeByte(TYPE_INT64)
                        writer.writeIntLE(keyBytes.size)
                        writer.writeBytes(keyBytes)
                        writer.writeIntLE(8)
                        writer.writeLongLE(value.value)
                    }
                    is VariantValue.Str -> {
                        val strBytes = value.value.encodeToByteArray()
                        writer.writeByte(TYPE_STRING)
                        writer.writeIntLE(keyBytes.size)
                        writer.writeBytes(keyBytes)
                        writer.writeIntLE(strBytes.size)
                        writer.writeBytes(strBytes)
                    }
                    is VariantValue.Bytes -> {
                        writer.writeByte(TYPE_BYTES)
                        writer.writeIntLE(keyBytes.size)
                        writer.writeBytes(keyBytes)
                        writer.writeIntLE(value.value.size)
                        writer.writeBytes(value.value)
                    }
                }
            }
            writer.writeByte(TYPE_END)
            return writer.toByteArray()
        } finally {
            writer.close()
        }
    }

    companion object {
        private const val VERSION_1_0: Int = 0x0100
        private const val MAJOR_MASK: Int = 0xFF00
        private const val EXPECTED_MAJOR: Int = 0x0100

        private const val TYPE_END: Byte = 0x00
        private const val TYPE_UINT32: Byte = 0x04
        private const val TYPE_UINT64: Byte = 0x05
        private const val TYPE_BOOL: Byte = 0x08
        private const val TYPE_INT32: Byte = 0x0C
        private const val TYPE_INT64: Byte = 0x0D
        private const val TYPE_STRING: Byte = 0x18
        private const val TYPE_BYTES: Byte = 0x42

        fun parse(data: ByteArray): VariantDictionary {
            val reader = LittleEndianReader(data)
            val version = reader.readUShortLE()
            if ((version and MAJOR_MASK) != EXPECTED_MAJOR) {
                throw VaultFormatException("Unsupported VariantDictionary version: 0x${version.toString(16)}")
            }

            val map = linkedMapOf<String, VariantValue>()
            while (true) {
                val type = reader.readByte()
                if (type == TYPE_END) break

                val nameLen = reader.readIntLE()
                if (nameLen < 0 || nameLen > reader.remaining) {
                    throw VaultFormatException("Invalid VariantDictionary key length: $nameLen")
                }
                val name = reader.readBytes(nameLen).decodeToString()

                val valLen = reader.readIntLE()
                if (valLen < 0 || valLen > reader.remaining) {
                    throw VaultFormatException("Invalid VariantDictionary value length: $valLen for key '$name'")
                }

                val value: VariantValue = when (type) {
                    TYPE_UINT32 -> {
                        if (valLen != 4) throw VaultFormatException("UInt32 '$name' must be 4 bytes, got $valLen")
                        VariantValue.UInt32(reader.readUIntLE())
                    }
                    TYPE_UINT64 -> {
                        if (valLen != 8) throw VaultFormatException("UInt64 '$name' must be 8 bytes, got $valLen")
                        VariantValue.UInt64(reader.readULongLE())
                    }
                    TYPE_BOOL -> {
                        if (valLen != 1) throw VaultFormatException("Bool '$name' must be 1 byte, got $valLen")
                        VariantValue.Bool(reader.readByte() != 0.toByte())
                    }
                    TYPE_INT32 -> {
                        if (valLen != 4) throw VaultFormatException("Int32 '$name' must be 4 bytes, got $valLen")
                        VariantValue.Int32(reader.readIntLE())
                    }
                    TYPE_INT64 -> {
                        if (valLen != 8) throw VaultFormatException("Int64 '$name' must be 8 bytes, got $valLen")
                        VariantValue.Int64(reader.readLongLE())
                    }
                    TYPE_STRING -> {
                        VariantValue.Str(reader.readBytes(valLen).decodeToString())
                    }
                    TYPE_BYTES -> {
                        VariantValue.Bytes(reader.readBytes(valLen))
                    }
                    else -> throw VaultFormatException("Unsupported VariantDictionary type: 0x${(type.toInt() and 0xFF).toString(16)}")
                }
                map[name] = value
            }

            return VariantDictionary(map)
        }
    }
}
