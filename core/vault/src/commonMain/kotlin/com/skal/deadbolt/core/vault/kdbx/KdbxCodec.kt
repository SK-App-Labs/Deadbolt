package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.crypto.memory.ConstantTime
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.Argon2Kdf
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.crypto.primitives.CryptoAuthenticationException
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.StreamBlockCipher
import com.skal.deadbolt.core.crypto.primitives.platformArgon2Kdf
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformStreamBlockCipher
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import com.skal.deadbolt.core.vault.VaultAuthenticationException
import com.skal.deadbolt.core.vault.VaultCorruptionException
import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.codec.GzipCodec
import com.skal.deadbolt.core.vault.codec.LittleEndianReader
import com.skal.deadbolt.core.vault.codec.LittleEndianWriter
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultAttachment
import com.skal.deadbolt.core.vault.model.VaultUuid

data class KdbxWriteOptions(
    val cipher: KdbxCipher = KdbxCipher.CHACHA20,
    val compression: KdbxCompression = KdbxCompression.GZIP,
    val kdfParams: Argon2Params = Argon2Params.DEFAULT_MOBILE
)

data class KdbxReadMetadata(
    val formatVersionMajor: Int,
    val formatVersionMinor: Int,
    val cipher: KdbxCipher,
    val compression: KdbxCompression,
    val kdfParams: Argon2Params
)

data class KdbxReadResult(
    val vault: Vault,
    val metadata: KdbxReadMetadata
)

/**
 * Full KDBX 4.1 reader, writer, and cryptographic integrity verifier.
 */
class KdbxCodec(
    private val random: SecureRandomProvider = platformSecureRandom(),
    private val argon2Kdf: Argon2Kdf = platformArgon2Kdf(),
    private val digestProvider: DigestProvider = platformDigestProvider(),
    private val cipher: StreamBlockCipher = platformStreamBlockCipher()
) {

    fun write(
        vault: Vault,
        credentials: VaultCredentials,
        options: KdbxWriteOptions = KdbxWriteOptions()
    ): ByteArray {
        vault.ensureOpen()

        val masterSeed = random.nextBytes(KdbxConstants.MASTER_SEED_SIZE)
        val kdfSalt = random.nextBytes(KdbxConstants.KDF_SALT_SIZE)
        val ivSize = when (options.cipher) {
            KdbxCipher.CHACHA20 -> KdbxConstants.CHACHA20_IV_SIZE
            KdbxCipher.AES_256_CBC -> KdbxConstants.AES_CBC_IV_SIZE
        }
        val encryptionIv = random.nextBytes(ivSize)
        val innerStreamKey = random.nextSecretBytes(KdbxConstants.INNER_STREAM_KEY_SIZE)

        val kdfDictBytes = buildArgon2KdfDictionary(options.kdfParams, kdfSalt).serialize()
        val publicCustomDataBytes = if (vault.publicCustomDataValues.isNotEmpty()) {
            VariantDictionary().apply {
                for ((k, v) in vault.publicCustomDataValues) {
                    putValue(k, v)
                }
            }.serialize()
        } else {
            null
        }

        val headerWriter = LittleEndianWriter(512)
        val finalWriter = LittleEndianWriter(4096)

        var compositeKey: SecretBytes? = null
        var transformedKey: SecretBytes? = null
        var masterKey: SecretBytes? = null
        var rootHmacKey64: SecretBytes? = null
        var innerStream: ChaCha20InnerStream? = null
        var xmlBytes: ByteArray? = null
        var innerPayload: ByteArray? = null
        var maybeCompressed: ByteArray? = null
        var ciphertext: ByteArray? = null

        try {
            // 1. Build outer KDBX 4.1 header
            headerWriter.writeUIntLE(KdbxConstants.SIG1)
            headerWriter.writeUIntLE(KdbxConstants.SIG2)
            headerWriter.writeUIntLE(KdbxConstants.VERSION_4_1)

            val cipherUuid = when (options.cipher) {
                KdbxCipher.CHACHA20 -> KdbxConstants.CIPHER_CHACHA20_UUID.toByteArray()
                KdbxCipher.AES_256_CBC -> KdbxConstants.CIPHER_AES_256_CBC_UUID.toByteArray()
            }
            writeHeaderField(headerWriter, KdbxConstants.HEADER_CIPHER_ID, cipherUuid)

            val compFlag = when (options.compression) {
                KdbxCompression.NONE -> KdbxConstants.COMPRESSION_NONE
                KdbxCompression.GZIP -> KdbxConstants.COMPRESSION_GZIP
            }
            writeHeaderUInt32Field(headerWriter, KdbxConstants.HEADER_COMPRESSION_FLAGS, compFlag)
            writeHeaderField(headerWriter, KdbxConstants.HEADER_MASTER_SEED, masterSeed)
            writeHeaderField(headerWriter, KdbxConstants.HEADER_ENCRYPTION_IV, encryptionIv)
            writeHeaderField(headerWriter, KdbxConstants.HEADER_KDF_PARAMETERS, kdfDictBytes)
            if (publicCustomDataBytes != null) {
                writeHeaderField(headerWriter, KdbxConstants.HEADER_PUBLIC_CUSTOM_DATA, publicCustomDataBytes)
            }
            writeHeaderField(headerWriter, KdbxConstants.HEADER_END, HEADER_END_PADDING)

            val headerBytes = headerWriter.toByteArray()
            val headerSha256 = digestProvider.sha256(headerBytes)

            // 2. Key schedule: CompositeKey -> Argon2 TransformedKey -> MasterKey + RootHmacKey64
            compositeKey = credentials.composeCompositeKey(digestProvider)
            transformedKey = argon2Kdf.deriveKey(
                secret = compositeKey,
                salt = kdfSalt,
                params = options.kdfParams
            )
            masterKey = deriveMasterKey(masterSeed, transformedKey)
            rootHmacKey64 = HmacBlockStream.deriveRootHmacKey64(masterSeed, transformedKey, digestProvider)
            val headerHmac = HmacBlockStream.computeHeaderHmac(headerBytes, rootHmacKey64, digestProvider)

            // 3. Serialize XML with continuous ChaCha20 inner protected stream
            val sortedAttachments = vault.attachments.entries.sortedWith(
                compareBy<Map.Entry<String, VaultAttachment>> { it.key.toIntOrNull() ?: Int.MAX_VALUE }
                    .thenBy { it.key }
            )
            val attachmentRefRemap = sortedAttachments
                .mapIndexed { idx, entry -> entry.key to idx.toString() }
                .toMap()

            innerStream = ChaCha20InnerStream.fromStreamKey(innerStreamKey, digestProvider, cipher)
            xmlBytes = KdbxXmlMapper.serialize(vault, innerStream, attachmentRefRemap)

            // 4. Build inner header + XML payload
            innerPayload = buildInnerPayload(sortedAttachments.map { it.value }, innerStreamKey, xmlBytes)

            // 5. Optional GZip compression
            maybeCompressed = when (options.compression) {
                KdbxCompression.NONE -> innerPayload
                KdbxCompression.GZIP -> GzipCodec.gzip(innerPayload)
            }

            // 6. Outer cipher encryption
            ciphertext = when (options.cipher) {
                KdbxCipher.CHACHA20 -> cipher.xorChaCha20(masterKey, encryptionIv, maybeCompressed, initialCounter = 0)
                KdbxCipher.AES_256_CBC -> cipher.encryptAes256Cbc(masterKey, encryptionIv, maybeCompressed)
            }

            // 7. Encrypt-then-MAC HmacBlockStream
            val hmacStreamBytes = HmacBlockStream.encode(
                ciphertext = ciphertext,
                rootHmacKey64 = rootHmacKey64,
                blockSize = KdbxConstants.DEFAULT_HMAC_BLOCK_SIZE,
                digestProvider = digestProvider
            )

            // 8. Assemble final KDBX 4.1 container
            finalWriter.writeBytes(headerBytes)
            finalWriter.writeBytes(headerSha256)
            finalWriter.writeBytes(headerHmac)
            finalWriter.writeBytes(hmacStreamBytes)
            return finalWriter.toByteArray()
        } finally {
            headerWriter.close()
            finalWriter.close()
            innerStream?.close()
            innerStreamKey.close()
            compositeKey?.close()
            transformedKey?.close()
            masterKey?.close()
            rootHmacKey64?.close()
            masterSeed.fill(0)
            kdfSalt.fill(0)
            encryptionIv.fill(0)
            xmlBytes?.fill(0)
            innerPayload?.fill(0)
            maybeCompressed?.fill(0)
            ciphertext?.fill(0)
        }
    }

    fun read(kdbxBytes: ByteArray, credentials: VaultCredentials): Vault =
        readWithMetadata(kdbxBytes, credentials).vault

    fun readWithMetadata(kdbxBytes: ByteArray, credentials: VaultCredentials): KdbxReadResult {
        val parsed = decodeContainer(kdbxBytes, credentials, parseXmlVault = true)
        return KdbxReadResult(
            vault = requireNotNull(parsed.vault),
            metadata = parsed.metadata
        )
    }

    /**
     * Validates outer KDBX 4.x magic, version, cipher, compression, and Argon2 KDF dictionary
     * without requiring credentials (used to reject non-KDBX files prior to import).
     */
    fun inspectHeader(kdbxBytes: ByteArray): KdbxReadMetadata {
        val header = parseOuterHeader(kdbxBytes)
        return try {
            header.metadata
        } finally {
            header.wipeSecrets()
        }
    }

    /**
     * Verifies outer header integrity, credentials (Header HMAC-SHA-256), all payload block
     * HMACs, outer decryption/padding, GZip decompression, and inner header validity without
     * retaining a live [Vault] in memory.
     */
    fun verifyContainerIntegrity(kdbxBytes: ByteArray, credentials: VaultCredentials): KdbxReadMetadata =
        decodeContainer(kdbxBytes, credentials, parseXmlVault = false).metadata

    private class DecodedContainer(
        val vault: Vault?,
        val metadata: KdbxReadMetadata
    )

    private fun decodeContainer(
        kdbxBytes: ByteArray,
        credentials: VaultCredentials,
        parseXmlVault: Boolean
    ): DecodedContainer {
        val header = parseOuterHeader(kdbxBytes)

        var compositeKey: SecretBytes? = null
        var transformedKey: SecretBytes? = null
        var masterKey: SecretBytes? = null
        var rootHmacKey64: SecretBytes? = null
        var ciphertext: ByteArray? = null
        var maybeCompressed: ByteArray? = null
        var innerPayload: ByteArray? = null
        var innerStreamKey: SecretBytes? = null
        var innerStream: ChaCha20InnerStream? = null

        try {
            // 1. Key derivation & Header HMAC verification
            compositeKey = credentials.composeCompositeKey(digestProvider)
            transformedKey = argon2Kdf.deriveKey(
                secret = compositeKey,
                salt = header.kdfSalt,
                params = header.kdfParams,
                pepper = header.kdfPepper,
                associatedData = header.kdfAssocData
            )
            masterKey = deriveMasterKey(header.masterSeed, transformedKey)
            rootHmacKey64 = HmacBlockStream.deriveRootHmacKey64(header.masterSeed, transformedKey, digestProvider)

            val actualHeaderHmac = HmacBlockStream.computeHeaderHmac(header.headerBytes, rootHmacKey64, digestProvider)
            if (!ConstantTime.constantTimeEquals(header.expectedHeaderHmac, actualHeaderHmac)) {
                throw VaultAuthenticationException()
            }

            // 2. Verify all HmacBlockStream chunks
            val streamBytes = kdbxBytes.copyOfRange(header.payloadStartOffset, kdbxBytes.size)
            ciphertext = HmacBlockStream.decodeAndVerify(streamBytes, rootHmacKey64, digestProvider)

            // 3. Outer cipher decryption
            maybeCompressed = when (header.cipher) {
                KdbxCipher.CHACHA20 -> cipher.xorChaCha20(masterKey, header.encryptionIv, ciphertext, initialCounter = 0)
                KdbxCipher.AES_256_CBC -> try {
                    cipher.decryptAes256Cbc(masterKey, header.encryptionIv, ciphertext)
                } catch (e: CryptoAuthenticationException) {
                    throw VaultCorruptionException("Outer AES-256-CBC decryption/unpadding failed.", e)
                }
            }

            // 4. Optional GZip decompression (with zip-bomb protection)
            innerPayload = when (header.compression) {
                KdbxCompression.NONE -> maybeCompressed
                KdbxCompression.GZIP -> GzipCodec.gunzip(maybeCompressed)
            }

            // 5. Parse Inner Header
            val innerHeader = parseInnerHeader(innerPayload)
            innerStreamKey = innerHeader.streamKey

            if (!parseXmlVault) {
                innerHeader.attachments.values.forEach { it.close() }
                return DecodedContainer(vault = null, metadata = header.metadata)
            }

            // 6. Initialize continuous ChaCha20 inner stream & deserialize XML
            innerStream = ChaCha20InnerStream.fromStreamKey(innerStreamKey, digestProvider, cipher)
            val xmlBytes = innerPayload.copyOfRange(innerHeader.xmlStartOffset, innerPayload.size)
            val xmlText = try {
                xmlBytes.decodeToString()
            } finally {
                xmlBytes.fill(0)
            }

            val vault = try {
                KdbxXmlMapper.deserialize(
                    xmlText = xmlText,
                    innerStream = innerStream,
                    attachments = innerHeader.attachments,
                    publicCustomDataValues = header.publicCustomDataValues
                )
            } catch (t: Throwable) {
                innerHeader.attachments.values.forEach { it.close() }
                throw t
            }

            return DecodedContainer(vault = vault, metadata = header.metadata)
        } finally {
            innerStream?.close()
            innerStreamKey?.close()
            compositeKey?.close()
            transformedKey?.close()
            masterKey?.close()
            rootHmacKey64?.close()
            header.wipeSecrets()
            ciphertext?.fill(0)
            maybeCompressed?.fill(0)
            innerPayload?.fill(0)
        }
    }

    private class ParsedOuterHeader(
        val headerBytes: ByteArray,
        val expectedHeaderHmac: ByteArray,
        val payloadStartOffset: Int,
        val masterSeed: ByteArray,
        val encryptionIv: ByteArray,
        val kdfSalt: ByteArray,
        val kdfPepper: ByteArray,
        val kdfAssocData: ByteArray,
        val publicCustomDataValues: Map<String, VariantDictionary.VariantValue>,
        val cipher: KdbxCipher,
        val compression: KdbxCompression,
        val kdfParams: Argon2Params,
        val metadata: KdbxReadMetadata
    ) {
        fun wipeSecrets() {
            masterSeed.fill(0)
            encryptionIv.fill(0)
            kdfSalt.fill(0)
            kdfPepper.fill(0)
            kdfAssocData.fill(0)
        }
    }

    private fun parseOuterHeader(kdbxBytes: ByteArray): ParsedOuterHeader {
        if (kdbxBytes.size < 12) {
            throw VaultFormatException("File is too short to be a KDBX 4 vault.")
        }
        val reader = LittleEndianReader(kdbxBytes)
        val sig1 = reader.readUIntLE()
        val sig2 = reader.readUIntLE()
        if (sig1 != KdbxConstants.SIG1 || sig2 != KdbxConstants.SIG2) {
            throw VaultFormatException("Invalid KDBX magic signature.")
        }

        val versionRaw = reader.readUIntLE()
        val versionMajor = (versionRaw shr 16).toInt() and 0xFFFF
        val versionMinor = versionRaw.toInt() and 0xFFFF
        if (versionMajor != KdbxConstants.VERSION_MAJOR_4) {
            throw VaultFormatException("Unsupported KDBX major version: $versionMajor.$versionMinor (expected KDBX 4.x).")
        }

        var cipherType: KdbxCipher? = null
        var compressionType: KdbxCompression? = null
        var masterSeed: ByteArray? = null
        var encryptionIv: ByteArray? = null
        var kdfDictBytes: ByteArray? = null
        var publicCustomDataValues: Map<String, VariantDictionary.VariantValue> = emptyMap()
        var foundEnd = false

        while (reader.remaining > 0) {
            val fieldId = reader.readByte()
            val len = reader.readIntLE()
            if (len < 0 || len > reader.remaining) {
                throw VaultFormatException("Invalid outer header field $fieldId length: $len")
            }
            val data = if (len == 0) ByteArray(0) else reader.readBytes(len)

            when (fieldId) {
                KdbxConstants.HEADER_END -> {
                    foundEnd = true
                    break
                }
                KdbxConstants.HEADER_COMMENT -> Unit
                KdbxConstants.HEADER_CIPHER_ID -> {
                    if (data.size != VaultUuid.SIZE_BYTES) {
                        throw VaultFormatException("Invalid CipherID length: ${data.size}")
                    }
                    val uuid = VaultUuid.fromBytes(data)
                    cipherType = when (uuid) {
                        KdbxConstants.CIPHER_CHACHA20_UUID -> KdbxCipher.CHACHA20
                        KdbxConstants.CIPHER_AES_256_CBC_UUID -> KdbxCipher.AES_256_CBC
                        else -> throw VaultFormatException("Unsupported KDBX outer cipher UUID: $uuid")
                    }
                }
                KdbxConstants.HEADER_COMPRESSION_FLAGS -> {
                    if (data.size != 4) {
                        throw VaultFormatException("Invalid CompressionFlags length: ${data.size}")
                    }
                    val flag = LittleEndianReader(data).readUIntLE()
                    compressionType = when (flag) {
                        KdbxConstants.COMPRESSION_NONE -> KdbxCompression.NONE
                        KdbxConstants.COMPRESSION_GZIP -> KdbxCompression.GZIP
                        else -> throw VaultFormatException("Unsupported compression flag: $flag")
                    }
                }
                KdbxConstants.HEADER_MASTER_SEED -> {
                    if (data.size != KdbxConstants.MASTER_SEED_SIZE) {
                        throw VaultFormatException("Invalid MasterSeed length: ${data.size}")
                    }
                    masterSeed = data
                }
                KdbxConstants.HEADER_ENCRYPTION_IV -> {
                    encryptionIv = data
                }
                KdbxConstants.HEADER_KDF_PARAMETERS -> {
                    kdfDictBytes = data
                }
                KdbxConstants.HEADER_PUBLIC_CUSTOM_DATA -> {
                    publicCustomDataValues = VariantDictionary.parse(data).asValueMap()
                }
                else -> {
                    val unsignedId = fieldId.toInt() and 0xFF
                    if (unsignedId <= KdbxConstants.HEADER_PUBLIC_CUSTOM_DATA.toInt()) {
                        throw VaultFormatException(
                            "Unsupported legacy KDBX outer header field ID: $unsignedId (KDBX 4.x required)."
                        )
                    }
                    // Future optional KDBX 4.x outer header extension field: skipped safely while
                    // remaining covered by headerBytes SHA-256 and Header HMAC verification.
                }
            }
        }

        if (!foundEnd) {
            throw VaultFormatException("Missing HEADER_END marker in KDBX 4 header.")
        }

        val headerEndOffset = reader.position
        val headerBytes = reader.sliceFrom(0, headerEndOffset)

        if (reader.remaining < 64) {
            throw VaultFormatException("Truncated KDBX 4 header SHA-256 / HMAC trailer.")
        }
        val expectedHeaderSha256 = reader.readBytes(32)
        val actualHeaderSha256 = digestProvider.sha256(headerBytes)
        if (!ConstantTime.constantTimeEquals(expectedHeaderSha256, actualHeaderSha256)) {
            throw VaultFormatException("KDBX 4 header SHA-256 checksum mismatch.")
        }

        val expectedHeaderHmac = reader.readBytes(32)

        val resolvedCipher = cipherType
            ?: throw VaultFormatException("Missing CipherID in KDBX 4 header.")
        val resolvedCompression = compressionType
            ?: throw VaultFormatException("Missing CompressionFlags in KDBX 4 header.")
        val resolvedSeed = masterSeed
            ?: throw VaultFormatException("Missing MasterSeed in KDBX 4 header.")
        val resolvedIv = encryptionIv
            ?: throw VaultFormatException("Missing EncryptionIV in KDBX 4 header.")
        val resolvedKdfBytes = kdfDictBytes
            ?: throw VaultFormatException("Missing KdfParameters in KDBX 4 header.")

        when (resolvedCipher) {
            KdbxCipher.CHACHA20 -> if (resolvedIv.size != KdbxConstants.CHACHA20_IV_SIZE) {
                throw VaultFormatException("ChaCha20 IV must be 12 bytes, got ${resolvedIv.size}.")
            }
            KdbxCipher.AES_256_CBC -> if (resolvedIv.size != KdbxConstants.AES_CBC_IV_SIZE) {
                throw VaultFormatException("AES-256-CBC IV must be 16 bytes, got ${resolvedIv.size}.")
            }
        }

        val parsedKdf = parseArgon2KdfDictionary(VariantDictionary.parse(resolvedKdfBytes))
        val metadata = KdbxReadMetadata(
            formatVersionMajor = versionMajor,
            formatVersionMinor = versionMinor,
            cipher = resolvedCipher,
            compression = resolvedCompression,
            kdfParams = parsedKdf.params
        )

        return ParsedOuterHeader(
            headerBytes = headerBytes,
            expectedHeaderHmac = expectedHeaderHmac,
            payloadStartOffset = reader.position,
            masterSeed = resolvedSeed,
            encryptionIv = resolvedIv,
            kdfSalt = parsedKdf.salt,
            kdfPepper = parsedKdf.pepper,
            kdfAssocData = parsedKdf.associatedData,
            publicCustomDataValues = publicCustomDataValues,
            cipher = resolvedCipher,
            compression = resolvedCompression,
            kdfParams = parsedKdf.params,
            metadata = metadata
        )
    }

    private class ParsedKdfParams(
        val params: Argon2Params,
        val salt: ByteArray,
        val pepper: ByteArray,
        val associatedData: ByteArray
    )

    private fun buildArgon2KdfDictionary(params: Argon2Params, salt: ByteArray): VariantDictionary {
        val dict = VariantDictionary()
        val kdfUuid = when (params.variant) {
            Argon2Variant.ARGON2_ID -> KdbxConstants.KDF_ARGON2ID_UUID
            Argon2Variant.ARGON2_D -> KdbxConstants.KDF_ARGON2D_UUID
        }
        dict.putBytes(KdbxConstants.KDF_KEY_UUID, kdfUuid.toByteArray())
        dict.putBytes(KdbxConstants.KDF_KEY_SALT, salt)
        dict.putUInt32(KdbxConstants.KDF_KEY_PARALLELISM, params.parallelism.toUInt())
        dict.putUInt64(KdbxConstants.KDF_KEY_MEMORY_BYTES, params.memoryKiB.toULong() * 1024UL)
        dict.putUInt64(KdbxConstants.KDF_KEY_ITERATIONS, params.iterations.toULong())
        val argonVersionConst = when (params.version) {
            Argon2Params.VERSION_10 -> KdbxConstants.ARGON2_VERSION_10
            else -> KdbxConstants.ARGON2_VERSION_13
        }
        dict.putUInt32(KdbxConstants.KDF_KEY_VERSION, argonVersionConst)
        return dict
    }

    private fun parseArgon2KdfDictionary(dict: VariantDictionary): ParsedKdfParams {
        val uuidBytes = dict.getBytes(KdbxConstants.KDF_KEY_UUID)
            ?: throw VaultFormatException("Missing KDF \$UUID in KdfParameters.")
        val kdfUuid = VaultUuid.fromBytes(uuidBytes)
        val variant = when (kdfUuid) {
            KdbxConstants.KDF_ARGON2ID_UUID -> Argon2Variant.ARGON2_ID
            KdbxConstants.KDF_ARGON2D_UUID -> Argon2Variant.ARGON2_D
            KdbxConstants.KDF_AES_UUID -> throw VaultFormatException(
                "This vault uses legacy AES-KDF. Open it in KeePassXC, switch Database Settings -> Security -> Key Derivation Function to Argon2id, save, and re-import."
            )
            else -> throw VaultFormatException("Unsupported KDBX KDF UUID: $kdfUuid (only Argon2id/Argon2d supported).")
        }

        val salt = dict.getBytes(KdbxConstants.KDF_KEY_SALT)
            ?: throw VaultFormatException("Missing Argon2 salt 'S' in KdfParameters.")
        if (salt.size < Argon2Params.MIN_SALT_LENGTH_BYTES || salt.size > MAX_ARGON2_SALT_BYTES) {
            throw VaultFormatException(
                "Argon2 salt length ${salt.size} out of bounds (${Argon2Params.MIN_SALT_LENGTH_BYTES}..$MAX_ARGON2_SALT_BYTES)."
            )
        }

        val parallelismUInt = dict.getUInt32(KdbxConstants.KDF_KEY_PARALLELISM)
            ?: throw VaultFormatException("Missing Argon2 parallelism 'P'.")
        if (parallelismUInt < 1u || parallelismUInt > MAX_ARGON2_PARALLELISM.toUInt()) {
            throw VaultFormatException(
                "Argon2 parallelism $parallelismUInt exceeds safe mobile limit ($MAX_ARGON2_PARALLELISM)."
            )
        }

        val memoryBytes = dict.getUInt64(KdbxConstants.KDF_KEY_MEMORY_BYTES)
            ?: throw VaultFormatException("Missing Argon2 memory 'M'.")
        val memKiBULong = memoryBytes / 1024UL
        if (memoryBytes % 1024UL != 0UL ||
            memKiBULong < Argon2Params.MIN_MEMORY_KIB.toULong() ||
            memKiBULong > MAX_ARGON2_MEMORY_KIB.toULong()
        ) {
            throw VaultFormatException(
                "Argon2 memory (${memKiBULong / 1024UL} MiB) exceeds safe mobile limit (${MAX_ARGON2_MEMORY_KIB / 1024} MiB)."
            )
        }

        val iterations = dict.getUInt64(KdbxConstants.KDF_KEY_ITERATIONS)
            ?: throw VaultFormatException("Missing Argon2 iterations 'I'.")
        if (iterations < Argon2Params.MIN_ITERATIONS.toULong() ||
            iterations > MAX_ARGON2_ITERATIONS.toULong()
        ) {
            throw VaultFormatException(
                "Argon2 iterations $iterations exceeds safe mobile limit ($MAX_ARGON2_ITERATIONS)."
            )
        }

        val version = dict.getUInt32(KdbxConstants.KDF_KEY_VERSION) ?: KdbxConstants.ARGON2_VERSION_13
        val argonVersion = when (version) {
            KdbxConstants.ARGON2_VERSION_13 -> Argon2Params.VERSION_13
            KdbxConstants.ARGON2_VERSION_10 -> Argon2Params.VERSION_10
            else -> throw VaultFormatException("Unsupported Argon2 version: 0x${version.toString(16)}")
        }

        val params = try {
            Argon2Params(
                variant = variant,
                memoryKiB = memKiBULong.toInt(),
                iterations = iterations.toInt(),
                parallelism = parallelismUInt.toInt(),
                outputLengthBytes = Argon2Params.DEFAULT_OUTPUT_LENGTH_BYTES,
                version = argonVersion
            )
        } catch (e: IllegalArgumentException) {
            throw VaultFormatException("Invalid Argon2 parameters in KDBX header: ${e.message}", e)
        }

        val pepper = dict.getBytes(KdbxConstants.KDF_KEY_SECRET) ?: ByteArray(0)
        val assoc = dict.getBytes(KdbxConstants.KDF_KEY_ASSOC_DATA) ?: ByteArray(0)
        return ParsedKdfParams(params = params, salt = salt, pepper = pepper, associatedData = assoc)
    }

    private fun buildInnerPayload(
        orderedAttachments: List<VaultAttachment>,
        innerStreamKey: SecretBytes,
        xmlBytes: ByteArray
    ): ByteArray {
        val writer = LittleEndianWriter(xmlBytes.size + 512)
        try {
            writeHeaderUInt32Field(
                writer,
                KdbxConstants.INNER_RANDOM_STREAM_ID,
                KdbxConstants.IRS_CHACHA20.toUInt()
            )
            innerStreamKey.useBytes { keyBytes ->
                writeHeaderField(writer, KdbxConstants.INNER_RANDOM_STREAM_KEY, keyBytes)
            }

            for (attachment in orderedAttachments) {
                attachment.data.useBytes { attBytes ->
                    val payload = ByteArray(1 + attBytes.size)
                    try {
                        payload[0] = if (attachment.isProtected) 0x01 else 0x00
                        attBytes.copyInto(payload, destinationOffset = 1)
                        writeHeaderField(writer, KdbxConstants.INNER_BINARY, payload)
                    } finally {
                        payload.fill(0)
                    }
                }
            }

            writeHeaderField(writer, KdbxConstants.INNER_END, ByteArray(0))
            writer.writeBytes(xmlBytes)
            return writer.toByteArray()
        } finally {
            writer.close()
        }
    }

    private class ParsedInnerHeader(
        val streamKey: SecretBytes,
        val attachments: Map<String, VaultAttachment>,
        val xmlStartOffset: Int
    )

    private fun parseInnerHeader(innerPayload: ByteArray): ParsedInnerHeader {
        val reader = LittleEndianReader(innerPayload)
        var streamId: Int? = null
        var streamKey: SecretBytes? = null
        val attachments = linkedMapOf<String, VaultAttachment>()
        var attachmentIdx = 0
        var foundEnd = false

        try {
            while (reader.remaining > 0) {
                val fieldId = reader.readByte()
                val len = reader.readIntLE()
                if (len < 0 || len > reader.remaining) {
                    throw VaultFormatException("Invalid inner header field $fieldId length: $len")
                }

                when (fieldId) {
                    KdbxConstants.INNER_END -> {
                        if (len > 0) reader.readBytes(len)
                        foundEnd = true
                        break
                    }
                    KdbxConstants.INNER_RANDOM_STREAM_ID -> {
                        if (len != 4) throw VaultFormatException("Invalid InnerRandomStreamID length: $len")
                        streamId = reader.readIntLE()
                        if (streamId != KdbxConstants.IRS_CHACHA20) {
                            throw VaultFormatException(
                                "Unsupported InnerRandomStreamID $streamId (only ChaCha20 ID=3 is supported)."
                            )
                        }
                    }
                    KdbxConstants.INNER_RANDOM_STREAM_KEY -> {
                        streamKey?.close()
                        streamKey = SecretBytes.adopt(reader.readBytes(len))
                    }
                    KdbxConstants.INNER_BINARY -> {
                        if (len < 1) throw VaultFormatException("Empty INNER_BINARY field.")
                        val flags = reader.readByte().toInt() and 0xFF
                        val isProtected = (flags and 0x01) != 0
                        val data = reader.readBytes(len - 1)
                        attachments[attachmentIdx.toString()] = VaultAttachment(
                            data = SecretBytes.adopt(data),
                            isProtected = isProtected
                        )
                        attachmentIdx++
                    }
                    else -> {
                        val skipped = if (len > 0) reader.readBytes(len) else ByteArray(0)
                        skipped.fill(0)
                    }
                }
            }

            if (!foundEnd) {
                throw VaultCorruptionException("Missing INNER_END marker in KDBX 4 inner header.")
            }
            if (streamId != KdbxConstants.IRS_CHACHA20) {
                throw VaultFormatException("Missing InnerRandomStreamID in KDBX 4 inner header.")
            }
            val resolvedKey = streamKey
                ?: throw VaultFormatException("Missing InnerRandomStreamKey in KDBX 4 inner header.")

            return ParsedInnerHeader(
                streamKey = resolvedKey,
                attachments = attachments,
                xmlStartOffset = reader.position
            )
        } catch (t: Throwable) {
            streamKey?.close()
            attachments.values.forEach { it.close() }
            throw t
        }
    }

    private fun deriveMasterKey(masterSeed: ByteArray, transformedKey: SecretBytes): SecretBytes =
        transformedKey.useBytes { tk ->
            SecretBytes.adopt(digestProvider.sha256(masterSeed, tk))
        }

    private fun writeHeaderField(writer: LittleEndianWriter, fieldId: Byte, data: ByteArray) {
        writer.writeByte(fieldId)
        writer.writeIntLE(data.size)
        writer.writeBytes(data)
    }

    private fun writeHeaderUInt32Field(writer: LittleEndianWriter, fieldId: Byte, value: UInt) {
        writer.writeByte(fieldId)
        writer.writeIntLE(4)
        writer.writeUIntLE(value)
    }

    companion object {
        const val MAX_ARGON2_MEMORY_KIB: Int = 262_144 // 256 MiB mobile OOM ceiling
        const val MAX_ARGON2_ITERATIONS: Int = 100
        const val MAX_ARGON2_PARALLELISM: Int = 16
        const val MAX_ARGON2_SALT_BYTES: Int = 128

        private val HEADER_END_PADDING = byteArrayOf(0x0D, 0x0A, 0x0D, 0x0A)
    }
}
