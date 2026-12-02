package com.skal.deadbolt.core.vault.codec

import com.skal.deadbolt.core.vault.VaultCorruptionException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

actual object GzipCodec {

    private const val CHUNK_SIZE = 8_192

    actual fun gzip(input: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream(maxOf(64, input.size / 2))
        try {
            GZIPOutputStream(baos).use { gzipOut ->
                gzipOut.write(input)
            }
            return baos.toByteArray()
        } catch (e: IOException) {
            throw VaultCorruptionException("GZip compression failed.", e)
        }
    }

    actual fun gunzip(
        input: ByteArray,
        maxDecompressedBytes: Int
    ): ByteArray {
        require(maxDecompressedBytes > 0) {
            "maxDecompressedBytes must be positive, got $maxDecompressedBytes"
        }
        if (input.isEmpty()) {
            throw VaultCorruptionException("Empty GZip payload.")
        }

        val buffer = ByteArray(CHUNK_SIZE)
        val out = ByteArrayOutputStream()
        var totalBytes = 0L

        try {
            GZIPInputStream(ByteArrayInputStream(input)).use { gzipIn ->
                while (true) {
                    val read = gzipIn.read(buffer)
                    if (read == -1) break
                    totalBytes += read.toLong()
                    if (totalBytes > maxDecompressedBytes.toLong()) {
                        throw VaultCorruptionException(
                            "GZip payload exceeded maximum decompressed limit of $maxDecompressedBytes bytes."
                        )
                    }
                    out.write(buffer, 0, read)
                }
            }
            return out.toByteArray()
        } catch (e: VaultCorruptionException) {
            throw e
        } catch (e: Exception) {
            throw VaultCorruptionException("GZip decompression failed or stream is corrupted.", e)
        } finally {
            buffer.fill(0)
        }
    }
}
