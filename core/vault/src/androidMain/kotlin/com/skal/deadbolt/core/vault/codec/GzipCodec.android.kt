package com.skal.deadbolt.core.vault.codec

import com.skal.deadbolt.core.crypto.memory.ZeroizingByteArrayOutputStream
import com.skal.deadbolt.core.vault.VaultCorruptionException
import java.io.ByteArrayInputStream
import java.io.FilterOutputStream
import java.io.IOException
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

actual object GzipCodec {

    private const val CHUNK_SIZE = 8_192

    actual fun gzip(input: ByteArray): ByteArray {
        try {
            ZeroizingByteArrayOutputStream(maxOf(64, input.size / 2)).use { baos ->
                // GZIPOutputStream.close() closes its underlying OutputStream; shield baos until after toByteArray().
                val nonClosingOut = object : FilterOutputStream(baos) {
                    override fun write(b: ByteArray, off: Int, len: Int) {
                        out.write(b, off, len)
                    }

                    override fun close() {
                        out.flush()
                    }
                }
                GZIPOutputStream(nonClosingOut).use { gzipOut ->
                    gzipOut.write(input)
                }
                return baos.toByteArray()
            }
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
        var totalBytes = 0L

        try {
            ZeroizingByteArrayOutputStream(minOf(maxDecompressedBytes, maxOf(256, input.size * 2))).use { out ->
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
            }
        } catch (e: VaultCorruptionException) {
            throw e
        } catch (e: Exception) {
            throw VaultCorruptionException("GZip decompression failed or stream is corrupted.", e)
        } finally {
            buffer.fill(0)
        }
    }
}
