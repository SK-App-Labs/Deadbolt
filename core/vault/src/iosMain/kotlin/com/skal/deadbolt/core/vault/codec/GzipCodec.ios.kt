@file:OptIn(ExperimentalForeignApi::class)

package com.skal.deadbolt.core.vault.codec

import com.skal.deadbolt.core.vault.VaultCorruptionException
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.usePinned
import platform.zlib.ZLIB_VERSION
import platform.zlib.Z_DEFAULT_COMPRESSION
import platform.zlib.Z_DEFAULT_STRATEGY
import platform.zlib.Z_DEFLATED
import platform.zlib.Z_FINISH
import platform.zlib.Z_NO_FLUSH
import platform.zlib.Z_OK
import platform.zlib.Z_STREAM_END
import platform.zlib.deflate
import platform.zlib.deflateEnd
import platform.zlib.deflateInit2_
import platform.zlib.inflate
import platform.zlib.inflateEnd
import platform.zlib.inflateInit2_
import platform.zlib.z_stream

actual object GzipCodec {

    private const val GZIP_WINDOW_BITS = 15 + 16
    private const val MEM_LEVEL = 8
    private const val CHUNK_SIZE = 8_192

    actual fun gzip(input: ByteArray): ByteArray = memScoped {
        val stream = alloc<z_stream>()
        val initResult = deflateInit2_(
            strm = stream.ptr,
            level = Z_DEFAULT_COMPRESSION,
            method = Z_DEFLATED,
            windowBits = GZIP_WINDOW_BITS,
            memLevel = MEM_LEVEL,
            strategy = Z_DEFAULT_STRATEGY,
            version = ZLIB_VERSION,
            stream_size = sizeOf<z_stream>().convert()
        )
        if (initResult != Z_OK) {
            throw VaultCorruptionException("zlib deflateInit2 failed with status $initResult.")
        }

        val chunk = ByteArray(CHUNK_SIZE)
        val chunks = mutableListOf<ByteArray>()
        var totalOut = 0

        try {
            fun drain(flush: Int): Int {
                var status: Int
                do {
                    status = chunk.usePinned { outPinned ->
                        stream.next_out = outPinned.addressOf(0).reinterpret()
                        stream.avail_out = CHUNK_SIZE.convert()
                        deflate(stream.ptr, flush)
                    }
                    if (status != Z_OK && status != Z_STREAM_END) {
                        throw VaultCorruptionException("zlib deflate failed with status $status.")
                    }
                    val produced = CHUNK_SIZE - stream.avail_out.toInt()
                    if (produced > 0) {
                        chunks.add(chunk.copyOf(produced))
                        totalOut += produced
                    }
                } while (stream.avail_out == 0u && status != Z_STREAM_END)
                return status
            }

            if (input.isNotEmpty()) {
                input.usePinned { inPinned ->
                    stream.next_in = inPinned.addressOf(0).reinterpret()
                    stream.avail_in = input.size.convert()
                    drain(Z_NO_FLUSH)
                }
            } else {
                stream.next_in = null
                stream.avail_in = 0u
            }

            val finalStatus = drain(Z_FINISH)
            if (finalStatus != Z_STREAM_END) {
                throw VaultCorruptionException("zlib deflate did not reach Z_STREAM_END (status=$finalStatus).")
            }

            val result = ByteArray(totalOut)
            var offset = 0
            for (part in chunks) {
                part.copyInto(result, offset)
                offset += part.size
            }
            result
        } finally {
            deflateEnd(stream.ptr)
            chunk.fill(0)
            chunks.forEach { it.fill(0) }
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

        return memScoped {
            val stream = alloc<z_stream>()
            val initResult = inflateInit2_(
                strm = stream.ptr,
                windowBits = GZIP_WINDOW_BITS,
                version = ZLIB_VERSION,
                stream_size = sizeOf<z_stream>().convert()
            )
            if (initResult != Z_OK) {
                throw VaultCorruptionException("zlib inflateInit2 failed with status $initResult.")
            }

            val chunk = ByteArray(CHUNK_SIZE)
            val chunks = mutableListOf<ByteArray>()
            var totalOut = 0L

            try {
                input.usePinned { inPinned ->
                    stream.next_in = inPinned.addressOf(0).reinterpret()
                    stream.avail_in = input.size.convert()

                    var status = Z_OK
                    while (status != Z_STREAM_END) {
                        chunk.usePinned { outPinned ->
                            stream.next_out = outPinned.addressOf(0).reinterpret()
                            stream.avail_out = CHUNK_SIZE.convert()
                            status = inflate(stream.ptr, Z_NO_FLUSH)
                        }
                        if (status != Z_OK && status != Z_STREAM_END) {
                            throw VaultCorruptionException("zlib inflate failed with status $status.")
                        }
                        val produced = CHUNK_SIZE - stream.avail_out.toInt()
                        if (produced > 0) {
                            totalOut += produced.toLong()
                            if (totalOut > maxDecompressedBytes.toLong()) {
                                throw VaultCorruptionException(
                                    "GZip payload exceeded maximum decompressed limit of $maxDecompressedBytes bytes."
                                )
                            }
                            chunks.add(chunk.copyOf(produced))
                        } else if (status != Z_STREAM_END && stream.avail_in == 0u) {
                            throw VaultCorruptionException("Truncated GZip stream.")
                        }
                    }
                }

                val result = ByteArray(totalOut.toInt())
                var offset = 0
                for (part in chunks) {
                    part.copyInto(result, offset)
                    offset += part.size
                }
                result
            } finally {
                inflateEnd(stream.ptr)
                chunk.fill(0)
                chunks.forEach { it.fill(0) }
            }
        }
    }
}
