@file:OptIn(ExperimentalForeignApi::class)

package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.usePinned
import platform.CoreCrypto.CC_SHA1_DIGEST_LENGTH
import platform.CoreCrypto.CC_SHA256_CTX
import platform.CoreCrypto.CC_SHA256_DIGEST_LENGTH
import platform.CoreCrypto.CC_SHA256_Final
import platform.CoreCrypto.CC_SHA256_Init
import platform.CoreCrypto.CC_SHA256_Update
import platform.CoreCrypto.CC_SHA512_CTX
import platform.CoreCrypto.CC_SHA512_DIGEST_LENGTH
import platform.CoreCrypto.CC_SHA512_Final
import platform.CoreCrypto.CC_SHA512_Init
import platform.CoreCrypto.CC_SHA512_Update
import platform.CoreCrypto.CCHmacAlgorithm
import platform.CoreCrypto.CCHmacContext
import platform.CoreCrypto.CCHmacFinal
import platform.CoreCrypto.CCHmacInit
import platform.CoreCrypto.CCHmacUpdate
import platform.CoreCrypto.kCCHmacAlgSHA1
import platform.CoreCrypto.kCCHmacAlgSHA256
import platform.CoreCrypto.kCCHmacAlgSHA512
import platform.posix.memset

private object IosDigestProvider : DigestProvider {

    override fun sha256(vararg chunks: ByteArray): ByteArray = memScoped {
        val ctx = alloc<CC_SHA256_CTX>()
        try {
            CC_SHA256_Init(ctx.ptr)
            for (chunk in chunks) {
                if (chunk.isNotEmpty()) {
                    chunk.usePinned { pinned ->
                        CC_SHA256_Update(ctx.ptr, pinned.addressOf(0), chunk.size.convert())
                    }
                }
            }
            val out = ByteArray(CC_SHA256_DIGEST_LENGTH)
            out.usePinned { outPinned ->
                CC_SHA256_Final(outPinned.addressOf(0).reinterpret<UByteVar>(), ctx.ptr)
            }
            out
        } finally {
            memset(ctx.ptr, 0, sizeOf<CC_SHA256_CTX>().convert())
        }
    }

    override fun sha512(vararg chunks: ByteArray): ByteArray = memScoped {
        val ctx = alloc<CC_SHA512_CTX>()
        try {
            CC_SHA512_Init(ctx.ptr)
            for (chunk in chunks) {
                if (chunk.isNotEmpty()) {
                    chunk.usePinned { pinned ->
                        CC_SHA512_Update(ctx.ptr, pinned.addressOf(0), chunk.size.convert())
                    }
                }
            }
            val out = ByteArray(CC_SHA512_DIGEST_LENGTH)
            out.usePinned { outPinned ->
                CC_SHA512_Final(outPinned.addressOf(0).reinterpret<UByteVar>(), ctx.ptr)
            }
            out
        } finally {
            memset(ctx.ptr, 0, sizeOf<CC_SHA512_CTX>().convert())
        }
    }

    override fun hmacSha1(key: SecretBytes, vararg chunks: ByteArray): ByteArray =
        computeHmac(kCCHmacAlgSHA1.convert(), CC_SHA1_DIGEST_LENGTH, key, chunks)

    override fun hmacSha256(key: SecretBytes, vararg chunks: ByteArray): ByteArray =
        computeHmac(kCCHmacAlgSHA256.convert(), CC_SHA256_DIGEST_LENGTH, key, chunks)

    override fun hmacSha512(key: SecretBytes, vararg chunks: ByteArray): ByteArray =
        computeHmac(kCCHmacAlgSHA512.convert(), CC_SHA512_DIGEST_LENGTH, key, chunks)

    private fun computeHmac(
        algorithm: CCHmacAlgorithm,
        digestLength: Int,
        key: SecretBytes,
        chunks: Array<out ByteArray>
    ): ByteArray = memScoped {
        val ctx = alloc<CCHmacContext>()
        try {
            key.useBytes { keyBytes ->
                if (keyBytes.isEmpty()) {
                    CCHmacInit(ctx.ptr, algorithm, null, 0u)
                } else {
                    keyBytes.usePinned { keyPinned ->
                        CCHmacInit(
                            ctx.ptr,
                            algorithm,
                            keyPinned.addressOf(0),
                            keyBytes.size.convert()
                        )
                    }
                }
            }
            for (chunk in chunks) {
                if (chunk.isNotEmpty()) {
                    chunk.usePinned { pinned ->
                        CCHmacUpdate(ctx.ptr, pinned.addressOf(0), chunk.size.convert())
                    }
                }
            }
            val out = ByteArray(digestLength)
            out.usePinned { outPinned ->
                CCHmacFinal(ctx.ptr, outPinned.addressOf(0))
            }
            out
        } finally {
            memset(ctx.ptr, 0, sizeOf<CCHmacContext>().convert())
        }
    }
}

actual fun platformDigestProvider(): DigestProvider = IosDigestProvider
