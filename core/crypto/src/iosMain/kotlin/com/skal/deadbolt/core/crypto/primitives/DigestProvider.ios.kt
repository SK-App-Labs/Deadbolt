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
import kotlinx.cinterop.usePinned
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
import platform.CoreCrypto.CCHmacContext
import platform.CoreCrypto.CCHmacFinal
import platform.CoreCrypto.CCHmacInit
import platform.CoreCrypto.CCHmacUpdate
import platform.CoreCrypto.kCCHmacAlgSHA256

private object IosDigestProvider : DigestProvider {

    override fun sha256(vararg chunks: ByteArray): ByteArray = memScoped {
        val ctx = alloc<CC_SHA256_CTX>()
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
    }

    override fun sha512(vararg chunks: ByteArray): ByteArray = memScoped {
        val ctx = alloc<CC_SHA512_CTX>()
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
    }

    override fun hmacSha256(key: SecretBytes, vararg chunks: ByteArray): ByteArray = memScoped {
        val ctx = alloc<CCHmacContext>()
        key.useBytes { keyBytes ->
            if (keyBytes.isEmpty()) {
                CCHmacInit(ctx.ptr, kCCHmacAlgSHA256.convert(), null, 0u)
            } else {
                keyBytes.usePinned { keyPinned ->
                    CCHmacInit(
                        ctx.ptr,
                        kCCHmacAlgSHA256.convert(),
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
        val out = ByteArray(CC_SHA256_DIGEST_LENGTH)
        out.usePinned { outPinned ->
            CCHmacFinal(ctx.ptr, outPinned.addressOf(0))
        }
        out
    }
}

actual fun platformDigestProvider(): DigestProvider = IosDigestProvider
