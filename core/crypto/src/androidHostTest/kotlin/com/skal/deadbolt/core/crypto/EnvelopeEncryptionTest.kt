package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.envelope.EnvelopeHeader
import com.skal.deadbolt.core.crypto.envelope.KeyEnvelopeManager
import com.skal.deadbolt.core.crypto.envelope.MasterKeyComposer
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.envelope.WrappedDekEnvelope
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.AeadAlgorithm
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.crypto.primitives.CryptoAuthenticationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class EnvelopeEncryptionTest {

    private val composer = MasterKeyComposer()
    private val envelopeManager = KeyEnvelopeManager()

    // Fast Argon2id params for deterministic unit test execution speed (DEFAULT_MOBILE tested separately)
    private val fastTestParams = Argon2Params(
        variant = Argon2Variant.ARGON2_ID,
        memoryKiB = 1024,
        iterations = 1,
        parallelism = 1,
        outputLengthBytes = 32
    )

    @Test
    fun wrapAndUnwrapDekSucceedsForAesGcmAndXChaCha20AndRejectsBadCredentialsOrTamperedAad() {
        for (algorithm in listOf(AeadAlgorithm.AES_256_GCM, AeadAlgorithm.XCHACHA20_POLY1305)) {
            SecretChars.wrapCopy("Tr0ub4dor&3-Master!".toCharArray()).use { masterPw ->
                SecretChars.wrapCopy("Wrong-Master-Pass!".toCharArray()).use { wrongPw ->
                    SecretKey128.generate().use { secretKey ->
                        SecretKey128.generate().use { wrongSecretKey ->
                            composer.compose(masterPw, secretKey).use { validSeed ->
                                composer.compose(wrongPw, secretKey).use { wrongPwSeed ->
                                    composer.compose(masterPw, secretKey128 = null).use { missingSkSeed ->
                                        composer.compose(masterPw, wrongSecretKey).use { wrongSkSeed ->
                                            envelopeManager.generateDek().use { originalDek ->
                                                val envelope = envelopeManager.wrapDek(
                                                    dek = originalDek,
                                                    compositeSeed = validSeed,
                                                    params = fastTestParams,
                                                    algorithm = algorithm
                                                )

                                                // Binary round-trip
                                                val restoredEnvelope = WrappedDekEnvelope.fromBytes(envelope.toBytes())
                                                assertEquals(envelope, restoredEnvelope)

                                                // Valid unwrap
                                                envelopeManager.unwrapDek(restoredEnvelope, validSeed).use { unwrapped ->
                                                    assertEquals(originalDek, unwrapped)
                                                }

                                                // Wrong password fails
                                                assertFailsWith<CryptoAuthenticationException> {
                                                    envelopeManager.unwrapDek(envelope, wrongPwSeed)
                                                }

                                                // Missing Secret Key fails
                                                assertFailsWith<CryptoAuthenticationException> {
                                                    envelopeManager.unwrapDek(envelope, missingSkSeed)
                                                }

                                                // Wrong Secret Key fails
                                                assertFailsWith<CryptoAuthenticationException> {
                                                    envelopeManager.unwrapDek(envelope, wrongSkSeed)
                                                }

                                                // Tampered header AAD (e.g. modified iterations in header) fails
                                                val tamperedHeader = EnvelopeHeader(
                                                    algorithm = envelope.header.algorithm,
                                                    argon2Params = fastTestParams.copy(iterations = 2),
                                                    salt = envelope.header.salt,
                                                    nonce = envelope.header.nonce
                                                )
                                                val tamperedEnvelope = WrappedDekEnvelope(
                                                    header = tamperedHeader,
                                                    encryptedDekWithTag = envelope.encryptedDekWithTag
                                                )
                                                assertFailsWith<CryptoAuthenticationException> {
                                                    envelopeManager.unwrapDek(tamperedEnvelope, validSeed)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @Test
    fun rewrapDekPreservesExactDekBytesWithFreshSaltAndNonce() {
        SecretChars.wrapCopy("Old-Master-Password".toCharArray()).use { oldPw ->
            SecretChars.wrapCopy("New-Master-Password".toCharArray()).use { newPw ->
                SecretKey128.generate().use { oldSk ->
                    SecretKey128.generate().use { newSk ->
                        composer.compose(oldPw, oldSk).use { oldSeed ->
                            composer.compose(newPw, newSk).use { newSeed ->
                                envelopeManager.generateDek().use { originalDek ->
                                    val originalEnvelope = envelopeManager.wrapDek(
                                        dek = originalDek,
                                        compositeSeed = oldSeed,
                                        params = fastTestParams
                                    )

                                    // Wrong old seed must fail before re-wrapping
                                    assertFailsWith<CryptoAuthenticationException> {
                                        envelopeManager.rewrapDek(
                                            existingEnvelope = originalEnvelope,
                                            oldCompositeSeed = newSeed,
                                            newCompositeSeed = newSeed,
                                            newParams = fastTestParams
                                        )
                                    }

                                    val rewrapped = envelopeManager.rewrapDek(
                                        existingEnvelope = originalEnvelope,
                                        oldCompositeSeed = oldSeed,
                                        newCompositeSeed = newSeed,
                                        newParams = fastTestParams
                                    )

                                    // Fresh salt & fresh nonce generated
                                    assertFalse(originalEnvelope.header.salt.contentEquals(rewrapped.header.salt))
                                    assertFalse(originalEnvelope.header.nonce.contentEquals(rewrapped.header.nonce))

                                    // Old credentials no longer unlock rewrapped envelope
                                    assertFailsWith<CryptoAuthenticationException> {
                                        envelopeManager.unwrapDek(rewrapped, oldSeed)
                                    }

                                    // New credentials unwrap the exact same DEK
                                    envelopeManager.unwrapDek(rewrapped, newSeed).use { unwrappedDek ->
                                        assertEquals(originalDek, unwrappedDek)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @Test
    fun wrapAndUnwrapWorksWithDefaultMobileArgon2Profile() {
        SecretChars.wrapCopy("Mobile-Profile-Check".toCharArray()).use { pw ->
            composer.compose(pw).use { seed ->
                envelopeManager.generateDek().use { dek ->
                    val envelope = envelopeManager.wrapDek(
                        dek = dek,
                        compositeSeed = seed,
                        params = Argon2Params.DEFAULT_MOBILE
                    )
                    assertEquals(32_768, envelope.header.argon2Params.memoryKiB)
                    assertEquals(3, envelope.header.argon2Params.iterations)
                    assertEquals(1, envelope.header.argon2Params.parallelism)

                    envelopeManager.unwrapDek(envelope, seed).use { unwrapped ->
                        assertEquals(dek, unwrapped)
                    }
                }
            }
        }
    }
}
