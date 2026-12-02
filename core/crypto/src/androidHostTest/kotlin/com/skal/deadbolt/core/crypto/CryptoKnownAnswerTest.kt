package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.AeadAlgorithm
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.crypto.primitives.platformAeadCipher
import com.skal.deadbolt.core.crypto.primitives.platformArgon2Kdf
import com.skal.deadbolt.core.crypto.primitives.platformStreamBlockCipher
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class CryptoKnownAnswerTest {

    private val argon2 = platformArgon2Kdf()
    private val streamBlockCipher = platformStreamBlockCipher()

    @Test
    fun rfc9106Argon2idSection53KnownAnswerVector() {
        val password = ByteArray(32) { 0x01 }
        val salt = ByteArray(16) { 0x02 }
        val pepper = ByteArray(8) { 0x03 }
        val associatedData = ByteArray(12) { 0x04 }
        val params = Argon2Params(
            variant = Argon2Variant.ARGON2_ID,
            memoryKiB = 32,
            iterations = 3,
            parallelism = 4,
            outputLengthBytes = 32
        )

        SecretBytes.wrapCopy(password).use { secret ->
            argon2.deriveKey(secret, salt, params, pepper, associatedData).use { derived ->
                assertEquals(
                    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
                    derived.copyBytes().toHexLower()
                )
            }
        }
    }

    @Test
    fun rfc9106Argon2dSection51KnownAnswerVector() {
        val password = ByteArray(32) { 0x01 }
        val salt = ByteArray(16) { 0x02 }
        val pepper = ByteArray(8) { 0x03 }
        val associatedData = ByteArray(12) { 0x04 }
        val params = Argon2Params(
            variant = Argon2Variant.ARGON2_D,
            memoryKiB = 32,
            iterations = 3,
            parallelism = 4,
            outputLengthBytes = 32
        )

        SecretBytes.wrapCopy(password).use { secret ->
            argon2.deriveKey(secret, salt, params, pepper, associatedData).use { derived ->
                assertEquals(
                    "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
                    derived.copyBytes().toHexLower()
                )
            }
        }
    }

    @Test
    fun argon2RejectsShortSalt() {
        val shortSalt = ByteArray(15) { 0x02 }
        val params = Argon2Params(
            variant = Argon2Variant.ARGON2_ID,
            memoryKiB = 32,
            iterations = 1,
            parallelism = 1
        )
        SecretBytes.wrapCopy("password".encodeToByteArray()).use { secret ->
            assertFailsWith<IllegalArgumentException> {
                argon2.deriveKey(secret, shortSalt, params)
            }
        }
    }

    @Test
    fun nistAes256GcmTestCase15WithoutAadAndTestCase16WithAad() {
        val cipher = platformAeadCipher(AeadAlgorithm.AES_256_GCM)
        val keyBytes = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308".hexToBytes()
        val nonce = "cafebabefacedbaddecaf888".hexToBytes()

        SecretBytes.wrapCopy(keyBytes).use { key ->
            // NIST GCM Test Case 15 (no AAD)
            val pt15 = (
                "d9313225f88406e5a55909c5aff5269a" +
                    "86a7a9531534f7da2e4c303d8a318a72" +
                    "1c3c0c95956809532fcf0e2449a6b525" +
                    "b16aedf5aa0de657ba637b391aafd255"
                ).hexToBytes()
            val expectedCt15 = (
                "522dc1f099567d07f47f37a32a84427d" +
                    "643a8cdcbfe5c0c97598a2bd2555d1aa" +
                    "8cb08e48590dbb3da7b08b1056828838" +
                    "c5f61e6393ba7a0abcc9f662898015ad" +
                    "b094dac5d93471bdec1a502270e3cc6c"
                ).hexToBytes()

            val encrypted15 = cipher.encrypt(key, nonce, pt15)
            assertContentEquals(expectedCt15, encrypted15)
            assertContentEquals(pt15, cipher.decrypt(key, nonce, encrypted15))

            // NIST GCM Test Case 16 (with 20-byte AAD)
            val pt16 = (
                "d9313225f88406e5a55909c5aff5269a" +
                    "86a7a9531534f7da2e4c303d8a318a72" +
                    "1c3c0c95956809532fcf0e2449a6b525" +
                    "b16aedf5aa0de657ba637b39"
                ).hexToBytes()
            val aad16 = "feedfacedeadbeeffeedfacedeadbeefabaddad2".hexToBytes()
            val expectedCt16 = (
                "522dc1f099567d07f47f37a32a84427d" +
                    "643a8cdcbfe5c0c97598a2bd2555d1aa" +
                    "8cb08e48590dbb3da7b08b1056828838" +
                    "c5f61e6393ba7a0abcc9f662" +
                    "76fc6ece0f4e1768cddf8853bb2d551b"
                ).hexToBytes()

            val encrypted16 = cipher.encrypt(key, nonce, pt16, aad16)
            assertContentEquals(expectedCt16, encrypted16)
            assertContentEquals(pt16, cipher.decrypt(key, nonce, encrypted16, aad16))
        }
    }

    @Test
    fun rfc8439ChaCha20Section242KnownAnswerVector() {
        val keyBytes = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexToBytes()
        val nonce = "000000000000004a00000000".hexToBytes()
        val plaintext =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
                .encodeToByteArray()
        val expectedCiphertext = (
            "6e2e359a2568f98041ba0728dd0d6981" +
                "e97e7aec1d4360c20a27afccfd9fae0b" +
                "f91b65c5524733ab8f593dabcd62b357" +
                "1639d624e65152ab8f530c359f0861d8" +
                "07ca0dbf500d6a6156a38e088a22b65e" +
                "52bc514d16ccf806818ce91ab7793736" +
                "5af90bbf74a35be6b40b8eedf2785e42" +
                "874d"
            ).hexToBytes()

        SecretBytes.wrapCopy(keyBytes).use { key ->
            val ciphertext = streamBlockCipher.xorChaCha20(key, nonce, plaintext, initialCounter = 1)
            assertContentEquals(expectedCiphertext, ciphertext)

            val decrypted = streamBlockCipher.xorChaCha20(key, nonce, ciphertext, initialCounter = 1)
            assertContentEquals(plaintext, decrypted)
        }
    }

    @Test
    fun rfc8439ChaCha20Poly1305Section282KnownAnswerVector() {
        val keyBytes = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f".hexToBytes()
        val nonce = "070000004041424344454647".hexToBytes()
        val aad = "50515253c0c1c2c3c4c5c6c7".hexToBytes()
        val plaintext =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
                .encodeToByteArray()
        val expectedCiphertextWithTag = (
            "d31a8d34648e60db7b86afbc53ef7ec2" +
                "a4aded51296e08fea9e2b5a736ee62d6" +
                "3dbea45e8ca9671282fafb69da92728b" +
                "1a71de0a9e060b2905d6a5b67ecd3b36" +
                "92ddbd7f2d778b8c9803aee328091b58" +
                "fab324e4fad675945585808b4831d7bc" +
                "3ff4def08e4b7a9de576d26586cec64b" +
                "6116" +
                "1ae10b594f09e26a7e902ecbd0600691"
            ).hexToBytes()

        SecretBytes.wrapCopy(keyBytes).use { key ->
            val encrypted = streamBlockCipher.encryptChaCha20Poly1305(key, nonce, plaintext, aad)
            assertContentEquals(expectedCiphertextWithTag, encrypted)

            val decrypted = streamBlockCipher.decryptChaCha20Poly1305(key, nonce, encrypted, aad)
            assertContentEquals(plaintext, decrypted)
        }
    }

    @Test
    fun draftIrtfXChaCha20Poly1305AppendixA31KnownAnswerVector() {
        val cipher = platformAeadCipher(AeadAlgorithm.XCHACHA20_POLY1305)
        val keyBytes = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f".hexToBytes()
        val nonce24 = "404142434445464748494a4b4c4d4e4f5051525354555657".hexToBytes()
        val aad = "50515253c0c1c2c3c4c5c6c7".hexToBytes()
        val plaintext =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
                .encodeToByteArray()
        val expectedCiphertextWithTag = (
            "bd6d179d3e83d43b9576579493c0e939" +
                "572a1700252bfaccbed2902c21396cbb" +
                "731c7f1b0b4aa6440bf3a82f4eda7e39" +
                "ae64c6708c54c216cb96b72e1213b452" +
                "2f8c9ba40db5d945b11b69b982c1bb9e" +
                "3f3fac2bc369488f76b2383565d3fff9" +
                "21f9664c97637da9768812f615c68b13" +
                "b52e" +
                "c0875924c1c7987947deafd8780acf49"
            ).hexToBytes()

        SecretBytes.wrapCopy(keyBytes).use { key ->
            val encrypted = cipher.encrypt(key, nonce24, plaintext, aad)
            assertContentEquals(expectedCiphertextWithTag, encrypted)

            val decrypted = cipher.decrypt(key, nonce24, encrypted, aad)
            assertContentEquals(plaintext, decrypted)
        }
    }
}
