package com.xiongruichen.apikeyvault

import android.util.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class VaultCryptoTest {

    private val samplePlaintext = """{"version":1,"entries":[{"id":"k1","name":"OpenAI 主密钥","secret":"sk-test-1234567890"}]}"""
    private val samplePassword = "StrongMasterPassword!#2026"

    @Test
    fun encryptAndDecryptRoundTripV2() {
        val envelopeStr = VaultCrypto.encryptVault(samplePlaintext, samplePassword)
        val envelope = JSONObject(envelopeStr)

        assertEquals(1, envelope.getInt("version"))
        assertEquals(2, envelope.getInt("aadVersion"))
        assertEquals("aes-256-gcm", envelope.getString("cipher"))
        assertEquals("scrypt", envelope.getString("kdf"))

        val kdfParams = envelope.getJSONObject("kdfParams")
        assertEquals(VaultCrypto.DEFAULT_SCRYPT_PARAMS.n, kdfParams.getInt("N"))
        assertEquals(VaultCrypto.DEFAULT_SCRYPT_PARAMS.r, kdfParams.getInt("r"))
        assertEquals(VaultCrypto.DEFAULT_SCRYPT_PARAMS.p, kdfParams.getInt("p"))
        assertTrue(envelope.getString("salt").isNotEmpty())
        assertTrue(envelope.getString("iv").isNotEmpty())
        assertTrue(envelope.getString("authTag").isNotEmpty())
        assertTrue(envelope.getString("ciphertext").isNotEmpty())

        val decrypted = VaultCrypto.decryptVault(envelopeStr, samplePassword)
        assertEquals(samplePlaintext, decrypted)
    }

    @Test
    fun wrongPasswordFailsDecryption() {
        val envelopeStr = VaultCrypto.encryptVault(
            samplePlaintext,
            samplePassword,
            VaultCrypto.LEGACY_SCRYPT_PARAMS
        )

        try {
            VaultCrypto.decryptVault(envelopeStr, "WrongPassword!#2026")
            fail("Expected IllegalArgumentException for wrong password")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message?.contains("主密码错误") == true)
        }
    }

    @Test
    fun tamperedCiphertextFailsDecryption() {
        val envelopeStr = VaultCrypto.encryptVault(
            samplePlaintext,
            samplePassword,
            VaultCrypto.LEGACY_SCRYPT_PARAMS
        )
        val envelope = JSONObject(envelopeStr)
        val ciphertext = Base64.decode(envelope.getString("ciphertext"), Base64.DEFAULT)
        ciphertext[0] = (ciphertext[0].toInt() xor 0xFF).toByte()
        envelope.put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP))

        try {
            VaultCrypto.decryptVault(envelope.toString(), samplePassword)
            fail("Expected IllegalArgumentException for tampered ciphertext")
        } catch (_: IllegalArgumentException) {
            // 预期行为：GCM 认证校验拦截篡改
        }
    }

    @Test
    fun tamperedAuthTagFailsDecryption() {
        val envelopeStr = VaultCrypto.encryptVault(
            samplePlaintext,
            samplePassword,
            VaultCrypto.LEGACY_SCRYPT_PARAMS
        )
        val envelope = JSONObject(envelopeStr)
        val authTag = Base64.decode(envelope.getString("authTag"), Base64.DEFAULT)
        authTag[authTag.size - 1] = (authTag[authTag.size - 1].toInt() xor 0x01).toByte()
        envelope.put("authTag", Base64.encodeToString(authTag, Base64.NO_WRAP))

        try {
            VaultCrypto.decryptVault(envelope.toString(), samplePassword)
            fail("Expected IllegalArgumentException for tampered authTag")
        } catch (_: IllegalArgumentException) {
            // 预期行为：AuthTag 篡改触发校验失败
        }
    }

    @Test
    fun tamperedKdfParamsFailsAadVerification() {
        val envelopeStr = VaultCrypto.encryptVault(
            samplePlaintext,
            samplePassword,
            VaultCrypto.LEGACY_SCRYPT_PARAMS
        )

        // 篡改 kdfParams.N 为超界值：即使 resolveScryptParams 回退到 LEGACY_SCRYPT_PARAMS 派生出相同密钥，
        // v2 AAD 仍绑定原始 kdfParams，因此必须校验失败
        val tampered = JSONObject(envelopeStr)
        tampered.getJSONObject("kdfParams").put("N", 999999)

        try {
            VaultCrypto.decryptVault(tampered.toString(), samplePassword)
            fail("Expected IllegalArgumentException when kdfParams is tampered in v2 AAD envelope")
        } catch (_: IllegalArgumentException) {
            // 预期行为：AAD v2 拦截 kdfParams 篡改
        }
    }

    @Test
    fun legacyV1EnvelopeWithoutAadVersionIsBackwardCompatible() {
        val random = SecureRandom()
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val iv = ByteArray(12).also { random.nextBytes(it) }
        val key = VaultCrypto.deriveKey(samplePassword, salt, VaultCrypto.LEGACY_SCRYPT_PARAMS)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        val encryptedWithTag = cipher.doFinal(samplePlaintext.toByteArray(Charsets.UTF_8))
        val cipherLen = encryptedWithTag.size - 16
        val ciphertext = encryptedWithTag.copyOfRange(0, cipherLen)
        val authTag = encryptedWithTag.copyOfRange(cipherLen, encryptedWithTag.size)

        val legacyEnvelope = JSONObject().apply {
            put("version", 1)
            put("cipher", "aes-256-gcm")
            put("kdf", "scrypt")
            put("kdfParams", JSONObject().apply {
                put("N", VaultCrypto.LEGACY_SCRYPT_PARAMS.n)
                put("r", VaultCrypto.LEGACY_SCRYPT_PARAMS.r)
                put("p", VaultCrypto.LEGACY_SCRYPT_PARAMS.p)
            })
            put("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            put("authTag", Base64.encodeToString(authTag, Base64.NO_WRAP))
            put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
        }

        val decrypted = VaultCrypto.decryptVault(legacyEnvelope.toString(), samplePassword)
        assertEquals(samplePlaintext, decrypted)
    }

    @Test
    fun scryptMemoryDosCapEnforced() {
        // 超过 N 上限（262144 > 131072）或内存超过 256 MiB 时必须回退到 LEGACY_SCRYPT_PARAMS
        val hugeN = JSONObject().apply {
            put("N", 262144)
            put("r", 8)
            put("p", 1)
        }
        assertEquals(VaultCrypto.LEGACY_SCRYPT_PARAMS, VaultCrypto.resolveScryptParams(hugeN))

        // 128 * 131072 * 17 > 256 MiB 且 r > 16
        val hugeR = JSONObject().apply {
            put("N", 131072)
            put("r", 17)
            put("p", 1)
        }
        assertEquals(VaultCrypto.LEGACY_SCRYPT_PARAMS, VaultCrypto.resolveScryptParams(hugeR))

        // p 超出上限（5 > 4）
        val hugeP = JSONObject().apply {
            put("N", 65536)
            put("r", 8)
            put("p", 5)
        }
        assertEquals(VaultCrypto.LEGACY_SCRYPT_PARAMS, VaultCrypto.resolveScryptParams(hugeP))

        // 非 2 的幂次 N
        val nonPow2 = JSONObject().apply {
            put("N", 20000)
            put("r", 8)
            put("p", 1)
        }
        assertEquals(VaultCrypto.LEGACY_SCRYPT_PARAMS, VaultCrypto.resolveScryptParams(nonPow2))

        // null 回退到 LEGACY_SCRYPT_PARAMS
        assertEquals(VaultCrypto.LEGACY_SCRYPT_PARAMS, VaultCrypto.resolveScryptParams(null))

        // 合法 256 MiB 上界（N=131072, r=16, p=1 => 128 * 131072 * 16 = 256 MiB）应允许
        val maxAllowed = JSONObject().apply {
            put("N", 131072)
            put("r", 16)
            put("p", 1)
        }
        val resolvedMax = VaultCrypto.resolveScryptParams(maxAllowed)
        assertEquals(VaultCrypto.ScryptParams(131072, 16, 1), resolvedMax)
        assertNotEquals(VaultCrypto.LEGACY_SCRYPT_PARAMS, resolvedMax)
    }
}
