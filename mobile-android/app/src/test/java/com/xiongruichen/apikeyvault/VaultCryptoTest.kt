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
        // 超过 N 上限（262144 > 131072）或越界参数必须直接抛出 IllegalArgumentException，禁止静默降级
        val invalidParamCases = listOf(
            // N 超过上限
            JSONObject().apply {
                put("N", 262144)
                put("r", 8)
                put("p", 1)
            },
            // 128 * 131072 * 17 > 256 MiB 且 r > 16
            JSONObject().apply {
                put("N", 131072)
                put("r", 17)
                put("p", 1)
            },
            // p 超出上限（5 > 4）
            JSONObject().apply {
                put("N", 65536)
                put("r", 8)
                put("p", 5)
            },
            // 非 2 的幂次 N
            JSONObject().apply {
                put("N", 20000)
                put("r", 8)
                put("p", 1)
            },
            // 低于最小 N（8192 < 16384）
            JSONObject().apply {
                put("N", 8192)
                put("r", 8)
                put("p", 1)
            },
            // 缺少必需字段
            JSONObject().apply {
                put("N", 65536)
                put("r", 8)
            }
        )

        for (badParams in invalidParamCases) {
            try {
                VaultCrypto.resolveScryptParams(badParams)
                fail("Expected IllegalArgumentException for invalid kdfParams: $badParams")
            } catch (_: IllegalArgumentException) {
                // 预期行为：禁止静默降级
            }
        }

        // 仅当 rawParams 为 null（旧版未记录 kdfParams 的信封）时允许回退到 LEGACY_SCRYPT_PARAMS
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

    @Test
    fun decryptRejectsInvalidSaltIvAuthTagAndAlgorithms() {
        val envelopeStr = VaultCrypto.encryptVault(
            samplePlaintext,
            samplePassword,
            VaultCrypto.LEGACY_SCRYPT_PARAMS
        )

        // iv 长度不为 12 字节必须拒绝
        val badIv = JSONObject(envelopeStr).apply {
            put("iv", Base64.encodeToString(ByteArray(8), Base64.NO_WRAP))
        }
        try {
            VaultCrypto.decryptVault(badIv.toString(), samplePassword)
            fail("Expected IllegalArgumentException for iv.size != 12")
        } catch (_: IllegalArgumentException) {
            // 预期拦截
        }

        // authTag 长度不为 16 字节必须拒绝
        val badTag = JSONObject(envelopeStr).apply {
            put("authTag", Base64.encodeToString(ByteArray(12), Base64.NO_WRAP))
        }
        try {
            VaultCrypto.decryptVault(badTag.toString(), samplePassword)
            fail("Expected IllegalArgumentException for authTag.size != 16")
        } catch (_: IllegalArgumentException) {
            // 预期拦截
        }

        // salt 长度不为 16 字节必须拒绝
        val badSalt = JSONObject(envelopeStr).apply {
            put("salt", Base64.encodeToString(ByteArray(8), Base64.NO_WRAP))
        }
        try {
            VaultCrypto.decryptVault(badSalt.toString(), samplePassword)
            fail("Expected IllegalArgumentException for salt.size != 16")
        } catch (_: IllegalArgumentException) {
            // 预期拦截
        }

        // 非法 cipher 字段必须拒绝
        val badCipher = JSONObject(envelopeStr).apply {
            put("cipher", "aes-128-cbc")
        }
        try {
            VaultCrypto.decryptVault(badCipher.toString(), samplePassword)
            fail("Expected IllegalArgumentException for unsupported cipher")
        } catch (_: IllegalArgumentException) {
            // 预期拦截
        }

        // 非法 kdf 字段必须拒绝
        val badKdf = JSONObject(envelopeStr).apply {
            put("kdf", "pbkdf2")
        }
        try {
            VaultCrypto.decryptVault(badKdf.toString(), samplePassword)
            fail("Expected IllegalArgumentException for unsupported kdf")
        } catch (_: IllegalArgumentException) {
            // 预期拦截
        }
    }

    @Test
    fun nativeSessionUnlockAndReEncryptRoundTrip() {
        val (initialEnvelope, createdSession) = VaultCrypto.createVaultSession(
            samplePlaintext,
            samplePassword,
            VaultCrypto.LEGACY_SCRYPT_PARAMS
        )
        assertEquals(samplePlaintext, createdSession.plainJson)
        assertEquals(32, createdSession.key.size)
        assertEquals(16, createdSession.salt.size)
        assertEquals(VaultCrypto.LEGACY_SCRYPT_PARAMS.n, createdSession.n)

        val unlocked = VaultCrypto.decryptVaultSession(initialEnvelope, samplePassword)
        assertEquals(samplePlaintext, unlocked.plainJson)
        assertEquals(createdSession, unlocked)

        val updatedPlaintext = """{"version":1,"entries":[{"id":"k2","name":"Anthropic","secret":"sk-ant-9999"}]}"""
        val reEncrypted = VaultCrypto.encryptVaultWithKey(
            plainJson = updatedPlaintext,
            key = unlocked.key,
            salt = unlocked.salt,
            n = unlocked.n,
            r = unlocked.r,
            p = unlocked.p
        )
        // 每次保存应生成不同随机 IV，且使用原主密码即可解密出更新后的明文
        assertNotEquals(
            JSONObject(initialEnvelope).getString("iv"),
            JSONObject(reEncrypted).getString("iv")
        )
        assertEquals(updatedPlaintext, VaultCrypto.decryptVault(reEncrypted, samplePassword))
    }
}
