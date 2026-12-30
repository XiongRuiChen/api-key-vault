package com.xiongruichen.apikeyvault

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Base64
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.InvalidKeyException
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.IllegalBlockSizeException

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class BiometricRecoveryTest {

    @Test
    fun parseWrapPayloadAcceptsValidV1WrapFile() {
        val iv = ByteArray(12) { (it + 1).toByte() }
        val ciphertext = ByteArray(32) { (0xA0 + it).toByte() }
        val json = JSONObject().apply {
            put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            put("authRequired", false)
        }.toString()

        val parsed = BiometricKeystoreRecovery.parseWrapPayload(json)
        assertNotNull(parsed)
        assertArrayEquals(iv, parsed!!.iv)
        assertArrayEquals(ciphertext, parsed.ciphertext)
        assertFalse(parsed.authRequired)
        assertEquals(BiometricVaultAuth.LEGACY_KEY_ALIAS, parsed.keyAlias)

        val stagedJson = JSONObject().apply {
            put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            put("authRequired", true)
            put("keyAlias", "com.xiongruichen.apikeyvault.biometric_master_key.stage-1")
        }.toString()
        val stagedParsed = BiometricKeystoreRecovery.parseWrapPayload(stagedJson)
        assertNotNull(stagedParsed)
        assertEquals("com.xiongruichen.apikeyvault.biometric_master_key.stage-1", stagedParsed!!.keyAlias)
    }

    @Test
    fun parseWrapPayloadRejectsCorruptedOrTruncatedWrapsWithoutThrowing() {
        val validIv = Base64.encodeToString(ByteArray(12) { 1 }, Base64.NO_WRAP)
        val validCt = Base64.encodeToString(ByteArray(24) { 2 }, Base64.NO_WRAP)

        val brokenPayloads = listOf(
            "",
            "   ",
            "{not-valid-json",
            "{}",
            // 缺少 ciphertext
            JSONObject().put("iv", validIv).toString(),
            // 非法 Base64 字符（曾导致未捕获 IllegalArgumentException 崩溃）
            JSONObject().put("iv", "%%%invalid%%%").put("ciphertext", validCt).toString(),
            JSONObject().put("iv", validIv).put("ciphertext", "@@@bad-b64@@@").toString(),
            // IV 长度不为 12 字节
            JSONObject()
                .put("iv", Base64.encodeToString(ByteArray(8), Base64.NO_WRAP))
                .put("ciphertext", validCt)
                .toString(),
            // 密文短于 17 字节（连 16 字节 GCM Tag 都不完整）
            JSONObject()
                .put("iv", validIv)
                .put("ciphertext", Base64.encodeToString(ByteArray(16), Base64.NO_WRAP))
                .toString()
        )

        for (raw in brokenPayloads) {
            assertNull("Expected corrupted wrap rejected cleanly: $raw", BiometricKeystoreRecovery.parseWrapPayload(raw))
        }
    }

    @Test
    fun keystoreExceptionsTriggerDeterministicSelfHealingClear() {
        val fatalVendorExceptions: List<Throwable> = listOf(
            KeyPermanentlyInvalidatedException("biometric enrolled"),
            UnrecoverableKeyException("OTA update invalidated key"),
            InvalidKeyException("Samsung Knox / lockscreen reset"),
            AEADBadTagException("GCM tag mismatch"),
            BadPaddingException("corrupted wrap"),
            IllegalBlockSizeException("truncated wrap"),
            KeyStoreException("MIUI/HyperOS keystore daemon reset"),
            ProviderException("TEE StrongBox unavailable")
        )

        for (ex in fatalVendorExceptions) {
            val decision = BiometricKeystoreRecovery.classifyKeystoreFailure(ex)
            assertTrue(
                "Expected auto-clear recovery for ${ex.javaClass.simpleName}",
                decision.shouldClearBiometric
            )
            assertTrue(
                "Expected non-empty user-facing Chinese guidance for ${ex.javaClass.simpleName}",
                decision.userMessage.isNotBlank()
            )
        }
    }

    @Test
    fun nonKeystoreTransientErrorDoesNotWipeValidEnrollment() {
        val decision = BiometricKeystoreRecovery.classifyKeystoreFailure(
            IllegalStateException("temporary UI binder interruption")
        )
        assertFalse(decision.shouldClearBiometric)
        assertTrue(decision.userMessage.contains("temporary UI binder interruption"))
    }
}
