package com.xiongruichen.apikeyvault

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.util.Arrays
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.IllegalBlockSizeException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 生物识别封装文件解析与 Keystore 异常恢复策略（纯逻辑、无 UI 依赖，供单测直接验证跨厂商异常恢复）
 */
object BiometricKeystoreRecovery {

    private const val EXPECTED_IV_BYTES = 12
    private const val MIN_CIPHERTEXT_BYTES = 17 // 至少 1 字节密文 + 16 字节 GCM Tag

    data class ParsedWrap(
        val iv: ByteArray,
        val ciphertext: ByteArray,
        val authRequired: Boolean,
        val keyAlias: String
    )

    data class RecoveryDecision(
        val shouldClearBiometric: Boolean,
        val userMessage: String
    )

    /**
     * 严格解析并校验 biometric.wrap 载荷（校验 JSON、Base64、12 字节 IV 与 GCM 密文最小长度）
     */
    fun parseWrapPayload(rawText: String): ParsedWrap? {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return null
        return try {
            val wrapJson = JSONObject(trimmed)
            val ivB64 = wrapJson.optString("iv", "").trim()
            val ciphertextB64 = wrapJson.optString("ciphertext", "").trim()
            if (ivB64.isEmpty() || ciphertextB64.isEmpty()) return null
            val iv = Base64.decode(ivB64, Base64.DEFAULT)
            val ciphertext = Base64.decode(ciphertextB64, Base64.DEFAULT)
            if (iv.size != EXPECTED_IV_BYTES || ciphertext.size < MIN_CIPHERTEXT_BYTES) {
                return null
            }
            val authRequired = wrapJson.optBoolean("authRequired", true)
            val keyAlias = wrapJson.optString("keyAlias", "").trim()
                .ifEmpty { BiometricVaultAuth.LEGACY_KEY_ALIAS }
            ParsedWrap(iv = iv, ciphertext = ciphertext, authRequired = authRequired, keyAlias = keyAlias)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * 对 Android 各厂商 Keystore / TEE 异常（生物特征变更、系统 OTA 密钥失效、锁屏重置、密文损坏等）
     * 给出确定性的自愈清理策略与中文提示
     */
    fun classifyKeystoreFailure(err: Throwable): RecoveryDecision {
        return when {
            err is KeyPermanentlyInvalidatedException -> RecoveryDecision(
                shouldClearBiometric = true,
                userMessage = "系统生物识别信息已变更，请使用主密码解锁并重新启用"
            )
            err is UnrecoverableKeyException || err is InvalidKeyException -> RecoveryDecision(
                shouldClearBiometric = true,
                userMessage = "硬件密钥已失效（可能因系统升级或锁屏重置），已自动重置生物识别凭据，请使用主密码解锁后重新启用"
            )
            err is AEADBadTagException || err is BadPaddingException || err is IllegalBlockSizeException -> RecoveryDecision(
                shouldClearBiometric = true,
                userMessage = "生物识别凭据校验失败或已损坏，已自动清理，请使用主密码解锁并重新启用"
            )
            err is KeyStoreException || err is ProviderException -> RecoveryDecision(
                shouldClearBiometric = true,
                userMessage = "设备 Keystore 硬件异常（${err.message ?: "密钥库不可用"}），已重置生物识别状态，请改用主密码解锁"
            )
            err is GeneralSecurityException -> RecoveryDecision(
                shouldClearBiometric = true,
                userMessage = "安全加密模块初始化失败（${err.message ?: "未知错误"}），请使用主密码解锁并重新启用"
            )
            else -> RecoveryDecision(
                shouldClearBiometric = false,
                userMessage = "生物识别解密异常：${err.message ?: "未知错误"}"
            )
        }
    }
}

/**
 * 生物识别与 Android Keystore 硬件密钥封装模块
 * 使用硬件支持的 AES-256-GCM 密钥封装/解封主密码，密文仅存储在应用私有目录 filesDir/biometric.wrap
 */
class BiometricVaultAuth(private val activity: FragmentActivity) {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        internal const val LEGACY_KEY_ALIAS = "com.xiongruichen.apikeyvault.biometric_master_key"
        private const val KEY_ALIAS_PREFIX = "com.xiongruichen.apikeyvault.biometric_master_key."
        private const val WRAP_FILE_NAME = "biometric.wrap"
        private const val GCM_TAG_BITS = 128
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
    }

    private val wrapFile: File
        get() = File(activity.filesDir, WRAP_FILE_NAME)

    /**
     * 检查当前设备是否支持可用的生物识别（强生物识别或弱生物识别）
     */
    fun canAuthenticate(): Boolean {
        val manager = BiometricManager.from(activity)
        val strong = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        if (strong == BiometricManager.BIOMETRIC_SUCCESS) return true
        val weak = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK)
        return weak == BiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * 检查设备是否支持强生物识别（可绑定 CryptoObject）
     */
    private fun supportsStrongBiometric(): Boolean {
        val manager = BiometricManager.from(activity)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * 检查用户是否已完成生物识别主密码封装
     */
    fun isBiometricEnrolled(): Boolean {
        if (!wrapFile.exists() || wrapFile.length() <= 0L) return false
        val raw = runCatching { wrapFile.readText(Charsets.UTF_8) }.getOrNull() ?: return false
        val parsed = BiometricKeystoreRecovery.parseWrapPayload(raw) ?: return false
        return try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            keyStore.containsAlias(parsed.keyAlias)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * 启用生物识别：验证用户身份后，用 Android Keystore AES-256-GCM 密钥加密并落盘主密码
     */
    fun enableBiometric(
        masterPassword: String,
        onResult: (ok: Boolean, error: String?) -> Unit
    ) {
        if (masterPassword.isEmpty()) {
            onResult(false, "主密码不能为空")
            return
        }
        if (!canAuthenticate()) {
            onResult(false, "当前设备未启用或不支持生物识别")
            return
        }

        val previousAlias = readCurrentWrapAlias()
        val stagingAlias = "$KEY_ALIAS_PREFIX${UUID.randomUUID()}"
        val useStrongCrypto = supportsStrongBiometric()
        val keySetup = try {
            if (useStrongCrypto) {
                val key = generateKeystoreKey(alias = stagingAlias, requireUserAuth = true)
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, key)
                }
                Pair(cipher, true)
            } else {
                val key = generateKeystoreKey(alias = stagingAlias, requireUserAuth = false)
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, key)
                }
                Pair(cipher, false)
            }
        } catch (_: Exception) {
            // 部分厂商设备在强生物识别绑定 Keystore 时存在兼容异常，先清理本次暂存别名（保留旧有效密钥）再安全降级
            deleteKeystoreAlias(stagingAlias)
            try {
                val key = generateKeystoreKey(alias = stagingAlias, requireUserAuth = false)
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, key)
                }
                Pair(cipher, false)
            } catch (e: Exception) {
                deleteKeystoreAlias(stagingAlias)
                onResult(false, "初始化硬件密钥库失败：${e.message ?: "未知错误"}")
                return
            }
        }

        val initialCipher = keySetup.first
        val authRequired = keySetup.second
        val executor = ContextCompat.getMainExecutor(activity)

        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val passwordBytes = masterPassword.toByteArray(Charsets.UTF_8)
                    try {
                        val activeCipher = if (authRequired) {
                            result.cryptoObject?.cipher
                                ?: throw IllegalStateException("强生物识别认证未返回有效 CryptoObject 加密器")
                        } else {
                            initialCipher
                        }
                        val iv = activeCipher.iv
                        val encrypted = activeCipher.doFinal(passwordBytes)
                        saveWrapFile(iv, encrypted, authRequired, stagingAlias)
                        if (previousAlias != null && previousAlias != stagingAlias) {
                            deleteKeystoreAlias(previousAlias)
                        }
                        onResult(true, null)
                    } catch (e: Exception) {
                        deleteKeystoreAlias(stagingAlias)
                        onResult(false, "封装主密码失败：${e.message ?: "未知错误"}")
                    } finally {
                        Arrays.fill(passwordBytes, 0.toByte())
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    // 用户取消或鉴权报错时仅删除本次暂存别名，保留原有的有效生物识别封装
                    deleteKeystoreAlias(stagingAlias)
                    onResult(false, errString.toString())
                }

                override fun onAuthenticationFailed() {
                    // 单次识别未匹配时系统会继续提示重试，不立即终止回调
                }
            }
        )

        val promptInfo = buildPromptInfo(
            title = activity.getString(R.string.biometric_enable_title),
            subtitle = activity.getString(R.string.biometric_enable_subtitle),
            strongOnly = authRequired
        )

        try {
            if (authRequired) {
                prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(initialCipher))
            } else {
                prompt.authenticate(promptInfo)
            }
        } catch (e: Exception) {
            deleteKeystoreAlias(stagingAlias)
            onResult(false, "调起生物识别窗口失败：${e.message ?: "未知错误"}")
        }
    }

    /**
     * 使用生物识别解封主密码并返回给前端执行本地解密
     */
    fun unlockWithBiometric(
        onResult: (ok: Boolean, masterPassword: String?, error: String?) -> Unit
    ) {
        if (!wrapFile.exists()) {
            onResult(false, null, "尚未启用生物识别解锁")
            return
        }

        val rawWrap = try {
            wrapFile.readText(Charsets.UTF_8)
        } catch (_: Exception) {
            clearBiometric()
            onResult(false, null, "生物识别凭据无法读取，已自动清理，请使用主密码重新启用")
            return
        }

        val parsed = BiometricKeystoreRecovery.parseWrapPayload(rawWrap)
        if (parsed == null) {
            clearBiometric()
            onResult(false, null, "生物识别凭据已损坏或不完整，已自动清理，请使用主密码重新启用")
            return
        }

        val iv = parsed.iv
        val ciphertext = parsed.ciphertext
        val authRequired = parsed.authRequired

        val secretKey = try {
            getKeystoreKeyOrThrow(parsed.keyAlias)
        } catch (e: Exception) {
            val decision = BiometricKeystoreRecovery.classifyKeystoreFailure(e)
            if (decision.shouldClearBiometric) clearBiometric()
            onResult(false, null, decision.userMessage)
            return
        }
        if (secretKey == null) {
            clearBiometric()
            onResult(false, null, "硬件密钥不存在或已失效，请重新启用生物识别")
            return
        }

        val decryptCipher = try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        } catch (e: Exception) {
            val decision = BiometricKeystoreRecovery.classifyKeystoreFailure(e)
            if (decision.shouldClearBiometric) clearBiometric()
            onResult(false, null, decision.userMessage)
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    var decryptedBytes: ByteArray? = null
                    try {
                        val activeCipher = if (authRequired) {
                            result.cryptoObject?.cipher
                                ?: throw IllegalStateException("强生物识别认证未返回有效 CryptoObject 解密器")
                        } else {
                            decryptCipher
                        }
                        decryptedBytes = activeCipher.doFinal(ciphertext)
                        val masterPassword = String(decryptedBytes, Charsets.UTF_8)
                        onResult(true, masterPassword, null)
                    } catch (e: Exception) {
                        val decision = BiometricKeystoreRecovery.classifyKeystoreFailure(e)
                        if (decision.shouldClearBiometric) clearBiometric()
                        onResult(false, null, decision.userMessage)
                    } finally {
                        decryptedBytes?.let { Arrays.fill(it, 0.toByte()) }
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onResult(false, null, errString.toString())
                }

                override fun onAuthenticationFailed() {
                    // 等待系统继续提示重试
                }
            }
        )

        val promptInfo = buildPromptInfo(
            title = activity.getString(R.string.biometric_unlock_title),
            subtitle = activity.getString(R.string.biometric_unlock_subtitle),
            strongOnly = authRequired
        )

        try {
            if (authRequired) {
                prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(decryptCipher))
            } else {
                prompt.authenticate(promptInfo)
            }
        } catch (e: Exception) {
            val decision = BiometricKeystoreRecovery.classifyKeystoreFailure(e)
            if (decision.shouldClearBiometric) clearBiometric()
            onResult(false, null, "调起生物识别失败：${decision.userMessage}")
        }
    }

    /**
     * 清除本地生物识别封装文件与 Keystore 密钥
     */
    fun clearBiometric(): Boolean {
        var success = true
        val currentAlias = readCurrentWrapAlias()
        try {
            if (wrapFile.exists() && !wrapFile.delete()) {
                success = false
            }
        } catch (_: Exception) {
            success = false
        }
        try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val aliasesToDelete = mutableSetOf<String>()
            if (currentAlias != null) aliasesToDelete.add(currentAlias)
            aliasesToDelete.add(LEGACY_KEY_ALIAS)
            val allAliases = keyStore.aliases()
            while (allAliases.hasMoreElements()) {
                val a = allAliases.nextElement()
                if (a.startsWith(KEY_ALIAS_PREFIX)) aliasesToDelete.add(a)
            }
            for (alias in aliasesToDelete) {
                if (keyStore.containsAlias(alias)) {
                    keyStore.deleteEntry(alias)
                }
            }
        } catch (_: Exception) {
            success = false
        }
        return success
    }

    private fun readCurrentWrapAlias(): String? {
        if (!wrapFile.exists() || wrapFile.length() <= 0L) return null
        val raw = runCatching { wrapFile.readText(Charsets.UTF_8) }.getOrNull() ?: return null
        return BiometricKeystoreRecovery.parseWrapPayload(raw)?.keyAlias
    }

    private fun deleteKeystoreAlias(alias: String) {
        try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        } catch (_: Exception) {
            // 忽略暂存别名清理失败
        }
    }

    private fun buildPromptInfo(
        title: String,
        subtitle: String,
        strongOnly: Boolean
    ): BiometricPrompt.PromptInfo {
        val authenticators = if (strongOnly) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        } else {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.BIOMETRIC_WEAK
        }
        return BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText(activity.getString(R.string.biometric_cancel))
            .setAllowedAuthenticators(authenticators)
            .build()
    }

    private fun generateKeystoreKey(alias: String, requireUserAuth: Boolean): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)

        if (requireUserAuth) {
            builder.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            }
            builder.setInvalidatedByBiometricEnrollment(true)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun getKeystoreKeyOrThrow(alias: String): SecretKey? {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (!keyStore.containsAlias(alias)) return null
        return keyStore.getKey(alias, null) as? SecretKey
    }

    /**
     * 原子写入生物识别封装文件，先落盘同步唯一临时文件再直接原子 rename，避免中途中断丢失原文件
     */
    private fun saveWrapFile(iv: ByteArray, ciphertext: ByteArray, authRequired: Boolean, keyAlias: String) {
        val payload = JSONObject().apply {
            put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            put("authRequired", authRequired)
            put("keyAlias", keyAlias)
        }.toString()

        val tempFile = File(activity.filesDir, "$WRAP_FILE_NAME.${UUID.randomUUID()}.tmp")
        try {
            FileOutputStream(tempFile).use { fos ->
                fos.write(payload.toByteArray(Charsets.UTF_8))
                fos.flush()
                fos.fd.sync()
            }
            if (!tempFile.renameTo(wrapFile)) {
                runCatching { tempFile.delete() }
                throw IllegalStateException("原子替换生物识别封装文件失败")
            }
        } catch (e: Exception) {
            runCatching { tempFile.delete() }
            throw e
        }
    }
}
