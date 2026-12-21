package com.xiongruichen.apikeyvault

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
import java.security.KeyStore
import java.util.Arrays
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 生物识别与 Android Keystore 硬件密钥封装模块
 * 使用硬件支持的 AES-256-GCM 密钥封装/解封主密码，密文仅存储在应用私有目录 filesDir/biometric.wrap
 */
class BiometricVaultAuth(private val activity: FragmentActivity) {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "com.xiongruichen.apikeyvault.biometric_master_key"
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
        return try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            keyStore.containsAlias(KEY_ALIAS)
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

        val useStrongCrypto = supportsStrongBiometric()
        val keySetup = try {
            if (useStrongCrypto) {
                val key = generateKeystoreKey(requireUserAuth = true)
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, key)
                }
                Pair(cipher, true)
            } else {
                val key = generateKeystoreKey(requireUserAuth = false)
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, key)
                }
                Pair(cipher, false)
            }
        } catch (_: Exception) {
            // 部分厂商设备在强生物识别绑定 Keystore 时存在兼容异常，安全降级为无 authRequired 密钥 + 生物识别门控
            try {
                val key = generateKeystoreKey(requireUserAuth = false)
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, key)
                }
                Pair(cipher, false)
            } catch (e: Exception) {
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
                        val activeCipher = result.cryptoObject?.cipher ?: initialCipher
                        val iv = activeCipher.iv
                        val encrypted = activeCipher.doFinal(passwordBytes)
                        saveWrapFile(iv, encrypted, authRequired)
                        onResult(true, null)
                    } catch (e: Exception) {
                        clearBiometric()
                        onResult(false, "封装主密码失败：${e.message ?: "未知错误"}")
                    } finally {
                        Arrays.fill(passwordBytes, 0.toByte())
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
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

        val wrapJson = try {
            JSONObject(wrapFile.readText(Charsets.UTF_8))
        } catch (_: Exception) {
            clearBiometric()
            onResult(false, null, "生物识别凭据已损坏，请使用主密码重新启用")
            return
        }

        val ivB64 = wrapJson.optString("iv", "")
        val ciphertextB64 = wrapJson.optString("ciphertext", "")
        val authRequired = wrapJson.optBoolean("authRequired", true)
        if (ivB64.isEmpty() || ciphertextB64.isEmpty()) {
            clearBiometric()
            onResult(false, null, "生物识别凭据不完整，请重新启用")
            return
        }

        val iv = Base64.decode(ivB64, Base64.DEFAULT)
        val ciphertext = Base64.decode(ciphertextB64, Base64.DEFAULT)

        val secretKey = getKeystoreKey()
        if (secretKey == null) {
            clearBiometric()
            onResult(false, null, "硬件密钥不存在或已失效，请重新启用生物识别")
            return
        }

        val decryptCipher = try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearBiometric()
            onResult(false, null, "系统生物识别信息已变更，请使用主密码解锁并重新启用")
            return
        } catch (e: Exception) {
            onResult(false, null, "初始化解密器失败：${e.message ?: "未知错误"}")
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
                        val activeCipher = result.cryptoObject?.cipher ?: decryptCipher
                        decryptedBytes = activeCipher.doFinal(ciphertext)
                        val masterPassword = String(decryptedBytes, Charsets.UTF_8)
                        onResult(true, masterPassword, null)
                    } catch (e: Exception) {
                        onResult(false, null, "解封主密码失败：${e.message ?: "未知错误"}")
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
            onResult(false, null, "调起生物识别失败：${e.message ?: "未知错误"}")
        }
    }

    /**
     * 清除本地生物识别封装文件与 Keystore 密钥
     */
    fun clearBiometric(): Boolean {
        var success = true
        try {
            if (wrapFile.exists() && !wrapFile.delete()) {
                success = false
            }
        } catch (_: Exception) {
            success = false
        }
        try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Exception) {
            success = false
        }
        return success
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

    private fun generateKeystoreKey(requireUserAuth: Boolean): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.deleteEntry(KEY_ALIAS)
        }

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)

        if (requireUserAuth) {
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(true)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun getKeystoreKey(): SecretKey? {
        return try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        } catch (_: Exception) {
            null
        }
    }

    /**
     * 原子写入生物识别封装文件，先落盘同步唯一临时文件再直接原子 rename，避免中途中断丢失原文件
     */
    private fun saveWrapFile(iv: ByteArray, ciphertext: ByteArray, authRequired: Boolean) {
        val payload = JSONObject().apply {
            put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            put("authRequired", authRequired)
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
