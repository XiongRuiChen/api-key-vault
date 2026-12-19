package com.xiongruichen.apikeyvault

import android.util.Base64
import org.bouncycastle.crypto.generators.SCrypt
import org.json.JSONObject
import java.security.SecureRandom
import java.time.Instant
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 密钥库加密与解密模块
 * 与桌面端 src/crypto.mjs 保持 100% 字节级兼容（scrypt + AES-256-GCM + AAD v2）
 */
object VaultCrypto {

    private const val CIPHER_NAME = "aes-256-gcm"
    private const val KDF_NAME = "scrypt"
    private const val ENVELOPE_VERSION = 1
    private const val AAD_VERSION = 2
    private const val KEY_LENGTH = 32
    private const val SALT_LENGTH = 16
    private const val IV_LENGTH = 12
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = 16
    private const val MAX_SCRYPT_MEM = 256L * 1024L * 1024L

    // 新建与改密默认使用 64 MiB 内存成本参数，与桌面端 DEFAULT_SCRYPT_PARAMS 一致
    val DEFAULT_SCRYPT_PARAMS = ScryptParams(n = 65536, r = 8, p = 1)

    // 兼容旧版本未记录 kdfParams 或异常参数时的默认参数，与桌面端 LEGACY_SCRYPT_PARAMS 一致
    val LEGACY_SCRYPT_PARAMS = ScryptParams(n = 16384, r = 8, p = 1)

    private val secureRandom = SecureRandom()

    data class ScryptParams(
        val n: Int,
        val r: Int,
        val p: Int
    )

    /**
     * 校验并规范化信封中的 scrypt 参数，严格限制内存预算不超过 256 MiB
     */
    fun resolveScryptParams(rawParams: JSONObject?): ScryptParams {
        if (rawParams == null) {
            return LEGACY_SCRYPT_PARAMS
        }

        val n = parseStrictInt(rawParams, "N") ?: return LEGACY_SCRYPT_PARAMS
        val r = parseStrictInt(rawParams, "r") ?: return LEGACY_SCRYPT_PARAMS
        val p = parseStrictInt(rawParams, "p") ?: return LEGACY_SCRYPT_PARAMS

        val isPowerOfTwo = n in 16384..131072 && (n and (n - 1)) == 0
        val validR = r in 1..16
        val validP = p in 1..4
        val estimatedMem = 128L * n.toLong() * r.toLong()

        if (!isPowerOfTwo || !validR || !validP || estimatedMem > MAX_SCRYPT_MEM) {
            return LEGACY_SCRYPT_PARAMS
        }
        return ScryptParams(n = n, r = r, p = p)
    }

    /**
     * 构造与桌面端 JSON.stringify 完全一致的确定性 AAD 字节序列
     * 字段顺序与紧凑格式必须精确匹配：
     * {"v":2,"cipher":"aes-256-gcm","kdf":"scrypt","kdfParams":{"N":65536,"r":8,"p":1}}
     */
    private fun buildAad(params: ScryptParams): ByteArray {
        val aadJson = """{"v":$AAD_VERSION,"cipher":"$CIPHER_NAME","kdf":"$KDF_NAME","kdfParams":{"N":${params.n},"r":${params.r},"p":${params.p}}}"""
        return aadJson.toByteArray(Charsets.UTF_8)
    }

    /**
     * 解密 v2 信封时按信封原始 kdfParams 数值构造 AAD，确保篡改任何参数都会导致 AuthTag 校验失败
     */
    private fun buildAadFromRaw(rawParams: JSONObject?): ByteArray {
        val nLiteral = extractJsNumberLiteral(rawParams, "N")
        val rLiteral = extractJsNumberLiteral(rawParams, "r")
        val pLiteral = extractJsNumberLiteral(rawParams, "p")
        val aadJson = """{"v":$AAD_VERSION,"cipher":"$CIPHER_NAME","kdf":"$KDF_NAME","kdfParams":{"N":$nLiteral,"r":$rLiteral,"p":$pLiteral}}"""
        return aadJson.toByteArray(Charsets.UTF_8)
    }

    /**
     * 使用 BouncyCastle SCrypt 从主密码与盐值派生 256 位对称密钥
     */
    fun deriveKey(password: String, salt: ByteArray, params: ScryptParams = DEFAULT_SCRYPT_PARAMS): ByteArray {
        val safeParams = resolveScryptParams(
            JSONObject().apply {
                put("N", params.n)
                put("r", params.r)
                put("p", params.p)
            }
        )
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        return try {
            SCrypt.generate(passwordBytes, salt, safeParams.n, safeParams.r, safeParams.p, KEY_LENGTH)
        } finally {
            Arrays.fill(passwordBytes, 0.toByte())
        }
    }

    /**
     * 使用主密码加密明文 JSON 字符串，输出与桌面端完全一致的密文信封 JSON
     */
    fun encryptVault(
        plainJsonStr: String,
        password: String,
        kdfParams: ScryptParams = DEFAULT_SCRYPT_PARAMS
    ): String {
        val safeParams = resolveScryptParams(
            JSONObject().apply {
                put("N", kdfParams.n)
                put("r", kdfParams.r)
                put("p", kdfParams.p)
            }
        )

        val salt = ByteArray(SALT_LENGTH).also { secureRandom.nextBytes(it) }
        val iv = ByteArray(IV_LENGTH).also { secureRandom.nextBytes(it) }
        val key = deriveKey(password, salt, safeParams)
        val plaintextBytes = plainJsonStr.toByteArray(Charsets.UTF_8)

        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val secretKey = SecretKeySpec(key, "AES")
            val gcmSpec = GCMParameterSpec(GCM_TAG_BITS, iv)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, gcmSpec)
            cipher.updateAAD(buildAad(safeParams))

            val encryptedWithTag = cipher.doFinal(plaintextBytes)
            val cipherLen = encryptedWithTag.size - GCM_TAG_BYTES
            val ciphertext = encryptedWithTag.copyOfRange(0, cipherLen)
            val authTag = encryptedWithTag.copyOfRange(cipherLen, encryptedWithTag.size)

            val kdfParamsJson = JSONObject().apply {
                put("N", safeParams.n)
                put("r", safeParams.r)
                put("p", safeParams.p)
            }

            val envelope = JSONObject().apply {
                put("version", ENVELOPE_VERSION)
                put("aadVersion", AAD_VERSION)
                put("cipher", CIPHER_NAME)
                put("kdf", KDF_NAME)
                put("kdfParams", kdfParamsJson)
                put("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
                put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                put("authTag", Base64.encodeToString(authTag, Base64.NO_WRAP))
                put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                put("updatedAt", Instant.now().toString())
            }
            return envelope.toString()
        } finally {
            Arrays.fill(key, 0.toByte())
            Arrays.fill(plaintextBytes, 0.toByte())
        }
    }

    /**
     * 使用主密码解密密文信封 JSON，兼容 aadVersion == 2 与旧版无 aadVersion 信封
     */
    fun decryptVault(envelopeJsonStr: String, password: String): String {
        val envelope = try {
            JSONObject(envelopeJsonStr)
        } catch (e: Exception) {
            throw IllegalArgumentException("无效的加密数据格式")
        }

        val saltB64 = envelope.optString("salt", "")
        val ivB64 = envelope.optString("iv", "")
        val authTagB64 = envelope.optString("authTag", "")
        val ciphertextB64 = envelope.optString("ciphertext", "")

        if (saltB64.isEmpty() || ivB64.isEmpty() || authTagB64.isEmpty() || ciphertextB64.isEmpty()) {
            throw IllegalArgumentException("无效的加密数据格式")
        }

        val salt = Base64.decode(saltB64, Base64.DEFAULT)
        val iv = Base64.decode(ivB64, Base64.DEFAULT)
        val authTag = Base64.decode(authTagB64, Base64.DEFAULT)
        val ciphertext = Base64.decode(ciphertextB64, Base64.DEFAULT)

        if (iv.isEmpty() || authTag.size != GCM_TAG_BYTES) {
            throw IllegalArgumentException("无效的加密数据格式")
        }

        val rawKdfParams = envelope.optJSONObject("kdfParams")
        val resolvedParams = resolveScryptParams(rawKdfParams)
        val key = deriveKey(password, salt, resolvedParams)

        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val secretKey = SecretKeySpec(key, "AES")
            val gcmSpec = GCMParameterSpec(GCM_TAG_BITS, iv)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec)

            // v2 信封使用原始 kdfParams 构造 AAD；旧版无 aadVersion 不传 AAD 以保持向后兼容
            if (envelope.has("aadVersion") && !envelope.isNull("aadVersion") && envelope.optInt("aadVersion", -1) == AAD_VERSION) {
                cipher.updateAAD(buildAadFromRaw(rawKdfParams))
            }

            // Java AES/GCM 解密要求将 16 字节 authTag 紧接在 ciphertext 末尾
            val combined = ByteArray(ciphertext.size + authTag.size)
            System.arraycopy(ciphertext, 0, combined, 0, ciphertext.size)
            System.arraycopy(authTag, 0, combined, ciphertext.size, authTag.size)

            val decryptedBytes = cipher.doFinal(combined)
            return String(decryptedBytes, Charsets.UTF_8)
        } catch (e: Exception) {
            throw IllegalArgumentException("主密码错误或数据已损坏")
        } finally {
            Arrays.fill(key, 0.toByte())
        }
    }

    /**
     * 严格解析 JSON 中的整数值，与 JS Number.isInteger 行为保持一致
     */
    private fun parseStrictInt(obj: JSONObject, key: String): Int? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val raw = obj.opt(key) ?: return null
        return when (raw) {
            is Int -> raw
            is Long -> if (raw in Int.MIN_VALUE..Int.MAX_VALUE) raw.toInt() else null
            is Double -> {
                if (raw.isFinite() && raw == raw.toInt().toDouble()) raw.toInt() else null
            }
            is String -> {
                val parsed = raw.trim().toDoubleOrNull() ?: return null
                if (parsed.isFinite() && parsed == parsed.toInt().toDouble()) parsed.toInt() else null
            }
            else -> null
        }
    }

    /**
     * 将原始 JSON 字段按 JS Number(x) + JSON.stringify 规则转为数字字面量或 null
     */
    private fun extractJsNumberLiteral(obj: JSONObject?, key: String): String {
        if (obj == null || !obj.has(key) || obj.isNull(key)) return "null"
        val raw = obj.opt(key) ?: return "null"
        return when (raw) {
            is Int -> raw.toString()
            is Long -> raw.toString()
            is Double -> {
                if (!raw.isFinite()) "null"
                else if (raw == raw.toLong().toDouble()) raw.toLong().toString()
                else raw.toString()
            }
            is String -> {
                val parsed = raw.trim().toDoubleOrNull() ?: return "null"
                if (!parsed.isFinite()) "null"
                else if (parsed == parsed.toLong().toDouble()) parsed.toLong().toString()
                else parsed.toString()
            }
            else -> "null"
        }
    }
}
