package com.xiongruichen.apikeyvault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.MediaStore
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.biometric.BiometricManager
import androidx.core.view.WindowInsetsControllerCompat
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Arrays
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * WebView 原生能力桥接层，注册名称为 VaultNative
 * 负责本地文件原子读写、scrypt+AES-256-GCM 加密、安全剪贴板、OkHttp 代理、扫码、生物识别与 SAF 文件导入导出
 */
class VaultBridge(
    private val activity: MainActivity,
    private val webView: WebView,
    private val biometricAuth: BiometricVaultAuth
) {

    companion object {
        const val JS_INTERFACE_NAME = "VaultNative"
        private const val VAULT_FILE_NAME = "vault.enc.json"
        private const val BIOMETRIC_WRAP_FILE_NAME = "biometric.wrap"
        private const val BIOMETRIC_MODE_STRONG = "strong_keystore"
        private const val BIOMETRIC_MODE_FALLBACK = "app_fallback"
        private const val BIOMETRIC_MODE_NONE = "none"
        private const val CONNECT_TIMEOUT_SEC = 15L
        private const val READ_TIMEOUT_SEC = 45L
        private const val WRITE_TIMEOUT_SEC = 30L
        private const val MAX_HTTP_RESPONSE_BYTES = 10 * 1024 * 1024
        private const val MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024
        private val BLOCKED_DOWNLOAD_EXTENSIONS = setOf(
            ".apk", ".dex", ".so", ".sh", ".exe", ".bat", ".cmd", ".jar", ".msi"
        )
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor: ExecutorService = ThreadPoolExecutor(
        2,
        8,
        60L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(64)
    )
    private val fileLock = Any()
    private val sessionLock = Any()

    @Volatile
    private var sessionKey: ByteArray? = null

    @Volatile
    private var sessionSalt: ByteArray? = null

    @Volatile
    private var sessionN: Int = VaultCrypto.DEFAULT_SCRYPT_PARAMS.n

    @Volatile
    private var sessionR: Int = VaultCrypto.DEFAULT_SCRYPT_PARAMS.r

    @Volatile
    private var sessionP: Int = VaultCrypto.DEFAULT_SCRYPT_PARAMS.p

    // 共享 OkHttp 客户端，关闭自动重定向防止 302 降级 HTTPS 或逃逸局域网安全策略
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(CONNECT_TIMEOUT_SEC, TimeUnit.SECONDS)
        .readTimeout(READ_TIMEOUT_SEC, TimeUnit.SECONDS)
        .writeTimeout(WRITE_TIMEOUT_SEC, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    @Volatile
    private var pendingClipboardClear: Runnable? = null

    @Volatile
    private var isDestroyed = false

    private val vaultFile: File
        get() = File(activity.filesDir, VAULT_FILE_NAME)

    @JavascriptInterface
    fun isNative(): Boolean = true

    @JavascriptInterface
    fun getDeviceInfo(): String {
        val available = biometricAuth.canAuthenticate()
        val enrolled = biometricAuth.isBiometricEnrolled()
        val strongSupported = supportsStrongBiometric()
        val biometricMode = resolveBiometricMode(available, enrolled, strongSupported)
        val info = JSONObject().apply {
            put("platform", "android")
            put("appVersion", BuildConfig.VERSION_NAME)
            put("versionCode", BuildConfig.VERSION_CODE)
            put("sdkInt", Build.VERSION.SDK_INT)
            put("release", Build.VERSION.RELEASE ?: "")
            put("manufacturer", Build.MANUFACTURER ?: "")
            put("model", Build.MODEL ?: "")
            put("biometricAvailable", available)
            put("biometricEnabled", enrolled)
            put("hasBiometricKey", enrolled)
            put("supportsStrongKeystore", strongSupported)
            put("biometricMode", biometricMode)
        }
        return info.toString()
    }

    @JavascriptInterface
    fun loadVaultFile(): String {
        synchronized(fileLock) {
            return try {
                if (!vaultFile.exists()) "" else vaultFile.readText(Charsets.UTF_8)
            } catch (_: Exception) {
                ""
            }
        }
    }

    @JavascriptInterface
    fun saveVaultFile(jsonStr: String): Boolean {
        synchronized(fileLock) {
            val tempFile = File(activity.filesDir, "$VAULT_FILE_NAME.${UUID.randomUUID()}.tmp")
            return try {
                FileOutputStream(tempFile).use { fos ->
                    fos.write(jsonStr.toByteArray(Charsets.UTF_8))
                    fos.flush()
                    fos.fd.sync()
                }
                if (!tempFile.renameTo(vaultFile)) {
                    runCatching { tempFile.delete() }
                    false
                } else {
                    true
                }
            } catch (_: Exception) {
                runCatching { tempFile.delete() }
                false
            }
        }
    }

    private fun replaceSessionLocked(session: VaultCrypto.UnlockedSession) {
        sessionKey?.let { Arrays.fill(it, 0.toByte()) }
        sessionSalt?.let { Arrays.fill(it, 0.toByte()) }
        sessionKey = session.key
        sessionSalt = session.salt
        sessionN = session.n
        sessionR = session.r
        sessionP = session.p
    }

    /**
     * 使用主密码解密密文信封并在原生内存中保留派生会话密钥，避免 WebView JS 持有明文主密码
     */
    @JavascriptInterface
    fun unlockVaultSession(envelopeJsonStr: String, password: String): String {
        return try {
            val session = VaultCrypto.decryptVaultSession(envelopeJsonStr, password)
            synchronized(sessionLock) {
                replaceSessionLocked(session)
            }
            JSONObject().apply {
                put("ok", true)
                put("data", session.plainJson)
                put("error", JSONObject.NULL)
            }.toString()
        } catch (e: Exception) {
            JSONObject().apply {
                put("ok", false)
                put("data", JSONObject.NULL)
                put("error", e.message ?: "解密失败")
            }.toString()
        }
    }

    /**
     * 初始化全新密钥库：加密并原子落盘 vault.enc.json，同时在原生内存建立会话密钥
     */
    @JavascriptInterface
    fun setupVaultSession(plainJsonStr: String, password: String): String {
        return try {
            val (envelopeJson, session) = VaultCrypto.createVaultSession(plainJsonStr, password)
            if (!saveVaultFile(envelopeJson)) {
                Arrays.fill(session.key, 0.toByte())
                Arrays.fill(session.salt, 0.toByte())
                return JSONObject().apply {
                    put("ok", false)
                    put("error", "写入密钥库文件失败")
                }.toString()
            }
            synchronized(sessionLock) {
                replaceSessionLocked(session)
            }
            JSONObject().apply {
                put("ok", true)
                put("error", JSONObject.NULL)
            }.toString()
        } catch (e: Exception) {
            JSONObject().apply {
                put("ok", false)
                put("error", e.message ?: "初始化密钥库失败")
            }.toString()
        }
    }

    /**
     * 使用原生内存中的会话密钥加密并原子保存 vault.enc.json，无需 JS 传递明文主密码
     */
    @JavascriptInterface
    fun saveVaultSession(plainJsonStr: String): String {
        return try {
            val envelopeJson = synchronized(sessionLock) {
                val key = sessionKey
                val salt = sessionSalt
                if (key == null || salt == null) {
                    throw IllegalStateException("会话已锁定，请重新解锁")
                }
                VaultCrypto.encryptVaultWithKey(
                    plainJson = plainJsonStr,
                    key = key,
                    salt = salt,
                    n = sessionN,
                    r = sessionR,
                    p = sessionP
                )
            }
            if (!saveVaultFile(envelopeJson)) {
                return JSONObject().apply {
                    put("ok", false)
                    put("error", "保存密钥库文件失败")
                }.toString()
            }
            JSONObject().apply {
                put("ok", true)
                put("error", JSONObject.NULL)
            }.toString()
        } catch (e: Exception) {
            JSONObject().apply {
                put("ok", false)
                put("error", e.message ?: "保存密钥库失败")
            }.toString()
        }
    }

    /**
     * 校验当前磁盘信封的主密码，使用新主密码重新加密并原子落盘，同时轮换并擦除旧会话密钥
     */
    @JavascriptInterface
    fun changePasswordSession(
        currentPassword: String,
        newPassword: String,
        plainJsonStr: String
    ): String {
        return try {
            val diskEnvelope = loadVaultFile()
            if (diskEnvelope.isEmpty()) {
                return JSONObject().apply {
                    put("ok", false)
                    put("error", "未找到本地密钥库文件")
                }.toString()
            }
            val verified = VaultCrypto.decryptVaultSession(diskEnvelope, currentPassword)
            Arrays.fill(verified.key, 0.toByte())
            Arrays.fill(verified.salt, 0.toByte())

            val (newEnvelopeJson, newSession) = VaultCrypto.createVaultSession(plainJsonStr, newPassword)
            if (!saveVaultFile(newEnvelopeJson)) {
                Arrays.fill(newSession.key, 0.toByte())
                Arrays.fill(newSession.salt, 0.toByte())
                return JSONObject().apply {
                    put("ok", false)
                    put("error", "保存新密钥库文件失败")
                }.toString()
            }
            synchronized(sessionLock) {
                replaceSessionLocked(newSession)
            }
            JSONObject().apply {
                put("ok", true)
                put("error", JSONObject.NULL)
            }.toString()
        } catch (e: Exception) {
            JSONObject().apply {
                put("ok", false)
                put("error", e.message ?: "修改主密码失败")
            }.toString()
        }
    }

    /**
     * 锁定会话：清零并释放原生内存中的派生密钥与盐值
     */
    @JavascriptInterface
    fun lockVaultSession(): Boolean {
        synchronized(sessionLock) {
            sessionKey?.let { Arrays.fill(it, 0.toByte()) }
            sessionSalt?.let { Arrays.fill(it, 0.toByte()) }
            sessionKey = null
            sessionSalt = null
            sessionN = VaultCrypto.DEFAULT_SCRYPT_PARAMS.n
            sessionR = VaultCrypto.DEFAULT_SCRYPT_PARAMS.r
            sessionP = VaultCrypto.DEFAULT_SCRYPT_PARAMS.p
        }
        return true
    }

    @JavascriptInterface
    fun encryptVault(plainJsonStr: String, password: String): String {
        return try {
            val envelopeJson = VaultCrypto.encryptVault(plainJsonStr, password)
            JSONObject().apply {
                put("ok", true)
                put("data", envelopeJson)
                put("error", JSONObject.NULL)
            }.toString()
        } catch (e: Exception) {
            JSONObject().apply {
                put("ok", false)
                put("data", JSONObject.NULL)
                put("error", e.message ?: "加密失败")
            }.toString()
        }
    }

    @JavascriptInterface
    fun decryptVault(envelopeJsonStr: String, password: String): String {
        return try {
            val plainJson = VaultCrypto.decryptVault(envelopeJsonStr, password)
            JSONObject().apply {
                put("ok", true)
                put("data", plainJson)
                put("error", JSONObject.NULL)
            }.toString()
        } catch (e: Exception) {
            JSONObject().apply {
                put("ok", false)
                put("data", JSONObject.NULL)
                put("error", e.message ?: "解密失败")
            }.toString()
        }
    }

    @JavascriptInterface
    fun copySensitive(text: String, clearAfterSec: Int): Boolean {
        return try {
            val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = ClipData.newPlainText("API Key Vault", text)

            // Android 13+ 标记剪贴板为敏感内容，防止系统浮窗明文预览密钥
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                clip.description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
            clipboard.setPrimaryClip(clip)

            // 取消上一次清理定时任务，按需排程延迟擦除
            pendingClipboardClear?.let { mainHandler.removeCallbacks(it) }
            pendingClipboardClear = null

            if (clearAfterSec > 0) {
                val clearTask = Runnable {
                    try {
                        val currentClip = clipboard.primaryClip
                        val currentText = if (currentClip != null && currentClip.itemCount > 0) {
                            currentClip.getItemAt(0).coerceToText(activity)?.toString()
                        } else {
                            null
                        }
                        if (currentText == text) {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                                clipboard.clearPrimaryClip()
                            } else {
                                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                            }
                        }
                    } catch (_: Exception) {
                        // 忽略后台剪贴板访问受限异常
                    }
                }
                pendingClipboardClear = clearTask
                mainHandler.postDelayed(clearTask, clearAfterSec * 1000L)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    @JavascriptInterface
    fun httpRequest(reqJsonStr: String): String {
        return executeHttpRequest(reqJsonStr, lanOnly = false)
    }

    /**
     * 局域网同步专用 HTTP 代理：允许透传任意自定义签名头（如 X-Lan-Session / X-Lan-Ts / X-Lan-Nonce / X-Lan-Sig），
     * 并强制目标 URL 仅限私有局域网主机的 http / https 地址
     */
    @JavascriptInterface
    fun lanHttpRequest(reqJsonStr: String): String {
        return executeHttpRequest(reqJsonStr, lanOnly = true)
    }

    private fun executeHttpRequest(reqJsonStr: String, lanOnly: Boolean): String {
        val requestId = UUID.randomUUID().toString()
        ioExecutor.execute {
            val startedAt = System.currentTimeMillis()
            var policyBlocked = false
            val resultJson = try {
                val reqObj = JSONObject(reqJsonStr)
                val url = reqObj.optString("url", "").trim()
                if (url.isEmpty()) {
                    throw IllegalArgumentException("请求 URL 不能为空")
                }

                val allowInsecureHttp = reqObj.optBoolean("allowInsecureHttp", false)
                val pinnedCertSha256 = if (reqObj.has("pinnedCertSha256") && !reqObj.isNull("pinnedCertSha256")) {
                    reqObj.optString("pinnedCertSha256", "").trim()
                } else {
                    ""
                }
                val policy = if (lanOnly) {
                    NetworkPolicy.checkLanUrlPolicy(url)
                } else {
                    NetworkPolicy.checkUrlPolicy(url, allowInsecurePublicHttp = allowInsecureHttp)
                }
                if (!policy.allowed) {
                    policyBlocked = true
                    throw IllegalArgumentException(policy.reason ?: NetworkPolicy.BLOCKED_PUBLIC_HTTP_REASON)
                }
                if (pinnedCertSha256.isNotEmpty() && !LanCertPinning.isEligibleLanHttpsUrl(url)) {
                    policyBlocked = true
                    throw IllegalArgumentException("安全策略拦截：仅允许对私有局域网 HTTPS 主机启用证书指纹固定")
                }

                val method = reqObj.optString("method", "GET").trim().uppercase()
                val headersObj = reqObj.optJSONObject("headers")
                val hasBody = reqObj.has("body") && !reqObj.isNull("body")
                val bodyStr = if (hasBody) reqObj.optString("body", "") else null
                val customTimeoutMs = reqObj.optLong("timeoutMs", 0L)

                val requestBuilder = Request.Builder().url(url)
                var contentTypeHeader: String? = null

                if (headersObj != null) {
                    val keys = headersObj.keys()
                    while (keys.hasNext()) {
                        val headerName = keys.next().trim()
                        if (headerName.isEmpty()) continue
                        val headerValue = headersObj.optString(headerName, "")
                        if (headerName.equals("Content-Type", ignoreCase = true)) {
                            contentTypeHeader = headerValue
                        }
                        requestBuilder.addHeader(headerName, headerValue)
                    }
                }

                val requiresBody = method == "POST" || method == "PUT" || method == "PATCH"
                val requestBody = when {
                    bodyStr != null -> {
                        val mediaType = (contentTypeHeader ?: "application/json; charset=utf-8").toMediaTypeOrNull()
                        bodyStr.toRequestBody(mediaType)
                    }
                    requiresBody -> {
                        "".toRequestBody((contentTypeHeader ?: "application/json; charset=utf-8").toMediaTypeOrNull())
                    }
                    else -> null
                }

                if (method == "GET" || method == "HEAD") {
                    requestBuilder.method(method, null)
                } else {
                    requestBuilder.method(method, requestBody)
                }

                val requirePrivateLanDns = lanOnly || (policy.isCleartext && !allowInsecureHttp)
                val safeDns = NetworkPolicy.createSafeDns(requirePrivateLan = requirePrivateLanDns)
                val configuredClient = httpClient.newBuilder()
                    .dns(safeDns)
                    .apply {
                        if (customTimeoutMs in 1000L..300000L) {
                            connectTimeout(minOf(customTimeoutMs, CONNECT_TIMEOUT_SEC * 1000L), TimeUnit.MILLISECONDS)
                            readTimeout(customTimeoutMs, TimeUnit.MILLISECONDS)
                            writeTimeout(maxOf(WRITE_TIMEOUT_SEC * 1000L, minOf(customTimeoutMs, 60000L)), TimeUnit.MILLISECONDS)
                        }
                    }
                    .build()
                val activeClient = if (pinnedCertSha256.isNotEmpty()) {
                    LanCertPinning.buildPinnedLanClient(configuredClient, url, pinnedCertSha256)
                } else {
                    configuredClient
                }

                activeClient.newCall(requestBuilder.build()).execute().use { response ->
                    val respHeaders = JSONObject()
                    for (i in 0 until response.headers.size) {
                        respHeaders.put(response.headers.name(i).lowercase(), response.headers.value(i))
                    }
                    val respBody = readBoundedResponseBody(response.body, MAX_HTTP_RESPONSE_BYTES)
                    val durationMs = System.currentTimeMillis() - startedAt

                    JSONObject().apply {
                        put("ok", response.isSuccessful)
                        put("status", response.code)
                        put("statusText", response.message)
                        put("headers", respHeaders)
                        put("body", respBody)
                        put("durationMs", durationMs)
                        put("error", JSONObject.NULL)
                    }
                }
            } catch (e: Exception) {
                val durationMs = System.currentTimeMillis() - startedAt
                JSONObject().apply {
                    put("ok", false)
                    put("status", 0)
                    put("statusText", "")
                    put("headers", JSONObject())
                    put("body", "")
                    put("durationMs", durationMs)
                    put("policyBlocked", policyBlocked)
                    put("error", e.message ?: "网络请求失败")
                }
            }

            dispatchJsCallback(
                functionName = "window.__onNativeHttpResult",
                arg1 = requestId,
                arg2 = resultJson.toString()
            )
        }
        return requestId
    }

    /**
     * 有界读取 HTTP 响应体，防止恶意或超大响应触发 OOM（上限 10 MiB）
     */
    private fun readBoundedResponseBody(body: ResponseBody?, maxBytes: Int): String {
        if (body == null) return ""
        val declaredLen = body.contentLength()
        if (declaredLen > maxBytes) {
            throw IllegalStateException("响应体超过最大限制（10 MiB）")
        }
        val charset = body.contentType()?.charset(Charsets.UTF_8) ?: Charsets.UTF_8
        body.byteStream().use { input ->
            val out = ByteArrayOutputStream()
            val chunk = ByteArray(8192)
            var total = 0
            while (true) {
                val read = input.read(chunk)
                if (read == -1) break
                total += read
                if (total > maxBytes) {
                    throw IllegalStateException("响应体超过最大限制（10 MiB）")
                }
                out.write(chunk, 0, read)
            }
            return String(out.toByteArray(), charset)
        }
    }

    @JavascriptInterface
    fun startQrScan() {
        mainHandler.post {
            activity.launchQrScanner { ok, content, error ->
                val payload = JSONObject().apply {
                    put("ok", ok)
                    put("data", content ?: JSONObject.NULL)
                    put("error", error ?: JSONObject.NULL)
                }.toString()
                dispatchJsCallback("window.__onNativeQrResult", payload)
            }
        }
    }

    @JavascriptInterface
    fun enableBiometric(masterPassword: String): String {
        return enableBiometric(masterPassword, false)
    }

    @JavascriptInterface
    fun enableBiometric(masterPassword: String, allowFallback: Boolean): String {
        if (masterPassword.isEmpty()) {
            return JSONObject().apply {
                put("ok", false)
                put("action", "enable")
                put("data", JSONObject.NULL)
                put("error", "主密码不能为空")
            }.toString()
        }
        // 在写入硬件 Keystore 前先校验主密码与当前本地加密库一致，避免误封装错误密码
        val diskEnvelope = loadVaultFile()
        if (diskEnvelope.isNotEmpty()) {
            try {
                val verified = VaultCrypto.decryptVaultSession(diskEnvelope, masterPassword)
                Arrays.fill(verified.key, 0.toByte())
                Arrays.fill(verified.salt, 0.toByte())
            } catch (_: Exception) {
                return JSONObject().apply {
                    put("ok", false)
                    put("action", "enable")
                    put("data", JSONObject.NULL)
                    put("error", "当前主密码错误，请重新输入")
                }.toString()
            }
        }
        if (!biometricAuth.canAuthenticate()) {
            return JSONObject().apply {
                put("ok", false)
                put("action", "enable")
                put("biometricMode", BIOMETRIC_MODE_NONE)
                put("supportsStrongKeystore", false)
                put("data", JSONObject.NULL)
                put("error", "当前设备未启用或不支持生物识别")
            }.toString()
        }

        val strongSupported = supportsStrongBiometric()
        if (!strongSupported && !allowFallback) {
            return JSONObject().apply {
                put("ok", false)
                put("action", "enable")
                put("requiresFallbackConfirm", true)
                put("biometricMode", BIOMETRIC_MODE_FALLBACK)
                put("supportsStrongKeystore", false)
                put("message", "当前设备不支持硬件强生物识别 Keystore 绑定，启用后将降级为应用级生物识别门控（app_fallback），请确认是否继续。")
                put("error", "当前设备不支持硬件强生物识别 Keystore 绑定，需确认后方可降级启用")
            }.toString()
        }

        mainHandler.post {
            activity.suppressNextAutoLock()
            biometricAuth.enableBiometric(masterPassword) { ok, error ->
                activity.clearAutoLockSuppression()
                if (ok) {
                    val authRequired = readBiometricWrapAuthRequired() ?: strongSupported
                    if (!authRequired && !allowFallback) {
                        // 设备虽宣称支持强生物识别，但硬件 Keystore 绑定在初始化时发生降级；未获用户确认前撤销落盘
                        biometricAuth.clearBiometric()
                        val fallbackPayload = JSONObject().apply {
                            put("ok", false)
                            put("action", "enable")
                            put("requiresFallbackConfirm", true)
                            put("biometricMode", BIOMETRIC_MODE_FALLBACK)
                            put("supportsStrongKeystore", false)
                            put("message", "当前设备硬件 Keystore 强认证绑定失败，若继续启用将降级为应用级生物识别门控（app_fallback），请确认是否继续。")
                            put("error", "硬件强生物识别 Keystore 绑定失败，需确认后方可降级启用")
                        }.toString()
                        dispatchJsCallback("window.__onNativeBiometricResult", fallbackPayload)
                        return@enableBiometric
                    }
                    val actualMode = if (authRequired) BIOMETRIC_MODE_STRONG else BIOMETRIC_MODE_FALLBACK
                    val payload = JSONObject().apply {
                        put("ok", true)
                        put("action", "enable")
                        put("biometricMode", actualMode)
                        put("supportsStrongKeystore", strongSupported)
                        put("data", JSONObject.NULL)
                        put("error", JSONObject.NULL)
                    }.toString()
                    dispatchJsCallback("window.__onNativeBiometricResult", payload)
                } else {
                    val payload = JSONObject().apply {
                        put("ok", false)
                        put("action", "enable")
                        put("biometricMode", resolveBiometricMode(true, biometricAuth.isBiometricEnrolled(), strongSupported))
                        put("supportsStrongKeystore", strongSupported)
                        put("data", JSONObject.NULL)
                        put("error", error ?: JSONObject.NULL)
                    }.toString()
                    dispatchJsCallback("window.__onNativeBiometricResult", payload)
                }
            }
        }
        return ""
    }

    private fun supportsStrongBiometric(): Boolean {
        return try {
            val manager = BiometricManager.from(activity)
            manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
        } catch (_: Exception) {
            false
        }
    }

    private fun readBiometricWrapAuthRequired(): Boolean? {
        val wrapFile = File(activity.filesDir, BIOMETRIC_WRAP_FILE_NAME)
        if (!wrapFile.exists() || wrapFile.length() <= 0L) return null
        return try {
            val json = JSONObject(wrapFile.readText(Charsets.UTF_8))
            if (json.has("authRequired")) json.optBoolean("authRequired", true) else null
        } catch (_: Exception) {
            null
        }
    }

    private fun resolveBiometricMode(
        available: Boolean,
        enrolled: Boolean,
        strongSupported: Boolean
    ): String {
        if (enrolled) {
            val authRequired = readBiometricWrapAuthRequired()
            return when (authRequired) {
                true -> BIOMETRIC_MODE_STRONG
                false -> BIOMETRIC_MODE_FALLBACK
                null -> if (strongSupported) BIOMETRIC_MODE_STRONG else BIOMETRIC_MODE_FALLBACK
            }
        }
        if (!available) return BIOMETRIC_MODE_NONE
        return if (strongSupported) BIOMETRIC_MODE_STRONG else BIOMETRIC_MODE_FALLBACK
    }

    @JavascriptInterface
    fun unlockWithBiometric() {
        mainHandler.post {
            activity.suppressNextAutoLock()
            biometricAuth.unlockWithBiometric { ok, password, error ->
                activity.clearAutoLockSuppression()
                val payload = JSONObject().apply {
                    put("ok", ok)
                    put("action", "unlock")
                    put("data", password ?: JSONObject.NULL)
                    put("error", error ?: JSONObject.NULL)
                }.toString()
                dispatchJsCallback("window.__onNativeBiometricResult", payload)
            }
        }
    }

    @JavascriptInterface
    fun clearBiometric(): Boolean {
        return biometricAuth.clearBiometric()
    }

    /**
     * 使用系统外部浏览器打开中转站官网或控制台地址（仅允许 http/https 协议）
     */
    @JavascriptInterface
    fun openExternalUrl(url: String): Boolean {
        val clean = url.trim()
        if (!clean.startsWith("https://", ignoreCase = true) && !clean.startsWith("http://", ignoreCase = true)) {
            return false
        }
        return try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(clean)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            mainHandler.post {
                runCatching { activity.startActivity(intent) }
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    @JavascriptInterface
    fun setStatusBarTheme(bgHex: String, isLight: Boolean) {
        mainHandler.post {
            try {
                val parsedColor = Color.parseColor(bgHex)
                val window = activity.window
                window.statusBarColor = parsedColor
                window.navigationBarColor = parsedColor
                val controller = WindowInsetsControllerCompat(window, window.decorView)
                controller.isAppearanceLightStatusBars = isLight
                controller.isAppearanceLightNavigationBars = isLight
            } catch (_: Exception) {
                // 忽略非法颜色值
            }
        }
    }

    @JavascriptInterface
    fun exportFile(filename: String, contentStr: String) {
        mainHandler.post {
            val safeName = filename.ifBlank { "api-key-vault-backup.json" }
            activity.launchExportFile(safeName, contentStr) { ok, error ->
                val payload = JSONObject().apply {
                    put("ok", ok)
                    put("filename", safeName)
                    put("error", error ?: JSONObject.NULL)
                }.toString()
                dispatchJsCallback("window.__onNativeFileExport", payload)
            }
        }
    }

    @JavascriptInterface
    fun importFile() {
        mainHandler.post {
            activity.launchImportFile { ok, filename, content, error ->
                val payload = JSONObject().apply {
                    put("ok", ok)
                    put("filename", filename ?: JSONObject.NULL)
                    put("data", content ?: JSONObject.NULL)
                    put("error", error ?: JSONObject.NULL)
                }.toString()
                dispatchJsCallback("window.__onNativeFileImport", payload)
            }
        }
    }

    /**
     * 将局域网接收的附件直接保存到系统 Download/APIKEYVAULT 目录（Android 10+ 零权限 MediaStore 写入）
     */
    @JavascriptInterface
    fun saveToDownloads(filename: String, mimeType: String, base64Data: String): String {
        return try {
            val cleanName = filename
                .replace(Regex("[\\\\/:*?\"<>|\\r\\n]"), "_")
                .trim()
                .ifBlank { "attachment_${System.currentTimeMillis()}.bin" }
            val lowerName = cleanName.lowercase()
            if (BLOCKED_DOWNLOAD_EXTENSIONS.any { lowerName.endsWith(it) }) {
                throw IllegalArgumentException("安全策略拦截：禁止保存可执行文件类型")
            }
            val safeMime = mimeType.trim().ifBlank { "application/octet-stream" }
            val pureB64 = base64Data.substringAfter("base64,", base64Data).trim()
            val maxEncodedLen = ((MAX_DOWNLOAD_BYTES / 3) + 2) * 4 + 1024
            if (pureB64.length > maxEncodedLen) {
                throw IllegalArgumentException("附件大小超过最大限制（10 MiB）")
            }
            val bytes = Base64.decode(pureB64, Base64.DEFAULT)
            if (bytes.size > MAX_DOWNLOAD_BYTES) {
                throw IllegalArgumentException("附件大小超过最大限制（10 MiB）")
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val resolver = activity.contentResolver
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, cleanName)
                    put(MediaStore.Downloads.MIME_TYPE, safeMime)
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/APIKEYVAULT")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw IllegalStateException("无法在 Download/APIKEYVAULT 创建文件")
                try {
                    resolver.openOutputStream(uri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                    } ?: throw IllegalStateException("无法打开下载目录输出流")
                    values.clear()
                    values.put(MediaStore.Downloads.IS_PENDING, 0)
                    resolver.update(uri, values, null, null)
                } catch (e: Exception) {
                    runCatching { resolver.delete(uri, null, null) }
                    throw e
                }
                JSONObject().apply {
                    put("ok", true)
                    put("savedPath", "Download/APIKEYVAULT/$cleanName")
                    put("size", bytes.size)
                }.toString()
            } else {
                @Suppress("DEPRECATION")
                val pubDir = File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    "APIKEYVAULT"
                )
                val targetDir = if ((pubDir.exists() || pubDir.mkdirs()) && pubDir.canWrite()) {
                    pubDir
                } else {
                    File(activity.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "APIKEYVAULT").apply {
                        mkdirs()
                    }
                }
                val targetFile = File(targetDir, cleanName)
                FileOutputStream(targetFile).use { fos ->
                    fos.write(bytes)
                    fos.flush()
                }
                JSONObject().apply {
                    put("ok", true)
                    put("savedPath", "Download/APIKEYVAULT/$cleanName")
                    put("size", bytes.size)
                }.toString()
            }
        } catch (e: Exception) {
            JSONObject().apply {
                put("ok", false)
                put("error", e.message ?: "保存文件失败")
            }.toString()
        }
    }

    /**
     * 安全在主线程向 WebView 分发单参数回调（使用 JSONObject.quote 防注入）
     */
    private fun dispatchJsCallback(functionName: String, arg1: String) {
        if (isDestroyed) return
        val quoted1 = JSONObject.quote(arg1)
        val script = "if (typeof $functionName === 'function') { $functionName($quoted1); }"
        mainHandler.post {
            if (!isDestroyed) {
                webView.evaluateJavascript(script, null)
            }
        }
    }

    /**
     * 安全在主线程向 WebView 分发双参数回调（用于 httpRequest）
     */
    private fun dispatchJsCallback(functionName: String, arg1: String, arg2: String) {
        if (isDestroyed) return
        val quoted1 = JSONObject.quote(arg1)
        val quoted2 = JSONObject.quote(arg2)
        val script = "if (typeof $functionName === 'function') { $functionName($quoted1, $quoted2); }"
        mainHandler.post {
            if (!isDestroyed) {
                webView.evaluateJavascript(script, null)
            }
        }
    }

    /**
     * 释放后台线程池、擦除原生会话密钥与剪贴板定时清理回调
     */
    fun destroy() {
        isDestroyed = true
        lockVaultSession()
        pendingClipboardClear?.let { mainHandler.removeCallbacks(it) }
        pendingClipboardClear = null
        ioExecutor.shutdownNow()
    }
}

/**
 * 私有局域网 HTTPS 证书 SHA-256 指纹固定工具
 * 仅允许用于私有局域网 https:// 主机，公网 HTTPS 始终强制使用系统受信任证书存储
 */
object LanCertPinning {

    private const val SHA256_BYTES = 32
    private const val SHA256_HEX_LEN = 64

    /**
     * 解析并校验 SHA-256 证书指纹字符串（支持冒号分隔或纯十六进制，大小写不敏感）
     * @return 32 字节原始 SHA-256 摘要
     */
    fun parseSha256Fingerprint(rawFingerprint: String): ByteArray {
        val hex = rawFingerprint
            .trim()
            .replace(":", "")
            .replace(" ", "")
        if (hex.length != SHA256_HEX_LEN) {
            throw IllegalArgumentException("无效的 SHA-256 证书指纹长度：需为 64 位十六进制字符")
        }
        val bytes = ByteArray(SHA256_BYTES)
        for (i in 0 until SHA256_BYTES) {
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) {
                throw IllegalArgumentException("无效的 SHA-256 证书指纹：包含非十六进制字符")
            }
            bytes[i] = ((hi shl 4) or lo).toByte()
        }
        return bytes
    }

    /**
     * 计算 X.509 证书 DER 编码字节的 SHA-256 摘要（32 字节）
     */
    fun computeCertSha256(cert: X509Certificate): ByteArray {
        return MessageDigest.getInstance("SHA-256").digest(cert.encoded)
    }

    /**
     * 将 32 字节 SHA-256 摘要格式化为大写冒号分隔字符串（如 AA:BB:...）
     */
    fun formatSha256ColonHex(digest: ByteArray): String {
        val hexChars = "0123456789ABCDEF"
        val sb = StringBuilder(digest.size * 3)
        for (i in digest.indices) {
            if (i > 0) sb.append(':')
            val v = digest[i].toInt() and 0xFF
            sb.append(hexChars[v ushr 4])
            sb.append(hexChars[v and 0x0F])
        }
        return sb.toString()
    }

    /**
     * 校验目标 URL 是否允许启用局域网证书指纹固定：
     * 仅允许 https:// 协议且主机严格属于私有局域网（与 OkHttp 使用同一 URL 解析器）
     */
    fun isEligibleLanHttpsUrl(url: String): Boolean {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return false
        val httpUrl = trimmed.toHttpUrlOrNull() ?: return false
        if (!httpUrl.scheme.equals("https", ignoreCase = true)) return false
        val host = httpUrl.host.trim()
        if (host.isEmpty()) return false
        return NetworkPolicy.isPrivateLanHost(host)
    }

    /**
     * 使用恒定时间比对（MessageDigest.isEqual）校验叶子证书指纹是否与预期一致
     */
    fun matchesCertificate(cert: X509Certificate, pinnedCertSha256: String): Boolean {
        val expectedDigest = parseSha256Fingerprint(pinnedCertSha256)
        val actualDigest = computeCertSha256(cert)
        return MessageDigest.isEqual(actualDigest, expectedDigest)
    }

    /**
     * 校验服务端证书链首张叶子证书指纹，不匹配或证书链为空时抛出 SSLPeerUnverifiedException
     */
    @Throws(SSLPeerUnverifiedException::class)
    fun verifyCertificateChain(chain: Array<out X509Certificate>?, pinnedCertSha256: String) {
        val expectedDigest = parseSha256Fingerprint(pinnedCertSha256)
        if (chain.isNullOrEmpty()) {
            throw SSLPeerUnverifiedException("服务端未提供有效 X.509 证书链")
        }
        val actualDigest = try {
            computeCertSha256(chain[0])
        } catch (e: Exception) {
            throw SSLPeerUnverifiedException("无法计算服务端证书 SHA-256 指纹：${e.message}")
        }
        if (!MessageDigest.isEqual(actualDigest, expectedDigest)) {
            throw SSLPeerUnverifiedException("局域网 HTTPS 证书 SHA-256 指纹不匹配")
        }
    }

    /**
     * 创建仅信任指定 SHA-256 指纹叶子证书的 X509TrustManager
     */
    fun createTrustManager(pinnedCertSha256: String): X509TrustManager {
        val expectedDigest = parseSha256Fingerprint(pinnedCertSha256)
        return object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                throw CertificateException("局域网证书固定模式不支持客户端证书认证")
            }

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) {
                    throw CertificateException(
                        "服务端未提供有效 X.509 证书链",
                        SSLPeerUnverifiedException("服务端未提供有效 X.509 证书链")
                    )
                }
                val actualDigest = computeCertSha256(chain[0])
                if (!MessageDigest.isEqual(actualDigest, expectedDigest)) {
                    throw CertificateException(
                        "局域网 HTTPS 证书 SHA-256 指纹不匹配",
                        SSLPeerUnverifiedException("局域网 HTTPS 证书 SHA-256 指纹不匹配")
                    )
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
    }

    /**
     * 创建与指纹固定配套的 HostnameVerifier：
     * 再次确认目标主机属于私有局域网，并用恒定时间比对 TLS 会话对端叶子证书指纹
     */
    fun createHostnameVerifier(pinnedCertSha256: String): HostnameVerifier {
        val expectedDigest = parseSha256Fingerprint(pinnedCertSha256)
        return HostnameVerifier { hostname, session ->
            if (!NetworkPolicy.isPrivateLanHost(hostname ?: "")) {
                return@HostnameVerifier false
            }
            val peerCerts = try {
                session?.peerCertificates
            } catch (_: SSLPeerUnverifiedException) {
                null
            }
            val leaf = peerCerts?.firstOrNull() as? X509Certificate ?: return@HostnameVerifier false
            val actualDigest = try {
                computeCertSha256(leaf)
            } catch (_: Exception) {
                return@HostnameVerifier false
            }
            MessageDigest.isEqual(actualDigest, expectedDigest)
        }
    }

    /**
     * 为私有局域网 HTTPS 请求构建短生命周期指纹固定 OkHttpClient
     * 严禁对公网主机或非 https:// 地址启用自定义 TrustManager；同时关闭重定向防止跳向公网
     */
    fun buildPinnedLanClient(
        baseClient: OkHttpClient,
        url: String,
        pinnedCertSha256: String
    ): OkHttpClient {
        if (!isEligibleLanHttpsUrl(url)) {
            throw IllegalArgumentException("安全策略拦截：仅允许对私有局域网 HTTPS 主机启用证书指纹固定")
        }
        val trustManager = createTrustManager(pinnedCertSha256)
        val hostnameVerifier = createHostnameVerifier(pinnedCertSha256)
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(trustManager), null)
        }
        return baseClient.newBuilder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .hostnameVerifier(hostnameVerifier)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }
}
