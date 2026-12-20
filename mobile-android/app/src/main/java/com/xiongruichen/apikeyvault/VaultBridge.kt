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
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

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
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor: ExecutorService = Executors.newCachedThreadPool()
    private val fileLock = Any()

    // 共享 OkHttp 客户端，绕过 WebView CORS 与混合内容限制以支持局域网同步与多模型探活
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(CONNECT_TIMEOUT_SEC, TimeUnit.SECONDS)
        .readTimeout(READ_TIMEOUT_SEC, TimeUnit.SECONDS)
        .writeTimeout(WRITE_TIMEOUT_SEC, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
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
            return try {
                val tempFile = File(activity.filesDir, "$VAULT_FILE_NAME.tmp")
                FileOutputStream(tempFile).use { fos ->
                    fos.write(jsonStr.toByteArray(Charsets.UTF_8))
                    fos.flush()
                    fos.fd.sync()
                }
                if (vaultFile.exists()) {
                    vaultFile.delete()
                }
                if (!tempFile.renameTo(vaultFile)) {
                    tempFile.copyTo(vaultFile, overwrite = true)
                    tempFile.delete()
                }
                true
            } catch (_: Exception) {
                false
            }
        }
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

    @JavascriptInterface
    fun nativeHttpRequest(reqJsonStr: String): String {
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
                val policy = if (lanOnly) {
                    NetworkPolicy.checkLanUrlPolicy(url)
                } else {
                    NetworkPolicy.checkUrlPolicy(url, allowInsecurePublicHttp = allowInsecureHttp)
                }
                if (!policy.allowed) {
                    policyBlocked = true
                    throw IllegalArgumentException(policy.reason ?: NetworkPolicy.BLOCKED_PUBLIC_HTTP_REASON)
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

                val activeClient = if (customTimeoutMs in 1000L..300000L) {
                    httpClient.newBuilder()
                        .connectTimeout(minOf(customTimeoutMs, CONNECT_TIMEOUT_SEC * 1000L), TimeUnit.MILLISECONDS)
                        .readTimeout(customTimeoutMs, TimeUnit.MILLISECONDS)
                        .writeTimeout(maxOf(WRITE_TIMEOUT_SEC * 1000L, minOf(customTimeoutMs, 60000L)), TimeUnit.MILLISECONDS)
                        .build()
                } else {
                    httpClient
                }

                activeClient.newCall(requestBuilder.build()).execute().use { response ->
                    val respHeaders = JSONObject()
                    for (i in 0 until response.headers.size) {
                        respHeaders.put(response.headers.name(i).lowercase(), response.headers.value(i))
                    }
                    val respBody = response.body?.string() ?: ""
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
            biometricAuth.enableBiometric(masterPassword) { ok, error ->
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
            biometricAuth.unlockWithBiometric { ok, password, error ->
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
            val safeMime = mimeType.trim().ifBlank { "application/octet-stream" }
            val pureB64 = base64Data.substringAfter("base64,", base64Data)
            val bytes = Base64.decode(pureB64, Base64.DEFAULT)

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
     * 释放后台线程池与剪贴板定时清理回调
     */
    fun destroy() {
        isDestroyed = true
        pendingClipboardClear?.let { mainHandler.removeCallbacks(it) }
        pendingClipboardClear = null
        ioExecutor.shutdownNow()
    }
}
