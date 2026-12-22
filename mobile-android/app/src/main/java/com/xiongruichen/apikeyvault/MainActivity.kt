package com.xiongruichen.apikeyvault

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.OpenableColumns
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.webkit.WebViewAssetLoader
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * 应用主容器 Activity
 * 通过 WebViewAssetLoader 在安全上下文 https://appassets.androidplatform.net/assets/www/index.html
 * 加载移动端 Web UI，并挂载 VaultNative 原生桥接、ZXing 扫码与 SAF 文件导入导出
 */
class MainActivity : AppCompatActivity() {

    companion object {
        private const val ENTRY_URL = "https://appassets.androidplatform.net/assets/www/index.html"
        private const val ASSET_HOST = "appassets.androidplatform.net"
        private const val MAX_IMPORT_BYTES = 10 * 1024 * 1024
    }

    private lateinit var webView: WebView
    private lateinit var biometricAuth: BiometricVaultAuth
    private lateinit var vaultBridge: VaultBridge
    private val mainHandler = Handler(Looper.getMainLooper())
    private val autoLockGuard = AutoLockGuard(nowProvider = { SystemClock.elapsedRealtime() })
    private var pendingDeferredLock: Runnable? = null

    // 待回调的异步原生请求状态
    private var qrResultCallback: ((ok: Boolean, content: String?, error: String?) -> Unit)? = null
    private var pendingExportContent: String? = null
    private var exportResultCallback: ((ok: Boolean, error: String?) -> Unit)? = null
    private var importResultCallback: ((ok: Boolean, filename: String?, content: String?, error: String?) -> Unit)? = null

    // ZXing 竖屏二维码扫描启动器
    private val qrScanLauncher = registerForActivityResult(ScanContract()) { result ->
        clearAutoLockSuppression()
        val callback = qrResultCallback
        qrResultCallback = null
        if (callback == null) return@registerForActivityResult

        val contents = result.contents
        if (contents.isNullOrEmpty()) {
            callback(false, null, "已取消扫码")
        } else {
            callback(true, contents, null)
        }
    }

    // Android SAF 创建文档（导出加密备份或配置）
    private val exportFileLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri: Uri? ->
        clearAutoLockSuppression()
        val content = pendingExportContent
        val callback = exportResultCallback
        pendingExportContent = null
        exportResultCallback = null

        if (uri == null || content == null) {
            callback?.invoke(false, "已取消导出")
            return@registerForActivityResult
        }

        try {
            contentResolver.openOutputStream(uri)?.use { os ->
                os.write(content.toByteArray(Charsets.UTF_8))
                os.flush()
            } ?: throw IllegalStateException("无法写入目标文件")
            callback?.invoke(true, null)
        } catch (e: Exception) {
            callback?.invoke(false, "导出失败：${e.message ?: "未知错误"}")
        }
    }

    // Android SAF 打开文档（导入加密备份或配置）
    private val importFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        clearAutoLockSuppression()
        val callback = importResultCallback
        importResultCallback = null
        if (callback == null) return@registerForActivityResult

        if (uri == null) {
            callback(false, null, null, "已取消导入")
            return@registerForActivityResult
        }

        try {
            val filename = resolveDisplayName(uri)
            val content = contentResolver.openInputStream(uri)?.use { input ->
                val out = ByteArrayOutputStream()
                val chunk = ByteArray(8192)
                var total = 0
                while (true) {
                    val read = input.read(chunk)
                    if (read == -1) break
                    total += read
                    if (total > MAX_IMPORT_BYTES) {
                        throw IllegalStateException("导入文件超过最大限制（10 MiB）")
                    }
                    out.write(chunk, 0, read)
                }
                String(out.toByteArray(), Charsets.UTF_8)
            } ?: throw IllegalStateException("无法读取所选文件")
            callback(true, filename, content, null)
        } catch (e: Exception) {
            callback(false, null, null, "导入失败：${e.message ?: "未知错误"}")
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // 默认开启防截屏与多任务预览保护，防止 API Key 明文外泄
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        // 初始化曜石深黑系统栏，避免启动瞬间白屏闪烁
        val obsidianColor = ContextCompat.getColor(this, R.color.vault_obsidian)
        window.statusBarColor = obsidianColor
        window.navigationBarColor = obsidianColor
        WindowInsetsControllerCompat(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        biometricAuth = BiometricVaultAuth(this)

        // 构建 WebViewAssetLoader，将 assets/ 映射为可信 HTTPS 源
        val assetLoader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        webView = WebView(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(obsidianColor)
            overScrollMode = WebView.OVER_SCROLL_NEVER
        }

        vaultBridge = VaultBridge(this, webView, biometricAuth)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            databaseEnabled = true
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            mediaPlaybackRequiresUserGesture = true
            setSupportZoom(false)
            builtInZoomControls = false
            displayZoomControls = false
        }

        webView.addJavascriptInterface(vaultBridge, VaultBridge.JS_INTERFACE_NAME)
        webView.webChromeClient = WebChromeClient()
        webView.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest
            ): WebResourceResponse {
                val host = request.url.host
                if (!host.equals(ASSET_HOST, ignoreCase = true)) {
                    return WebResourceResponse(
                        "text/plain",
                        "utf-8",
                        403,
                        "Forbidden",
                        emptyMap(),
                        ByteArrayInputStream(ByteArray(0))
                    )
                }
                return assetLoader.shouldInterceptRequest(request.url)
                    ?: WebResourceResponse(
                        "text/plain",
                        "utf-8",
                        404,
                        "Not Found",
                        emptyMap(),
                        ByteArrayInputStream(ByteArray(0))
                    )
            }

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {
                val uri = request.url
                // 仅允许应用内静态资源域在 WebView 内加载，外链交由系统浏览器打开
                if (uri.host.equals(ASSET_HOST, ignoreCase = true)) {
                    return false
                }
                if (uri.scheme == "http" || uri.scheme == "https") {
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, uri))
                    } catch (_: Exception) {
                        // 无可用外部浏览器时忽略
                    }
                    return true
                }
                return true
            }
        }

        setContentView(webView)
        setupBackNavigation()

        if (BuildConfig.DEBUG) {
            WebView.setWebContentsDebuggingEnabled(true)
        }

        webView.loadUrl(ENTRY_URL)
    }

    /**
     * 统一拦截系统返回键：优先回退 WebView 历史记录，否则退出应用
     */
    private fun setupBackNavigation() {
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (this@MainActivity::webView.isInitialized && webView.canGoBack()) {
                    webView.goBack()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })
    }

    /**
     * 为应用内合法拉起的子 Activity（扫码 / SAF）或生物识别弹窗登记有限时长单次免锁豁免
     */
    internal fun suppressNextAutoLock(windowMs: Long = AutoLockGuard.DEFAULT_SUPPRESS_WINDOW_MS) {
        autoLockGuard.suppressNextAutoLock(windowMs)
    }

    /**
     * 及时清除尚未消费的免锁豁免标记，避免后续正常切后台跳过自动锁库
     */
    internal fun clearAutoLockSuppression() {
        autoLockGuard.clearSuppression()
    }

    /**
     * 启动 ZXing 竖屏二维码扫描
     */
    fun launchQrScanner(onResult: (ok: Boolean, content: String?, error: String?) -> Unit) {
        qrResultCallback = onResult
        val options = ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt(getString(R.string.qr_scan_prompt))
            setCameraId(0)
            setBeepEnabled(false)
            setBarcodeImageEnabled(false)
            setOrientationLocked(true)
        }
        try {
            suppressNextAutoLock()
            qrScanLauncher.launch(options)
        } catch (e: Exception) {
            clearAutoLockSuppression()
            qrResultCallback = null
            onResult(false, null, "无法启动相机扫码：${e.message ?: "未知错误"}")
        }
    }

    /**
     * 启动 SAF 导出文件选择器
     */
    fun launchExportFile(
        filename: String,
        content: String,
        onResult: (ok: Boolean, error: String?) -> Unit
    ) {
        pendingExportContent = content
        exportResultCallback = onResult
        try {
            suppressNextAutoLock()
            exportFileLauncher.launch(filename)
        } catch (e: Exception) {
            clearAutoLockSuppression()
            pendingExportContent = null
            exportResultCallback = null
            onResult(false, "无法打开导出选择器：${e.message ?: "未知错误"}")
        }
    }

    /**
     * 启动 SAF 导入文件选择器
     */
    fun launchImportFile(
        onResult: (ok: Boolean, filename: String?, content: String?, error: String?) -> Unit
    ) {
        importResultCallback = onResult
        try {
            suppressNextAutoLock()
            importFileLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
        } catch (e: Exception) {
            clearAutoLockSuppression()
            importResultCallback = null
            onResult(false, null, null, "无法打开文件选择器：${e.message ?: "未知错误"}")
        }
    }

    private fun resolveDisplayName(uri: Uri): String? {
        return try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        } catch (_: Exception) {
            uri.lastPathSegment
        }
    }

    private fun cancelPendingDeferredLock() {
        pendingDeferredLock?.let { mainHandler.removeCallbacks(it) }
        pendingDeferredLock = null
    }

    private fun performBackgroundLock() {
        if (this::vaultBridge.isInitialized) {
            vaultBridge.lockVaultSession()
        }
        if (this::webView.isInitialized) {
            webView.evaluateJavascript(
                "if (typeof window.__onAppBackground === 'function') { window.__onAppBackground(); }",
                null
            )
        }
    }

    override fun onStart() {
        super.onStart()
        cancelPendingDeferredLock()
        if (autoLockGuard.onForeground()) {
            performBackgroundLock()
        }
    }

    override fun onStop() {
        cancelPendingDeferredLock()
        val decision = autoLockGuard.onBackground()
        if (decision.shouldLockNow) {
            performBackgroundLock()
        } else if (decision.deferLockDelayMs > 0L) {
            val task = Runnable {
                pendingDeferredLock = null
                if (autoLockGuard.onDeferredLockTimerFired()) {
                    performBackgroundLock()
                }
            }
            pendingDeferredLock = task
            mainHandler.postDelayed(task, decision.deferLockDelayMs)
        }
        super.onStop()
    }

    override fun onDestroy() {
        cancelPendingDeferredLock()
        autoLockGuard.reset()
        if (this::vaultBridge.isInitialized) {
            vaultBridge.destroy()
        }
        if (this::webView.isInitialized) {
            webView.removeJavascriptInterface(VaultBridge.JS_INTERFACE_NAME)
            (webView.parent as? ViewGroup)?.removeView(webView)
            webView.destroy()
        }
        super.onDestroy()
    }
}
