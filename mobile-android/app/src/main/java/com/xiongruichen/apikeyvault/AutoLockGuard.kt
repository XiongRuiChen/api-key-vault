package com.xiongruichen.apikeyvault

/**
 * 后台自动锁库豁免状态机
 * 为应用内合法拉起的子 Activity（扫码、SAF 导入/导出）或系统生物识别弹窗提供有限时长的单次免锁窗口，
 * 并在超时后（含设备休眠唤醒）强制回退到自动锁库，防止安全绕过。
 */
internal class AutoLockGuard(
    private val defaultWindowMs: Long = DEFAULT_SUPPRESS_WINDOW_MS,
    private val nowProvider: () -> Long = { System.nanoTime() / 1_000_000L }
) {
    companion object {
        const val DEFAULT_SUPPRESS_WINDOW_MS = 60_000L
        const val MIN_SUPPRESS_WINDOW_MS = 1_000L
        const val MAX_SUPPRESS_WINDOW_MS = 60_000L
    }

    data class BackgroundDecision(
        val shouldLockNow: Boolean,
        val deferLockDelayMs: Long
    )

    private var suppressUntilMs: Long = 0L
    private var deferredLockDeadlineMs: Long = 0L
    private var inBackground: Boolean = false

    /**
     * 登记一次有限时长的后台自动锁库豁免（仅用于合法拉起的子 Activity / 生物识别弹窗）
     */
    fun suppressNextAutoLock(windowMs: Long = defaultWindowMs) {
        val safeWindow = windowMs.coerceIn(MIN_SUPPRESS_WINDOW_MS, MAX_SUPPRESS_WINDOW_MS)
        synchronized(this) {
            suppressUntilMs = nowProvider() + safeWindow
        }
    }

    /**
     * 清除尚未消费的豁免窗口（用于回调返回或启动失败时及时回收权限）
     */
    fun clearSuppression() {
        synchronized(this) {
            suppressUntilMs = 0L
        }
    }

    /**
     * Activity 进入 onStop() 时判定：
     * - 若处于有效豁免窗口内：消费本次豁免并延后至窗口截止时间再锁库
     * - 否则：立即执行锁库
     */
    fun onBackground(): BackgroundDecision {
        synchronized(this) {
            inBackground = true
            val now = nowProvider()
            if (suppressUntilMs > now) {
                val remainingMs = suppressUntilMs - now
                deferredLockDeadlineMs = suppressUntilMs
                suppressUntilMs = 0L
                return BackgroundDecision(shouldLockNow = false, deferLockDelayMs = remainingMs)
            }
            suppressUntilMs = 0L
            deferredLockDeadlineMs = 0L
            return BackgroundDecision(shouldLockNow = true, deferLockDelayMs = 0L)
        }
    }

    /**
     * 延迟锁库定时器到期时校验：仅当仍处于后台且已到达截止时间时返回 true
     */
    fun onDeferredLockTimerFired(): Boolean {
        synchronized(this) {
            if (!inBackground || deferredLockDeadlineMs <= 0L) {
                return false
            }
            val now = nowProvider()
            if (now >= deferredLockDeadlineMs) {
                deferredLockDeadlineMs = 0L
                suppressUntilMs = 0L
                return true
            }
            return false
        }
    }

    /**
     * Activity 回到 onStart() 时调用：
     * 清理豁免与延迟状态；若在后台期间已超出豁免上限（如休眠导致定时器延后），返回 true 以补执行锁库
     */
    fun onForeground(): Boolean {
        synchronized(this) {
            val now = nowProvider()
            val expiredWhileBackground =
                inBackground && deferredLockDeadlineMs > 0L && now >= deferredLockDeadlineMs
            inBackground = false
            suppressUntilMs = 0L
            deferredLockDeadlineMs = 0L
            return expiredWhileBackground
        }
    }

    /**
     * 销毁时重置全部内部状态
     */
    fun reset() {
        synchronized(this) {
            inBackground = false
            suppressUntilMs = 0L
            deferredLockDeadlineMs = 0L
        }
    }
}
