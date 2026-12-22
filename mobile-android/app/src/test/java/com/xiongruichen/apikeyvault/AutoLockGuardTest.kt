package com.xiongruichen.apikeyvault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoLockGuardTest {

    @Test
    fun backgroundWithoutSuppressionLocksImmediately() {
        var now = 10_000L
        val guard = AutoLockGuard(nowProvider = { now })

        val decision = guard.onBackground()
        assertTrue(decision.shouldLockNow)
        assertEquals(0L, decision.deferLockDelayMs)
    }

    @Test
    fun suppressedChildActivitySkipsLockWithinWindowAndConsumesToken() {
        var now = 10_000L
        val guard = AutoLockGuard(nowProvider = { now })

        guard.suppressNextAutoLock(60_000L)
        now += 100L
        val firstStop = guard.onBackground()
        assertFalse(firstStop.shouldLockNow)
        assertEquals(59_900L, firstStop.deferLockDelayMs)

        // 用户在 12 秒后从扫码 / SAF 返回前台，不触发锁库
        now += 12_000L
        assertFalse(guard.onForeground())

        // 豁免令牌已被消费，之后正常切后台必须立即锁库
        now += 500L
        val secondStop = guard.onBackground()
        assertTrue(secondStop.shouldLockNow)
        assertEquals(0L, secondStop.deferLockDelayMs)
    }

    @Test
    fun deferredTimerLocksWhenStayingInExternalActivityPastDeadline() {
        var now = 5_000L
        val guard = AutoLockGuard(nowProvider = { now })

        guard.suppressNextAutoLock(60_000L)
        val decision = guard.onBackground()
        assertFalse(decision.shouldLockNow)
        assertEquals(60_000L, decision.deferLockDelayMs)

        // 尚未到达截止时间不锁
        now += 59_999L
        assertFalse(guard.onDeferredLockTimerFired())

        // 到达截止时间仍在后台 -> 触发锁库
        now += 1L
        assertTrue(guard.onDeferredLockTimerFired())

        // 已触发过锁库后再次检查不会重复触发，回到前台也不再重复补锁
        assertFalse(guard.onDeferredLockTimerFired())
        assertFalse(guard.onForeground())
    }

    @Test
    fun returningAfterDeadlineForcesLockEvenIfTimerWasDelayedBySleep() {
        var now = 1_000L
        val guard = AutoLockGuard(nowProvider = { now })

        guard.suppressNextAutoLock(60_000L)
        assertFalse(guard.onBackground().shouldLockNow)

        // 模拟设备休眠导致 Handler 定时器未及时执行，90 秒后回到前台
        now += 90_000L
        assertTrue(guard.onForeground())

        // 之后再次切后台依然正常立即锁库
        now += 100L
        assertTrue(guard.onBackground().shouldLockNow)
    }

    @Test
    fun clearSuppressionRevokesUnusedTokenImmediately() {
        var now = 2_000L
        val guard = AutoLockGuard(nowProvider = { now })

        // 模拟系统浮层生物识别完成（未触发 onStop）后清除豁免
        guard.suppressNextAutoLock(60_000L)
        guard.clearSuppression()

        now += 500L
        assertTrue(guard.onBackground().shouldLockNow)
    }

    @Test
    fun expiredSuppressionBeforeBackgroundLocksImmediately() {
        var now = 3_000L
        val guard = AutoLockGuard(nowProvider = { now })

        guard.suppressNextAutoLock(60_000L)
        now += 60_001L
        assertTrue(guard.onBackground().shouldLockNow)
    }

    @Test
    fun windowIsClampedToMaxLimit() {
        var now = 10_000L
        val guard = AutoLockGuard(nowProvider = { now })

        guard.suppressNextAutoLock(10 * 60_000L)
        val decision = guard.onBackground()
        assertFalse(decision.shouldLockNow)
        assertEquals(AutoLockGuard.MAX_SUPPRESS_WINDOW_MS, decision.deferLockDelayMs)
    }
}
