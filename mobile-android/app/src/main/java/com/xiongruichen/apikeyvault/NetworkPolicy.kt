package com.xiongruichen.apikeyvault

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * 原生网络请求明文传输与局域网目标安全策略
 * 负责校验 URL 协议与目标主机，默认拦截所有非局域网明文 HTTP 请求
 */
object NetworkPolicy {

    const val BLOCKED_PUBLIC_HTTP_REASON =
        "非局域网明文 HTTP 连接已被安全策略拦截，请改用 HTTPS 或显式确认允许明文传输"

    data class PolicyResult(
        val allowed: Boolean,
        val isCleartext: Boolean,
        val isLan: Boolean,
        val reason: String? = null
    )

    /**
     * 使用 OkHttp 同一 URL 解析器提取规范化主机名，避免策略校验与实际发包出现解析差异
     */
    fun parseHost(url: String): String? {
        val trimmed = url.trim()
        if (trimmed.isEmpty() || Regex("^https?:///", RegexOption.IGNORE_CASE).containsMatchIn(trimmed)) return null
        return trimmed.toHttpUrlOrNull()?.host?.trim()?.takeIf { it.isNotEmpty() }
    }

    /**
     * 判断主机名或 IP 是否属于本地回环或 RFC 1918 私有局域网地址：
     * - localhost
     * - 127.0.0.0/8
     * - 10.0.0.0/8
     * - 172.16.0.0/12 (172.16.0.0 - 172.31.255.255)
     * - 192.168.0.0/16
     * - [::1] / ::1
     */
    fun isPrivateLanHost(host: String): Boolean {
        val normalized = host.trim().lowercase().removeSuffix(".")
        if (normalized.isEmpty()) return false

        if (normalized == "localhost" || normalized == "[::1]" || normalized == "::1") {
            return true
        }

        val parts = normalized.split(".")
        if (parts.size != 4) return false

        val octets = IntArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) {
                return false
            }
            val value = part.toIntOrNull() ?: return false
            if (value !in 0..255) return false
            octets[i] = value
        }

        val a = octets[0]
        val b = octets[1]

        return when {
            a == 127 -> true                 // 127.0.0.0/8
            a == 10 -> true                  // 10.0.0.0/8
            a == 172 && b in 16..31 -> true  // 172.16.0.0/12
            a == 192 && b == 168 -> true     // 192.168.0.0/16
            else -> false
        }
    }

    /**
     * 校验目标 URL 是否符合安全策略：
     * - 使用 OkHttp toHttpUrlOrNull() 解析，确保策略校验与实际请求目标完全一致
     * - 仅允许 http / https 协议，拒绝 file / javascript / data 等非法协议
     * - 所有 https:// 请求均放行
     * - 私有局域网上的 http:// 请求放行（isCleartext = true, isLan = true）
     * - 公网 http:// 请求默认拦截，仅当 allowInsecurePublicHttp == true 时放行
     */
    fun checkUrlPolicy(
        url: String,
        allowInsecurePublicHttp: Boolean = false
    ): PolicyResult {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) {
            return PolicyResult(
                allowed = false,
                isCleartext = false,
                isLan = false,
                reason = "请求 URL 不能为空"
            )
        }
        // 拒绝形如 http:///missing-host 的空主机三斜杠畸形 URL（防止 WHATWG 解析器把首段路径误当主机名）
        if (Regex("^https?:///", RegexOption.IGNORE_CASE).containsMatchIn(trimmed)) {
            return PolicyResult(
                allowed = false,
                isCleartext = trimmed.lowercase().startsWith("http://"),
                isLan = false,
                reason = "请求 URL 缺少有效主机名"
            )
        }

        val httpUrl = trimmed.toHttpUrlOrNull()
            ?: return PolicyResult(
                allowed = false,
                isCleartext = false,
                isLan = false,
                reason = "无效的请求 URL 格式或不支持的协议（仅允许 HTTP/HTTPS）"
            )

        val scheme = httpUrl.scheme.lowercase()
        if (scheme != "http" && scheme != "https") {
            return PolicyResult(
                allowed = false,
                isCleartext = false,
                isLan = false,
                reason = "仅允许 HTTP/HTTPS 协议，已拦截不支持的协议：$scheme"
            )
        }

        val host = httpUrl.host.trim()
        if (host.isEmpty()) {
            return PolicyResult(
                allowed = false,
                isCleartext = scheme == "http",
                isLan = false,
                reason = "请求 URL 缺少有效主机名"
            )
        }

        val isLan = isPrivateLanHost(host)
        if (scheme == "https") {
            return PolicyResult(
                allowed = true,
                isCleartext = false,
                isLan = isLan,
                reason = null
            )
        }

        if (isLan) {
            return PolicyResult(
                allowed = true,
                isCleartext = true,
                isLan = true,
                reason = null
            )
        }

        if (allowInsecurePublicHttp) {
            return PolicyResult(
                allowed = true,
                isCleartext = true,
                isLan = false,
                reason = null
            )
        }

        return PolicyResult(
            allowed = false,
            isCleartext = true,
            isLan = false,
            reason = BLOCKED_PUBLIC_HTTP_REASON
        )
    }

    /**
     * 专用于局域网同步接口的严格校验：仅允许私有局域网主机的 http / https 请求
     */
    fun checkLanUrlPolicy(url: String): PolicyResult {
        val base = checkUrlPolicy(url, allowInsecurePublicHttp = false)
        if (!base.allowed) {
            return base
        }
        if (!base.isLan) {
            return PolicyResult(
                allowed = false,
                isCleartext = base.isCleartext,
                isLan = false,
                reason = "局域网同步接口仅允许访问私有局域网主机"
            )
        }
        return base
    }
}
