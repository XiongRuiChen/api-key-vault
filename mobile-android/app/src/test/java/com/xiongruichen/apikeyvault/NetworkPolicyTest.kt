package com.xiongruichen.apikeyvault

import okhttp3.Dns
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.InetAddress
import java.net.UnknownHostException

class NetworkPolicyTest {

    @Test
    fun privateLanHostsAreAllowedOverHttp() {
        val lanHosts = listOf(
            "192.168.1.175",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "127.0.0.1",
            "localhost",
            "[::1]"
        )

        for (host in lanHosts) {
            assertTrue("Expected private LAN host: $host", NetworkPolicy.isPrivateLanHost(host))
            val result = NetworkPolicy.checkUrlPolicy("http://$host:39123/lan/status", allowInsecurePublicHttp = false)
            assertTrue("Expected HTTP allowed for LAN host: $host", result.allowed)
            assertTrue("Expected isCleartext=true for HTTP LAN host: $host", result.isCleartext)
            assertTrue("Expected isLan=true for LAN host: $host", result.isLan)
            assertNull("Expected null reason for allowed LAN host: $host", result.reason)
        }
    }

    @Test
    fun publicHostsBlockedOnHttpByDefaultAndAllowedWhenConfirmed() {
        val publicHosts = listOf(
            "172.32.0.1",
            "172.15.255.255",
            "8.8.8.8",
            "api.example.com"
        )

        for (host in publicHosts) {
            assertFalse("Expected non-private host: $host", NetworkPolicy.isPrivateLanHost(host))

            val blocked = NetworkPolicy.checkUrlPolicy("http://$host/v1/models", allowInsecurePublicHttp = false)
            assertFalse("Expected public HTTP blocked by default: $host", blocked.allowed)
            assertTrue(blocked.isCleartext)
            assertFalse(blocked.isLan)
            assertEquals(NetworkPolicy.BLOCKED_PUBLIC_HTTP_REASON, blocked.reason)

            val allowed = NetworkPolicy.checkUrlPolicy("http://$host/v1/models", allowInsecurePublicHttp = true)
            assertTrue("Expected public HTTP allowed with explicit opt-in: $host", allowed.allowed)
            assertTrue(allowed.isCleartext)
            assertFalse(allowed.isLan)
            assertNull(allowed.reason)
        }
    }

    @Test
    fun httpsUrlsAreAlwaysAllowed() {
        val urls = listOf(
            "https://api.openai.com/v1/models",
            "https://8.8.8.8/resolve",
            "https://192.168.1.175:8443/lan/sync",
            "https://localhost:8443/health"
        )

        for (url in urls) {
            val result = NetworkPolicy.checkUrlPolicy(url, allowInsecurePublicHttp = false)
            assertTrue("Expected HTTPS allowed: $url", result.allowed)
            assertFalse("Expected isCleartext=false for HTTPS: $url", result.isCleartext)
            assertNull(result.reason)
        }
    }

    @Test
    fun invalidSchemesAndMalformedUrlsAreRejected() {
        val invalidUrls = listOf(
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://192.168.1.175/vault.json",
            "data:text/plain;base64,SGVsbG8=",
            "",
            "   ",
            "http:///missing-host"
        )

        for (url in invalidUrls) {
            val result = NetworkPolicy.checkUrlPolicy(url, allowInsecurePublicHttp = true)
            assertFalse("Expected invalid URL rejected: $url", result.allowed)
        }
    }

    @Test
    fun lanUrlPolicyOnlyPermitsPrivateLanHosts() {
        val lanHttp = NetworkPolicy.checkLanUrlPolicy("http://192.168.1.175:39123/lan/pull")
        assertTrue(lanHttp.allowed)
        assertTrue(lanHttp.isLan)
        assertTrue(lanHttp.isCleartext)

        val lanHttps = NetworkPolicy.checkLanUrlPolicy("https://10.0.0.5:8443/lan/pull")
        assertTrue(lanHttps.allowed)
        assertTrue(lanHttps.isLan)
        assertFalse(lanHttps.isCleartext)

        val publicHttps = NetworkPolicy.checkLanUrlPolicy("https://api.example.com/lan/pull")
        assertFalse(publicHttps.allowed)
        assertFalse(publicHttps.isLan)

        val publicHttp = NetworkPolicy.checkLanUrlPolicy("http://8.8.8.8/lan/pull")
        assertFalse(publicHttp.allowed)
        assertFalse(publicHttp.isLan)
    }

    @Test
    fun okHttpUrlParserEdgeCasesPreventHostConfusion() {
        // 带凭据 @ 的 URL：真正主机是 evil.com 而非前面的 192.168.1.1，必须识别为公网并拦截
        val userInfoPublicHttp = NetworkPolicy.checkUrlPolicy(
            "http://192.168.1.1@evil.com/v1/models",
            allowInsecurePublicHttp = false
        )
        assertFalse(userInfoPublicHttp.allowed)
        assertFalse(userInfoPublicHttp.isLan)
        assertEquals("evil.com", NetworkPolicy.parseHost("http://192.168.1.1@evil.com/v1/models"))

        val userInfoLanCheck = NetworkPolicy.checkLanUrlPolicy("https://127.0.0.1@api.example.com/lan/pull")
        assertFalse(userInfoLanCheck.allowed)
        assertFalse(userInfoLanCheck.isLan)

        // 反斜杠混淆 URL：OkHttp 将 \ 视作路径分隔符，真正主机是 evil.com
        val backslashConfusion = NetworkPolicy.checkUrlPolicy(
            "http://evil.com\\@192.168.1.1/lan/status",
            allowInsecurePublicHttp = false
        )
        assertFalse(backslashConfusion.allowed)
        assertFalse(backslashConfusion.isLan)
        assertEquals("evil.com", NetworkPolicy.parseHost("http://evil.com\\@192.168.1.1/lan/status"))

        // 非标准十进制整数 IPv4 形式不被视作可信私网主机，按默认拒绝处理（fail-closed）
        val decimalLoopback = NetworkPolicy.checkUrlPolicy("http://2130706433/lan/status")
        assertEquals("2130706433", NetworkPolicy.parseHost("http://2130706433/lan/status"))
        assertFalse(decimalLoopback.allowed)
        assertFalse(decimalLoopback.isLan)

        // IPv6 回环与非法 URL 的 parseHost 边界
        assertEquals("::1", NetworkPolicy.parseHost("https://[::1]:8443/health"))
        assertNull(NetworkPolicy.parseHost("javascript:alert(1)"))
        assertNull(NetworkPolicy.parseHost(""))
    }

    private fun fixedDns(vararg ips: String): Dns {
        return object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                return ips.map { InetAddress.getByName(it) }
            }
        }
    }

    @Test
    fun safeDnsBlocksMetadataAndRebindingAddressesAtSocketLookupTime() {
        val blockedMetadataHosts = listOf(
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1"
        )

        for (ip in blockedMetadataHosts) {
            val fakeDelegate = fixedDns(ip)
            val publicSafeDns = NetworkPolicy.createSafeDns(requirePrivateLan = false, delegate = fakeDelegate)
            try {
                publicSafeDns.lookup("rebind.example.com")
                fail("Expected safeDns to block metadata/reserved IP: $ip")
            } catch (_: UnknownHostException) {
                // 预期拦截
            }
        }

        // LAN 模式 DNS：域名解析到公网 IP 时必须拒绝，防止局域网接口 DNS 重绑定外泄
        val lanSafeDns = NetworkPolicy.createSafeDns(
            requirePrivateLan = true,
            delegate = fixedDns("93.184.216.34")
        )
        try {
            lanSafeDns.lookup("lan-rebind.local")
            fail("Expected LAN safeDns to reject public IP resolution")
        } catch (_: UnknownHostException) {
            // 预期拦截
        }

        // LAN 模式解析到合法 RFC 1918 私网地址时应放行并返回精确 InetAddress
        val lanAllowed = NetworkPolicy.createSafeDns(
            requirePrivateLan = true,
            delegate = fixedDns("192.168.1.175")
        ).lookup("desktop.local")
        assertEquals(1, lanAllowed.size)
        assertEquals("192.168.1.175", lanAllowed[0].hostAddress)

        // 公网模式解析到公网地址应正常放行
        val publicAllowed = NetworkPolicy.createSafeDns(
            requirePrivateLan = false,
            delegate = fixedDns("93.184.216.34")
        ).lookup("api.example.com")
        assertEquals(1, publicAllowed.size)
        assertEquals("93.184.216.34", publicAllowed[0].hostAddress)
    }
}
