package com.xiongruichen.apikeyvault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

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
}
