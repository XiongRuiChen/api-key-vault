package com.xiongruichen.apikeyvault

import okhttp3.OkHttpClient
import org.bouncycastle.crypto.generators.SCrypt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.lang.reflect.Proxy
import java.security.cert.Certificate
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession

/**
 * 密码学标准测试向量（RFC 7914 Section 12 scrypt）与私有局域网 HTTPS 证书指纹固定单元测试
 */
class Spake2VectorTest {

    companion object {
        // 测试用自签名 EC X.509 证书 1（CN=192.168.1.10）及其 DER SHA-256 指纹
        private const val CERT1_DER_BASE64 =
            "MIIBRjCB7KADAgECAgkA1qXnmL/DgcYwCgYIKoZIzj0EAwMwFzEVMBMGA1UEAxMMMTkyLjE2OC4xLjEw" +
                "MB4XDTI2MTIyMDAzMjgyNFoXDTM2MTIxNzAzMjgyNFowFzEVMBMGA1UEAxMMMTkyLjE2OC4xLjEw" +
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExUDlI8QSKWBgSgO2u18jECl6yKh11FIriRfz33di" +
                "M/tjwQt9IsCx4Bfv/7vF4ekIBQdSWlpa4wqJsECRED837KMhMB8wHQYDVR0OBBYEFDldeAlxDArj" +
                "dz5c7AGFYAOIrLwkMAoGCCqGSM49BAMDA0kAMEYCIQDX8Ye/lb+Ob7AbvQKucpYkvgkuw7aJ0lHk" +
                "szzb+hOykAIhAIw4KkDBHoTeq/G7jXsMKpmjVmqB8PkHpJob5Lyc/P3V"
        private const val CERT1_SHA256_COLON =
            "CF:64:17:A0:85:AF:74:4E:6C:56:D1:DA:E9:8C:53:0E:66:93:B6:89:2A:23:E9:06:CA:07:E4:CB:4A:10:95:50"

        // 测试用自签名 EC X.509 证书 2（CN=192.168.1.20）及其 DER SHA-256 指纹
        private const val CERT2_DER_BASE64 =
            "MIIBRDCB7KADAgECAgkAym1lvdMiuBUwCgYIKoZIzj0EAwMwFzEVMBMGA1UEAxMMMTkyLjE2OC4xLjIw" +
                "MB4XDTI2MTIyMDAzMjgyNVoXDTM2MTIxNzAzMjgyNVowFzEVMBMGA1UEAxMMMTkyLjE2OC4xLjIw" +
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEyKbOln5RWjenhSdOOrWayymyPIQCUigRk1e5+BF/" +
                "bX6aCn+bV0zjECC3VOX8xBhgRMFbUudZueRv6scTBP6jlaMhMB8wHQYDVR0OBBYEFJSIHnXwmS0l" +
                "fw/IKHuptT6hQO0gMAoGCCqGSM49BAMDA0cAMEQCIA3i2MBBmkVTT+MFTak78jyiR+N3/pU2x0NF" +
                "gSSkWY2IAiAah6JUbPrtVX9XUt7QjmD6fBvHUISOYiQGFlpLNU17Gw=="
        private const val CERT2_SHA256_COLON =
            "0E:5F:25:7C:A2:24:DF:F3:CA:EE:3B:22:20:4A:6F:4D:C5:70:60:57:7E:FE:97:C2:EB:57:2F:AB:D8:22:6A:B6"
    }

    private fun toLowerHex(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(hexChars[v ushr 4])
            sb.append(hexChars[v and 0x0F])
        }
        return sb.toString()
    }

    private fun parseCertFromBase64(b64: String): X509Certificate {
        val der = Base64.getDecoder().decode(b64)
        val factory = CertificateFactory.getInstance("X.509")
        return factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    private fun mockSslSession(certs: Array<Certificate>): SSLSession {
        return Proxy.newProxyInstance(
            SSLSession::class.java.classLoader,
            arrayOf(SSLSession::class.java)
        ) { _, method, _ ->
            when (method.name) {
                "getPeerCertificates" -> certs
                "isValid" -> true
                else -> throw UnsupportedOperationException("Unexpected SSLSession method: ${method.name}")
            }
        } as SSLSession
    }

    @Test
    fun scryptMatchesRfc7914Section12Vector1() {
        // RFC 7914 Section 12 Vector 1: P="", S="", N=16, r=1, p=1, dkLen=64
        val derived = SCrypt.generate(
            "".toByteArray(Charsets.UTF_8),
            "".toByteArray(Charsets.UTF_8),
            16,
            1,
            1,
            64
        )
        assertEquals(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442" +
                "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
            toLowerHex(derived)
        )
    }

    @Test
    fun scryptMatchesRfc7914Section12Vector2() {
        // RFC 7914 Section 12 Vector 2: P="password", S="NaCl", N=1024, r=8, p=16, dkLen=64
        val derived = SCrypt.generate(
            "password".toByteArray(Charsets.UTF_8),
            "NaCl".toByteArray(Charsets.UTF_8),
            1024,
            8,
            16,
            64
        )
        assertEquals(
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162" +
                "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
            toLowerHex(derived)
        )
    }

    @Test
    fun scryptMatchesRfc7914Section12Vector3() {
        // RFC 7914 Section 12 Vector 3: P="pleaseletmein", S="SodiumChloride", N=16384, r=8, p=1, dkLen=64
        val derived = SCrypt.generate(
            "pleaseletmein".toByteArray(Charsets.UTF_8),
            "SodiumChloride".toByteArray(Charsets.UTF_8),
            16384,
            8,
            1,
            64
        )
        assertEquals(
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2" +
                "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
            toLowerHex(derived)
        )
    }

    @Test
    fun lanCertPinningAcceptsMatchingFingerprintFormats() {
        val cert1 = parseCertFromBase64(CERT1_DER_BASE64)
        val cert2 = parseCertFromBase64(CERT2_DER_BASE64)

        assertEquals(CERT1_SHA256_COLON, LanCertPinning.formatSha256ColonHex(LanCertPinning.computeCertSha256(cert1)))
        assertEquals(CERT2_SHA256_COLON, LanCertPinning.formatSha256ColonHex(LanCertPinning.computeCertSha256(cert2)))

        val plainUpper = CERT1_SHA256_COLON.replace(":", "")
        val plainLower = plainUpper.lowercase()

        assertTrue(LanCertPinning.matchesCertificate(cert1, CERT1_SHA256_COLON))
        assertTrue(LanCertPinning.matchesCertificate(cert1, plainUpper))
        assertTrue(LanCertPinning.matchesCertificate(cert1, plainLower))

        // 证书链校验与 TrustManager / HostnameVerifier 均放行匹配证书
        LanCertPinning.verifyCertificateChain(arrayOf(cert1), CERT1_SHA256_COLON)
        LanCertPinning.createTrustManager(plainUpper).checkServerTrusted(arrayOf(cert1), "ECDHE_ECDSA")

        val verifier = LanCertPinning.createHostnameVerifier(CERT1_SHA256_COLON)
        assertTrue(verifier.verify("192.168.1.10", mockSslSession(arrayOf(cert1))))
        assertTrue(verifier.verify("localhost", mockSslSession(arrayOf(cert1))))
    }

    @Test
    fun lanCertPinningRejectsMismatchedCertificateAndPublicHostname() {
        val cert1 = parseCertFromBase64(CERT1_DER_BASE64)
        val cert2 = parseCertFromBase64(CERT2_DER_BASE64)

        assertFalse(LanCertPinning.matchesCertificate(cert2, CERT1_SHA256_COLON))

        // verifyCertificateChain 对不匹配证书与空证书链均抛出 SSLPeerUnverifiedException
        try {
            LanCertPinning.verifyCertificateChain(arrayOf(cert2), CERT1_SHA256_COLON)
            fail("Expected SSLPeerUnverifiedException for mismatched certificate")
        } catch (_: SSLPeerUnverifiedException) {
            // 预期拦截
        }

        try {
            LanCertPinning.verifyCertificateChain(emptyArray(), CERT1_SHA256_COLON)
            fail("Expected SSLPeerUnverifiedException for empty certificate chain")
        } catch (_: SSLPeerUnverifiedException) {
            // 预期拦截
        }

        // TrustManager 拒绝不匹配证书并在 cause 中携带 SSLPeerUnverifiedException
        val trustManager = LanCertPinning.createTrustManager(CERT1_SHA256_COLON)
        try {
            trustManager.checkServerTrusted(arrayOf(cert2), "ECDHE_ECDSA")
            fail("Expected CertificateException for mismatched certificate")
        } catch (e: CertificateException) {
            assertTrue(e.cause is SSLPeerUnverifiedException)
        }

        // HostnameVerifier 拒绝不匹配证书，并拒绝任何非私有局域网公网主机名
        val verifier = LanCertPinning.createHostnameVerifier(CERT1_SHA256_COLON)
        assertFalse(verifier.verify("192.168.1.10", mockSslSession(arrayOf(cert2))))
        assertFalse(verifier.verify("api.openai.com", mockSslSession(arrayOf(cert1))))
        assertFalse(verifier.verify("8.8.8.8", mockSslSession(arrayOf(cert1))))
    }

    @Test
    fun lanCertPinningOnlyPermitsPrivateLanHttpsAndRejectsPublicHosts() {
        val eligibleUrls = listOf(
            "https://192.168.1.10:39123/lan/status",
            "https://10.0.0.5:8443/lan/pull",
            "https://172.16.0.2:8443/lan/push",
            "https://127.0.0.1:8443/lan/status",
            "https://localhost:8443/lan/status",
            "https://[::1]:8443/lan/status"
        )
        for (url in eligibleUrls) {
            assertTrue("Expected eligible LAN HTTPS URL: $url", LanCertPinning.isEligibleLanHttpsUrl(url))
        }

        val rejectedUrls = listOf(
            "https://api.openai.com/v1/models",
            "https://8.8.8.8/resolve",
            "https://172.32.0.1/lan/status",
            "https://192.168.1.10@evil.com/lan/status",
            "https://evil.com\\@192.168.1.10/lan/status",
            "http://192.168.1.10:39123/lan/status",
            "http://localhost:39123/lan/status",
            "file:///etc/passwd",
            ""
        )
        for (url in rejectedUrls) {
            assertFalse("Expected rejected pinning URL: $url", LanCertPinning.isEligibleLanHttpsUrl(url))
        }

        val baseClient = OkHttpClient()
        val pinnedClient = LanCertPinning.buildPinnedLanClient(
            baseClient,
            "https://192.168.1.10:39123/lan/status",
            CERT1_SHA256_COLON
        )
        assertFalse(pinnedClient.followRedirects)
        assertFalse(pinnedClient.followSslRedirects)

        // 公网 HTTPS 或明文 HTTP 构建指纹固定客户端时必须直接抛出 IllegalArgumentException
        for (url in listOf(
            "https://api.openai.com/v1/models",
            "https://8.8.8.8/resolve",
            "http://192.168.1.10:39123/lan/status"
        )) {
            try {
                LanCertPinning.buildPinnedLanClient(baseClient, url, CERT1_SHA256_COLON)
                fail("Expected IllegalArgumentException for disallowed pinning target: $url")
            } catch (_: IllegalArgumentException) {
                // 预期拦截
            }
        }

        // 非法指纹格式必须拒绝
        for (badPin in listOf("", "ABCD", "ZZ:ZZ", "G".repeat(64))) {
            try {
                LanCertPinning.parseSha256Fingerprint(badPin)
                fail("Expected IllegalArgumentException for malformed fingerprint: $badPin")
            } catch (_: IllegalArgumentException) {
                // 预期拦截
            }
        }
    }
}
