/*
 * Copyright 2026 Hana-ame
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.hippo.ehviewer.client.ech

import android.util.Log
import com.hippo.ehviewer.BuildConfig
import com.hippo.ehviewer.EhApplication
import com.hippo.ehviewer.client.EhUrl
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.security.KeyStore
import java.security.Security
import java.security.cert.X509Certificate
import java.time.Duration
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.coroutines.executeAsync
import org.conscrypt.Conscrypt
import org.conscrypt.DomainEncryptionMode
import org.conscrypt.NetworkSecurityPolicy
import org.conscrypt.metrics.CertificateTransparencyVerificationReason

/**
 * Dedicated Conscrypt 2.7.0 ECH OkHttpClient for official `e-hentai.org` endpoints
 * (popular / toplist) that do not exist on the reverse-proxied ex domain.
 *
 * Fallback chain:
 *  1. Primary ECH: DoH A-record + cached/live DoH ECHConfigList.
 *  2. Fallback ECH: on ECH_REJECTED / TLS failure, adopt server retry configs (if present)
 *     or force-refresh ECHConfigList and retry against curated Cloudflare Anycast IPs.
 *  3. Proxy/Normal fallback: if ECH still fails (e.g. user is behind VPN/HTTP/SOCKS proxy),
 *     fall back to a clean no-cookie client using EhProxySelector.
 */
internal object EchHttpClient {
    private const val TAG = "EchHttpClient"

    private fun isEchTargetHost(hostname: String?): Boolean = hostname.equals(EhUrl.DOMAIN_E_OFFICIAL, true)

    @Volatile
    private var providerInstalled = false

    private fun ensureConscryptProvider() {
        if (providerInstalled) return
        synchronized(this) {
            if (providerInstalled) return
            if (Security.getProvider("Conscrypt") == null) {
                Security.insertProviderAt(Conscrypt.newProvider(), 1)
            }
            providerInstalled = true
        }
    }

    private fun systemTrustManager(): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    /**
     * Conscrypt 2.7.0 reads `getNetworkSecurityPolicy()` via reflection on the TrustManager.
     * Keep this method in proguard-rules.pro!
     */
    private class EchPolicyTrustManager(
        private val delegate: X509TrustManager,
    ) : X509TrustManager {
        private val policy = object : NetworkSecurityPolicy {
            override fun getDomainEncryptionMode(hostname: String): DomainEncryptionMode = if (isEchTargetHost(hostname)) DomainEncryptionMode.REQUIRED else DomainEncryptionMode.DISABLED

            override fun isCertificateTransparencyVerificationRequired(hostname: String): Boolean = false

            override fun getCertificateTransparencyVerificationReason(
                hostname: String,
            ): CertificateTransparencyVerificationReason = CertificateTransparencyVerificationReason.UNKNOWN
        }

        @Suppress("unused")
        fun getNetworkSecurityPolicy(): NetworkSecurityPolicy = policy

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = delegate.checkClientTrusted(chain, authType)

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = delegate.checkServerTrusted(chain, authType)

        override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
    }

    private class EchSocketFactory(
        private val delegate: SSLSocketFactory,
        private val echConfigProvider: (host: String) -> ByteArray?,
    ) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket = delegate.createSocket(s, host, port, autoClose).applyEch(host)

        override fun createSocket(host: String, port: Int): Socket = delegate.createSocket(host, port).applyEch(host)

        override fun createSocket(
            host: String,
            port: Int,
            localHost: InetAddress,
            localPort: Int,
        ): Socket = delegate.createSocket(host, port, localHost, localPort).applyEch(host)

        override fun createSocket(host: InetAddress, port: Int): Socket = delegate.createSocket(host, port)

        override fun createSocket(
            address: InetAddress,
            port: Int,
            localAddress: InetAddress,
            localPort: Int,
        ): Socket = delegate.createSocket(address, port, localAddress, localPort)

        private fun Socket.applyEch(host: String): Socket {
            if (this is SSLSocket && isEchTargetHost(host)) {
                val config = echConfigProvider(host)
                    ?: throw IOException("No ECHConfigList available for $host")
                Conscrypt.setEchConfigList(this, config)
            }
            return this
        }
    }

    private val primaryEchClient: OkHttpClient by lazy {
        buildEchClient(useFallbackIps = false, forceRefreshEch = false)
    }

    private val fallbackEchClient: OkHttpClient by lazy {
        buildEchClient(useFallbackIps = true, forceRefreshEch = false)
    }

    // Plain fallback client honoring EhProxySelector (for VPN / HTTP / SOCKS users) without proxy cookies.
    private val plainFallbackClient: OkHttpClient by lazy {
        EhApplication.nonCacheOkHttpClient.newBuilder()
            .cookieJar(CookieJar.NO_COOKIES)
            .connectTimeout(Duration.ofSeconds(10))
            .readTimeout(Duration.ofSeconds(15))
            .build()
    }

    private fun buildEchClient(
        useFallbackIps: Boolean,
        forceRefreshEch: Boolean,
    ): OkHttpClient {
        ensureConscryptProvider()
        val tm = EchPolicyTrustManager(systemTrustManager())
        val ctx = SSLContext.getInstance("TLSv1.3", "Conscrypt")
        ctx.init(null, arrayOf(tm), null)
        val socketFactory = EchSocketFactory(ctx.socketFactory) { host ->
            EchDoh.getEchConfig(host, forceRefresh = forceRefreshEch)
        }
        return OkHttpClient.Builder()
            .sslSocketFactory(socketFactory, tm)
            .dns(
                object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> = if (isEchTargetHost(hostname)) {
                        EchDoh.fetchA(hostname, useFallbackOnly = useFallbackIps)
                    } else {
                        Dns.SYSTEM.lookup(hostname)
                    }
                },
            )
            .cookieJar(CookieJar.NO_COOKIES)
            .connectTimeout(Duration.ofSeconds(12))
            .readTimeout(Duration.ofSeconds(20))
            .retryOnConnectionFailure(true)
            .build()
    }

    suspend fun <R> executeWithEchFallback(
        request: Request,
        block: (Response) -> R,
    ): R {
        // Attempt 1: Primary ECH (DoH A + cached/live ECHConfigList)
        val firstErr = try {
            return primaryEchClient.newCall(request).executeAsync().use(block)
        } catch (e: Throwable) {
            logDebug("Primary ECH failed for ${request.url}: ${e.message}")
            e
        }

        // Extract retry configs from Conscrypt EchRejectedException if available
        val retryConfigs = extractRetryConfigs(firstErr)
        if (retryConfigs != null && retryConfigs.isNotEmpty()) {
            logDebug("Adopted ECH retry configs (${retryConfigs.size} bytes), retrying")
            EchDoh.updateEchConfig(retryConfigs)
        } else {
            EchDoh.invalidateEchCache()
        }

        // Attempt 2: Fallback ECH (refreshed/retry ECH config + curated Cloudflare Anycast IPs)
        val secondErr = try {
            return fallbackEchClient.newCall(request).executeAsync().use(block)
        } catch (e: Throwable) {
            logDebug("Fallback ECH failed for ${request.url}: ${e.message}")
            e
        }

        // Attempt 3: Plain/Proxy fallback (helps if user has a working VPN or HTTP/SOCKS proxy)
        return try {
            plainFallbackClient.newCall(request).executeAsync().use(block)
        } catch (_: Throwable) {
            throw secondErr
        }
    }

    private fun extractRetryConfigs(throwable: Throwable): ByteArray? {
        var cur: Throwable? = throwable
        while (cur != null) {
            if (cur.javaClass.name == "org.conscrypt.EchRejectedException") {
                for (methodName in listOf("getRetryConfigs", "getEchRetryConfigList", "getRetryConfigList")) {
                    val result = runCatching {
                        cur.javaClass.getMethod(methodName).invoke(cur) as? ByteArray
                    }.getOrNull()
                    if (result != null && result.isNotEmpty()) {
                        return result
                    }
                }
            }
            cur = cur.cause
        }
        return null
    }

    private fun logDebug(msg: String) {
        if (BuildConfig.DEBUG) {
            Log.d(TAG, msg)
        }
    }
}
