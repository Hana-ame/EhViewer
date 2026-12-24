/*
 * Copyright 2026 EhViewer Contributors
 *
 * This file is part of EhViewer
 *
 * EhViewer is free software: you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * EhViewer is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * EhViewer. If not, see <https://www.gnu.org/licenses/>.
 */
package com.hippo.ehviewer.client.ehgt

import android.os.Build
import android.os.SystemClock
import android.util.Log
import com.hippo.ehviewer.BuildConfig
import com.hippo.ehviewer.EhApplication
import com.hippo.ehviewer.R
import eu.kanade.tachiyomi.network.interceptor.CloudflareInterceptor
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketAddress
import java.nio.channels.SocketChannel
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLongArray
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import okhttp3.Dns
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.tls.HandshakeCertificates

private const val TAG = "EhgtFallback"
internal const val PINNED_IP = "62.112.8.152"
internal const val DECOY_SNI = "apple.com"
internal const val PROXY_HOST = "proxy.moonchan.xyz"
internal const val COOLDOWN_MS = 60_000L
internal const val ATTEMPT_TIMEOUT_SEC = 3L

internal fun isEhgtHost(host: String): Boolean {
    val normalized = host.lowercase().trimEnd('.')
    return normalized == "ehgt.org" || normalized.endsWith(".ehgt.org")
}

private fun isTerminalResponse(response: Response): Boolean = response.isSuccessful || response.code == 304 || response.code == 404

internal object PinnedDns : Dns {
    override fun lookup(hostname: String): List<InetAddress> = if (isEhgtHost(hostname)) listOf(InetAddress.getByName(PINNED_IP)) else Dns.SYSTEM.lookup(hostname)
}

/**
 * Android 10+ 直接返回 Conscrypt Socket（OkHttp 不再重写 SNI，同时保留 HTTP/2 ALPN）。
 * Android 6–9 包一层 DecoySniSocket，阻止 AndroidSocketAdapter 反射调用 setHostname 写回真实域名，
 * 并在 startHandshake 前强制设定诱饵 SNI；证书校验仍由 OkHttp 按原始 URL host (ehgt.org) 执行。
 */
internal class DecoySniSocketFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket = maybeWrap(delegate.createSocket(s, decoy(host), port, autoClose), host)

    override fun createSocket(host: String, port: Int): Socket = maybeWrap(delegate.createSocket(decoy(host), port), host)

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket = maybeWrap(delegate.createSocket(decoy(host), port, localHost, localPort), host)

    override fun createSocket(host: InetAddress, port: Int): Socket = delegate.createSocket(host, port)

    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket = delegate.createSocket(address, port, localAddress, localPort)

    internal fun decoy(host: String): String = if (isEhgtHost(host)) DECOY_SNI else host

    private fun maybeWrap(socket: Socket, originalHost: String): Socket = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q && socket is SSLSocket && isEhgtHost(originalHost)) {
        DecoySniSocket(socket, DECOY_SNI)
    } else {
        socket
    }
}

private class DecoySniSocket(
    private val inner: SSLSocket,
    private val sni: String,
) : SSLSocket() {

    private fun applyDecoySni() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            runCatching {
                inner.sslParameters = inner.sslParameters.apply {
                    serverNames = listOf(SNIHostName(sni))
                }
            }
        }
        runCatching {
            inner.javaClass.getMethod("setHostname", String::class.java).invoke(inner, sni)
        }
    }

    override fun startHandshake() {
        applyDecoySni()
        inner.startHandshake()
    }

    override fun setSSLParameters(params: SSLParameters) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            params.serverNames = listOf(SNIHostName(sni))
        }
        inner.sslParameters = params
    }

    override fun getSSLParameters(): SSLParameters = inner.sslParameters
    override fun getSupportedCipherSuites(): Array<String> = inner.supportedCipherSuites
    override fun getEnabledCipherSuites(): Array<String> = inner.enabledCipherSuites

    override fun setEnabledCipherSuites(suites: Array<out String>) {
        inner.enabledCipherSuites = suites
    }

    override fun getSupportedProtocols(): Array<String> = inner.supportedProtocols
    override fun getEnabledProtocols(): Array<String> = inner.enabledProtocols

    override fun setEnabledProtocols(protocols: Array<out String>) {
        inner.enabledProtocols = protocols
    }

    override fun getSession(): SSLSession = inner.session

    override fun getHandshakeSession(): SSLSession? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) inner.handshakeSession else null

    override fun addHandshakeCompletedListener(l: HandshakeCompletedListener) = inner.addHandshakeCompletedListener(l)

    override fun removeHandshakeCompletedListener(l: HandshakeCompletedListener) = inner.removeHandshakeCompletedListener(l)

    override fun setUseClientMode(mode: Boolean) {
        inner.useClientMode = mode
    }

    override fun getUseClientMode(): Boolean = inner.useClientMode

    override fun setNeedClientAuth(need: Boolean) {
        inner.needClientAuth = need
    }

    override fun getNeedClientAuth(): Boolean = inner.needClientAuth

    override fun setWantClientAuth(want: Boolean) {
        inner.wantClientAuth = want
    }

    override fun getWantClientAuth(): Boolean = inner.wantClientAuth

    override fun setEnableSessionCreation(flag: Boolean) {
        inner.enableSessionCreation = flag
    }

    override fun getEnableSessionCreation(): Boolean = inner.enableSessionCreation

    // 透传 Socket 基础 I/O 与连接状态方法
    override fun getInputStream(): InputStream = inner.inputStream
    override fun getOutputStream(): OutputStream = inner.outputStream
    override fun close() = inner.close()
    override fun isClosed(): Boolean = inner.isClosed
    override fun isConnected(): Boolean = inner.isConnected
    override fun isBound(): Boolean = inner.isBound
    override fun isInputShutdown(): Boolean = inner.isInputShutdown
    override fun isOutputShutdown(): Boolean = inner.isOutputShutdown
    override fun shutdownInput() = inner.shutdownInput()
    override fun shutdownOutput() = inner.shutdownOutput()

    override fun connect(endpoint: SocketAddress) {
        inner.connect(endpoint)
    }

    override fun connect(endpoint: SocketAddress, timeout: Int) {
        inner.connect(endpoint, timeout)
    }

    override fun bind(bindpoint: SocketAddress?) {
        inner.bind(bindpoint)
    }

    override fun getInetAddress(): InetAddress? = inner.inetAddress
    override fun getLocalAddress(): InetAddress = inner.localAddress
    override fun getPort(): Int = inner.port
    override fun getLocalPort(): Int = inner.localPort
    override fun getRemoteSocketAddress(): SocketAddress? = inner.remoteSocketAddress
    override fun getLocalSocketAddress(): SocketAddress? = inner.localSocketAddress
    override fun getChannel(): SocketChannel? = inner.channel

    override fun setSoTimeout(timeout: Int) {
        inner.soTimeout = timeout
    }

    override fun getSoTimeout(): Int = inner.soTimeout

    override fun setTcpNoDelay(on: Boolean) {
        inner.tcpNoDelay = on
    }

    override fun getTcpNoDelay(): Boolean = inner.tcpNoDelay

    override fun setKeepAlive(on: Boolean) {
        inner.keepAlive = on
    }

    override fun getKeepAlive(): Boolean = inner.keepAlive
    override fun setSoLinger(on: Boolean, linger: Int) = inner.setSoLinger(on, linger)
    override fun getSoLinger(): Int = inner.soLinger

    override fun setSendBufferSize(size: Int) {
        inner.sendBufferSize = size
    }

    override fun getSendBufferSize(): Int = inner.sendBufferSize

    override fun setReceiveBufferSize(size: Int) {
        inner.receiveBufferSize = size
    }

    override fun getReceiveBufferSize(): Int = inner.receiveBufferSize

    override fun setReuseAddress(on: Boolean) {
        inner.reuseAddress = on
    }

    override fun getReuseAddress(): Boolean = inner.reuseAddress

    override fun setTrafficClass(tc: Int) {
        inner.trafficClass = tc
    }

    override fun getTrafficClass(): Int = inner.trafficClass

    override fun setOOBInline(on: Boolean) {
        inner.oobInline = on
    }

    override fun getOOBInline(): Boolean = inner.oobInline
    override fun sendUrgentData(data: Int) = inner.sendUrgentData(data)
}

/**
 * Three-step transport chain for ehgt.org thumbnails, with a per-transport cooldown:
 *  1. direct ehgt.org (system DNS, normal SNI),
 *  2. pinned IP + decoy SNI,
 *  3. https://proxy.moonchan.xyz/<path>?proxy_host=ehgt.org
 *
 * A transport that just failed is demoted for [COOLDOWN_MS] instead of being retried first on
 * every request, but cooled-down transports are still tried as a last resort so a network that
 * recovers mid-cooldown is not locked out. Every ehgt.org request uses this chain,
 * regardless of user proxy settings.
 */
class EhgtFallbackInterceptor internal constructor(
    baseClient: () -> OkHttpClient,
    private val clock: () -> Long,
    private val directClient: OkHttpClient,
    private val pinnedClient: OkHttpClient,
    private val proxyClient: OkHttpClient,
) : Interceptor {
    constructor(baseClient: () -> OkHttpClient, certificates: HandshakeCertificates) : this(
        baseClient,
        { SystemClock.elapsedRealtime() },
        buildDirectClient(baseClient),
        buildPinnedClient(baseClient, certificates),
        buildProxyClient(baseClient),
    )

    private enum class Transport(val label: String) {
        DIRECT("direct ehgt.org"),
        PINNED_DECOY("pinned IP + decoy SNI"),
        PROXY("proxy.moonchan.xyz"),
    }

    private val failedUntil = AtomicLongArray(Transport.entries.size)

    @Throws(IOException::class)
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val host = request.url.host
        if (!isEhgtHost(host)) {
            return chain.proceed(request)
        }

        // 按 60s 冷却记忆排序：未冷却的按默认优先级先试；全失败时再用已冷却的兜底，避免断网恢复后被锁死 60s
        val now = clock()
        val (healthy, cooledDown) = Transport.entries.partition { failedUntil.get(it.ordinal) <= now }
        val ordered = healthy + cooledDown

        var lastError: Throwable? = null
        for (transport in ordered) {
            if (chain.call().isCanceled()) {
                throw IOException("Canceled")
            }
            val call = when (transport) {
                Transport.DIRECT -> directClient.newCall(request)
                Transport.PINNED_DECOY -> pinnedClient.newCall(request)
                Transport.PROXY -> proxyClient.newCall(proxyRequest(request, host))
            }
            try {
                val response = call.execute()
                if (isTerminalResponse(response)) {
                    failedUntil.set(transport.ordinal, 0L)
                    // 已确认链路可用：解除 3s 总闸，让 body 只在 socket 读超时约束下传完，
                    // 否则一张稍慢的缩略图会在读到一半时被掐断。
                    call.timeout().clearTimeout()
                    return response
                }
                log("${transport.label} returned HTTP ${response.code}")
                response.close()
                failedUntil.set(transport.ordinal, clock() + COOLDOWN_MS)
                lastError = IOException("HTTP ${response.code} from ${transport.label}")
            } catch (e: IOException) {
                if (chain.call().isCanceled()) {
                    throw e
                }
                log("${transport.label} failed: ${e.message}")
                failedUntil.set(transport.ordinal, clock() + COOLDOWN_MS)
                lastError = e
            }
        }
        throw IOException("All ehgt.org transports failed", lastError)
    }

    internal fun proxyRequest(request: Request, host: String): Request {
        val url = request.url.newBuilder()
            .host(PROXY_HOST)
            .addQueryParameter("proxy_host", host)
            .build()
        return request.newBuilder().url(url).build()
    }

    private fun log(message: String) {
        if (BuildConfig.DEBUG) {
            runCatching { Log.d(TAG, message) }
        }
    }

    companion object {
        private val instance: EhgtFallbackInterceptor by lazy {
            EhgtFallbackInterceptor({ EhApplication.nonCacheOkHttpClient }, buildCertificates())
        }

        fun get(): EhgtFallbackInterceptor = instance

        private fun buildCertificates(): HandshakeCertificates {
            val cf = CertificateFactory.getInstance("X.509")
            val cert = EhApplication.application.resources.openRawResource(R.raw.isrgrootx1).use {
                cf.generateCertificates(it).first() as X509Certificate
            }
            return HandshakeCertificates.Builder()
                .addPlatformTrustedCertificates()
                .addTrustedCertificate(cert)
                .build()
        }

        private fun cleanNoProxyBuilder(baseClient: () -> OkHttpClient): OkHttpClient.Builder = baseClient().newBuilder().apply {
            interceptors().removeAll { it is CloudflareInterceptor }
            proxy(Proxy.NO_PROXY)
            // 3s 是“这条链路到底通不通”的总闸：DNS + 连接 + 握手 + 响应头全算在内，
            // 超时即判失败，立刻换下一条链路，而不是让一条死链路把整批缩略图拖住。
            callTimeout(ATTEMPT_TIMEOUT_SEC, TimeUnit.SECONDS)
        }

        private fun buildDirectClient(baseClient: () -> OkHttpClient): OkHttpClient = cleanNoProxyBuilder(baseClient)
            .connectTimeout(2, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .build()

        private fun buildPinnedClient(baseClient: () -> OkHttpClient, certificates: HandshakeCertificates): OkHttpClient {
            val sniFactory = DecoySniSocketFactory(certificates.sslSocketFactory())
            return cleanNoProxyBuilder(baseClient)
                .dns(PinnedDns)
                .sslSocketFactory(sniFactory, certificates.trustManager)
                .connectTimeout(2, TimeUnit.SECONDS)
                .readTimeout(8, TimeUnit.SECONDS)
                .build()
        }

        private fun buildProxyClient(baseClient: () -> OkHttpClient): OkHttpClient = cleanNoProxyBuilder(baseClient).build()
    }
}
