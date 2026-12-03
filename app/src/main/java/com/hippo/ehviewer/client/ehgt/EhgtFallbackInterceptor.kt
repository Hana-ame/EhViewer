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

import android.util.Log
import com.hippo.ehviewer.BuildConfig
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import javax.net.ssl.SSLSocketFactory
import okhttp3.Dns
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.tls.HandshakeCertificates

private const val TAG = "EhgtFallback"
private const val PINNED_IP = "62.112.8.152"
private const val DECOY_SNI = "apple.com"
private const val PROXY_HOST = "proxy.moonchan.xyz"

private fun isEhgtHost(host: String): Boolean {
    val normalized = host.lowercase().trimEnd('.')
    return normalized == "ehgt.org" || normalized.endsWith(".ehgt.org")
}

/** Resolves ehgt.org to the pinned address only, so a failed attempt can fall through cleanly. */
private object PinnedDns : Dns {
    override fun lookup(hostname: String): List<InetAddress> =
        if (isEhgtHost(hostname)) listOf(InetAddress.getByName(PINNED_IP)) else Dns.SYSTEM.lookup(hostname)
}

/**
 * Keeps TLS certificate verification bound to the real ehgt.org hostname while
 * sending a harmless decoy SNI on the wire.
 */
private class DecoySniSocketFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
        delegate.createSocket(s, decoy(host), port, autoClose)

    override fun createSocket(host: String, port: Int): Socket = delegate.createSocket(decoy(host), port)

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        delegate.createSocket(decoy(host), port, localHost, localPort)

    override fun createSocket(host: InetAddress, port: Int): Socket = delegate.createSocket(host, port)

    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        delegate.createSocket(address, port, localAddress, localPort)

    private fun decoy(host: String): String = if (isEhgtHost(host)) DECOY_SNI else host
}

/**
 * Three-step transport chain for ehgt.org thumbnails:
 *  1. pinned IP + decoy SNI,
 *  2. direct ehgt.org (system DNS, normal SNI),
 *  3. https://proxy.moonchan.xyz/<path>?proxy_host=ehgt.org
 *
 * Any IOException or non-2xx response advances to the next step.
 */
class EhgtFallbackInterceptor(
    baseClient: () -> OkHttpClient,
    certificates: HandshakeCertificates,
) : Interceptor {
    private val sniFactory = DecoySniSocketFactory(certificates.sslSocketFactory())

    private val pinnedClient by lazy {
        baseClient().newBuilder()
            .dns(PinnedDns)
            .sslSocketFactory(sniFactory, certificates.trustManager)
            .proxy(Proxy.NO_PROXY)
            .build()
    }

    private val directClient by lazy {
        baseClient().newBuilder()
            .proxy(Proxy.NO_PROXY)
            .build()
    }

    private val proxyClient by lazy {
        baseClient().newBuilder()
            .proxy(Proxy.NO_PROXY)
            .build()
    }

    @Throws(IOException::class)
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val host = request.url.host
        if (!isEhgtHost(host)) {
            return chain.proceed(request)
        }

        val attempts = listOf(
            "pinned IP + decoy SNI" to pinnedClient.newCall(request),
            "direct ehgt.org" to directClient.newCall(request),
            "proxy.moonchan.xyz" to proxyClient.newCall(proxyRequest(request, host)),
        )

        var lastError: Throwable? = null
        for ((label, call) in attempts) {
            try {
                val response = call.execute()
                if (response.isSuccessful) {
                    return response
                }
                log("$label returned HTTP ${response.code}")
                response.close()
                lastError = IOException("HTTP ${response.code} from $label")
            } catch (e: IOException) {
                log("$label failed: ${e.message}")
                lastError = e
            }
        }
        throw IOException("All ehgt.org transports failed", lastError)
    }

    private fun proxyRequest(request: Request, host: String): Request {
        val url = request.url.newBuilder()
            .host(PROXY_HOST)
            .addQueryParameter("proxy_host", host)
            .build()
        return request.newBuilder().url(url).build()
    }

    private fun log(message: String) {
        if (BuildConfig.DEBUG) {
            Log.d(TAG, message)
        }
    }
}
