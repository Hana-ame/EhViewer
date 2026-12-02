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
package com.hippo.ehviewer.client.ech

import android.util.Log
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.security.KeyStore
import java.security.Security
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import org.conscrypt.Conscrypt

/**
 * SSLSocketFactory providing the two circumvention transports this app needs:
 *
 * 1. `e-hentai.org` / `*.e-hentai.org` / `exhentai.org` / `*.exhentai.org` -> Cloudflare ECH:
 *    Installs the ECHConfigList from [EchDohResolver] onto the Conscrypt SSLSocket so the real
 *    SNI travels inside the encrypted inner ClientHello while the visible outer SNI is
 *    `cloudflare-ech.com`.
 *
 * 2. `ehgt.org` / `*.ehgt.org` (and GitHub raw hosts) -> Pinned IP direct + Decoy SNI:
 *    Sends an innocuous decoy SNI on the wire while OkHttp still verifies the server certificate
 *    against the real hostname. Supports rotating decoy SNIs on retry via [rotateDecoy].
 *
 * Exposes [trustManager] so callers can always pass the exact Conscrypt-compatible
 * [X509TrustManager] to `OkHttpClient.Builder.sslSocketFactory(...)`.
 */
class EchConscryptSocketFactory(
    private val delegate: SSLSocketFactory,
    private val resolver: EchDohResolver,
    val trustManager: X509TrustManager,
    private val forceRefreshEch: Boolean = false,
) : SSLSocketFactory() {

    private val decoyOffsets = ConcurrentHashMap<String, AtomicInteger>()

    private val conscryptAvailable: Boolean by lazy {
        runCatching { Conscrypt.isAvailable() }.getOrDefault(false).also {
            if (!it) Log.w(TAG, "Conscrypt unavailable; ECH disabled, SNI camouflage active")
        }
    }

    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket {
        if (EchDohResolver.isEchHost(host)) {
            val sslSocket = delegate.createSocket(s, host, port, autoClose) as SSLSocket
            applyEch(sslSocket, host)
            sslSocket.addHandshakeCompletedListener { event ->
                Log.d(
                    TAG,
                    "ECH handshake completed for $host: proto=${event.session.protocol} " +
                        "cipher=${event.cipherSuite}",
                )
            }
            return sslSocket
        }

        if (host.isEmpty() || !EchDohResolver.isSniCamouflageHost(host)) {
            return delegate.createSocket(s, host, port, autoClose) as SSLSocket
        }

        val decoy = decoyFor(host)
        val sslSocket = delegate.createSocket(s, decoy, port, autoClose) as SSLSocket
        Log.d(TAG, "SNI camouflage $host -> $decoy")
        return sslSocket
    }

    override fun createSocket(host: String, port: Int): Socket = delegate.createSocket(eligibleHost(host), port) as SSLSocket

    override fun createSocket(
        host: String,
        port: Int,
        localHost: InetAddress,
        localPort: Int,
    ): Socket = delegate.createSocket(eligibleHost(host), port, localHost, localPort) as SSLSocket

    override fun createSocket(host: InetAddress, port: Int): Socket = delegate.createSocket(host, port) as SSLSocket

    override fun createSocket(
        address: InetAddress,
        port: Int,
        localAddress: InetAddress,
        localPort: Int,
    ): Socket = delegate.createSocket(address, port, localAddress, localPort) as SSLSocket

    /** Rotates to the next decoy SNI for [host] when a previous SNI attempt fails. */
    fun rotateDecoy(host: String) {
        val key = EchDohResolver.normalizeHost(host)
        if (key.isEmpty()) return
        decoyOffsets.computeIfAbsent(key) { AtomicInteger(0) }.incrementAndGet()
    }

    @Throws(IOException::class)
    private fun applyEch(socket: SSLSocket, host: String) {
        if (!conscryptAvailable || !Conscrypt.isConscrypt(socket)) return
        val config = resolver.echConfigList(host, forceRefresh = forceRefreshEch)
            ?: throw IOException("No ECHConfigList available for $host")
        try {
            Conscrypt.setEchConfigList(socket, config)
            Log.d(TAG, "ECH config applied (${config.size}B) for $host")
        } catch (e: Throwable) {
            throw IOException("Failed to apply ECH config for $host", e)
        }
    }

    private fun decoyFor(realHost: String): String {
        val key = EchDohResolver.normalizeHost(realHost)
        val base = (key.hashCode() and Int.MAX_VALUE) % DECOY_SNI.size
        val offset = decoyOffsets[key]?.get() ?: 0
        val idx = ((base + offset) and Int.MAX_VALUE) % DECOY_SNI.size
        return DECOY_SNI[idx]
    }

    private fun eligibleHost(host: String): String = if (host.isNotEmpty() && EchDohResolver.isSniCamouflageHost(host)) {
        decoyFor(host)
    } else {
        host
    }

    companion object {
        private const val TAG = "EchSslFactory"

        private val DECOY_SNI = listOf(
            "apple.com",
            "icloud.com",
            "microsoft.com",
        )

        fun createPlatformFallback(
            resolver: EchDohResolver,
            trustManager: X509TrustManager,
        ): EchConscryptSocketFactory? = runCatching {
            val context = SSLContext.getInstance("TLS")
            context.init(null, arrayOf<TrustManager>(trustManager), null)
            EchConscryptSocketFactory(context.socketFactory, resolver, trustManager)
        }.onFailure {
            Log.w(TAG, "platform TLS factory could not be built", it)
        }.getOrNull()

        /**
         * Builds the Conscrypt-backed factory using Conscrypt's own X509TrustManager
         * (merged with [extraRoots]), avoiding the "Unknown authType: GENERIC" handshake
         * failure caused by passing Android's platform TrustManager into Conscrypt.
         */
        fun createOrNull(
            resolver: EchDohResolver,
            extraRoots: List<X509Certificate> = emptyList(),
            forceRefreshEch: Boolean = false,
        ): EchConscryptSocketFactory? = runCatching {
            val provider = Security.getProvider("Conscrypt") ?: Conscrypt.newProvider()

            val tmf = TrustManagerFactory.getInstance("X509", provider)
            tmf.init(null as KeyStore?)
            val conscryptTm = tmf.trustManagers
                .filterIsInstance<X509TrustManager>()
                .firstOrNull()
                ?: return@runCatching null

            val finalTm: X509TrustManager = if (extraRoots.isEmpty()) {
                conscryptTm
            } else {
                MergedTrustManager(conscryptTm, extraRoots)
            }

            val context = SSLContext.getInstance("TLS", provider)
            context.init(null, arrayOf<TrustManager>(finalTm), null)
            EchConscryptSocketFactory(
                delegate = context.socketFactory,
                resolver = resolver,
                trustManager = finalTm,
                forceRefreshEch = forceRefreshEch,
            )
        }.onFailure {
            Log.w(TAG, "Conscrypt could not be initialised", it)
        }.getOrNull()
    }
}

private class MergedTrustManager(
    private val delegate: X509TrustManager,
    extraRoots: List<X509Certificate>,
) : X509TrustManager {

    private val extraRoots = extraRoots.toList()

    private val extraStore: KeyStore? = runCatching {
        KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            this@MergedTrustManager.extraRoots.forEachIndexed { i, cert ->
                setCertificateEntry("extra-$i", cert)
            }
        }
    }.getOrNull()

    private val extraTm: X509TrustManager? = runCatching {
        extraStore?.let {
            TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm(),
            ).apply { init(it) }.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        }
    }.getOrNull()

    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
        delegate.checkClientTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        try {
            delegate.checkServerTrusted(chain, authType)
        } catch (primary: CertificateException) {
            val fallback = extraTm ?: throw primary
            try {
                fallback.checkServerTrusted(chain, authType)
            } catch (_: CertificateException) {
                throw primary
            }
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers + extraRoots
}
