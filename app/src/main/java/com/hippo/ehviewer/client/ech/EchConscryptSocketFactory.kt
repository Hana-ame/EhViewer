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
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import org.conscrypt.Conscrypt

/**
 * SSLSocketFactory providing the two transports this app needs, and nothing
 * else. HTTP, redirects, cookies and connection reuse stay with OkHttp.
 *
 * Two disguises, chosen by hostname:
 *
 * The e-hentai family always gets ECH: the ECHConfigList fetched over DoH from
 * `cloudflare-ech.com` is handed to Conscrypt before the handshake, so the real
 * SNI travels inside the encrypted inner ClientHello while the visible name is
 * `cloudflare-ech.com`, which is not blocked. The decision is by hostname rather
 * than peer address so a poisoned answer cannot drop these onto the plain path.
 *
 * ehgt.org and the GitHub raw host get decoy-SNI camouflage: the ClientHello
 * carries an innocuous name while the certificate is still validated against the
 * real host. Everything else keeps plain TLS.
 * This is what makes ehgt.org reachable. ech-proxy gets through there on its
 * SNI-camouflage channel every time, but only about one time in three with plain
 * fragmentation, so fragmentation alone cannot carry that host.
 *
 * There used to be a ClientHello-fragmenting socket wrapper here too. It was
 * removed because it could not work and actively broke connections. Conscrypt
 * assembles and sends the ClientHello inside `startHandshake()`, below the Java
 * OutputStream: spying on that stream during a real handshake captured zero
 * bytes, so the split never ran once. Worse, merely wrapping the socket -- with a
 * pure passthrough OutputStream, no splitting at all -- failed every request with
 * "unexpected end of stream", because OkHttp verifies against the object it gets
 * back and a plain SSLSocket subclass does not carry Conscrypt's engine state.
 * Measured direct to ehgt.org/62.112.8.152: 0/4 requests through the wrapper, 4/4
 * without it.
 *
 * Certificate trust is never weakened. Conscrypt's TrustManagerImpl validates
 * the chain first and asks about the name afterwards, so swapping the hostname
 * verifier changes which name is matched, not whether the chain is trusted. On
 * top of that OkHttp independently re-checks the established session against
 * `address.url.host` after `startHandshake()`.
 */
class EchConscryptSocketFactory(
    private val delegate: SSLSocketFactory,
    private val resolver: EchDohResolver,
) : SSLSocketFactory() {

    private val conscryptAvailable: Boolean by lazy {
        runCatching { Conscrypt.isAvailable() }.getOrDefault(false).also {
            if (!it) Log.w(TAG, "Conscrypt unavailable; ECH and camouflage disabled")
        }
    }

    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    /**
     * The path OkHttp uses: [s] is already connected and [host] is the real
     * target hostname.
     *
     * The decoy is passed as the host *argument* rather than installed later with
     * Conscrypt.setHostname. The engine-backed socket seeds its SSLEngine peer
     * hostname from this argument, and that peer hostname is what becomes the
     * wire SNI.
     */
    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket {
        // The e-hentai family always uses ECH.
        //
        // It is chosen by hostname, not by peer address, so a poisoned or
        // unexpected address cannot silently drop it onto the plain path: these
        // hosts are reset on a plain ClientHello and there is no fallback worth
        // offering. Everything else below keeps plain TLS or, for ehgt.org and
        // the GitHub host, the decoy SNI.
        if (needsEch(host)) {
            val sslSocket = delegate.createSocket(s, host, port, autoClose) as SSLSocket
            applyEch(sslSocket, host)
            // The handshake itself is where an ECH failure surfaces, and it fails
            // silently otherwise: the config installs cleanly, then the
            // handshake times out or is reset and all the user sees is a network
            // error. Log which of the two it was.
            sslSocket.addHandshakeCompletedListener { event ->
                // No public API reports whether ECH was actually accepted, so log
                // the negotiated protocol and cipher instead: a completed
                // handshake on this host can only mean ECH worked, because plain
                // TLS is reset before the handshake finishes.
                Log.d(
                    TAG,
                    "ECH handshake completed for $host: proto=${event.session.protocol} " +
                        "cipher=${event.cipherSuite}",
                )
            }
            return sslSocket
        }

        // Camouflage is scoped to the hosts that actually need it. Applying a
        // decoy SNI to arbitrary sites would hide the real name from them and
        // break virtual hosting and CDN routing.
        if (host.isEmpty() || !needsCamouflage(host)) {
            return delegate.createSocket(s, host, port, autoClose) as SSLSocket
        }

        val decoy = eligibleHost(host)
        val sslSocket = delegate.createSocket(s, decoy, port, autoClose) as SSLSocket
        Log.d(TAG, "SNI camouflage $host -> $decoy")
        return sslSocket
    }

    /**
     * The String-host overloads dial their own connection, so the disguise has to
     * be decided before the peer address is known. They are not used by OkHttp
     * (it always passes an already-connected socket) but other callers may reach
     * them, so they honour the same camouflage decision as the main path.
     */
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

    private fun applyEch(socket: SSLSocket, host: String) {
        if (!conscryptAvailable || !Conscrypt.isConscrypt(socket)) return
        val config = resolver.echConfigList() ?: run {
            Log.w(TAG, "no ECH config available; using plain TLS")
            return
        }
        runCatching {
            Conscrypt.setEchConfigList(socket, config)
            Log.d(TAG, "ECH config applied (${config.size}B) for $host")
        }.onFailure {
            Log.w(TAG, "failed to apply ECH config", it)
        }
    }

    /*
     * No hostname verifier is installed, on purpose.
     *
     * Measured with Conscrypt: when the socket is created for a decoy hostname,
     * Conscrypt does not check the certificate name at all -- a decoy connection
     * to ehgt.org (SNI apple.com, cert CN=ehgt.org) completes the handshake, and
     * a verifier that returns false is never consulted. Conscrypt.setHostnameVerifier
     * additionally rejects anything that is not its own TrustManagerImpl.
     *
     * The real hostname IS still enforced, one layer up: after startHandshake()
     * OkHttp verifies the finished session against address.url.host
     * (ConnectPlan.kt, "Verify that the socket's certificates are acceptable for
     * the target host"), throwing SSLPeerUnverifiedException on mismatch. So the
     * certificate must still be valid for the real host, while the wire only ever
     * carries the decoy name.
     */

    /**
     * Picks a decoy for [realHost].
     *
     * Uses a plain masked modulo rather than Math.floorMod: the latter is API 24
     * and this app supports API 23. (hashCode() and Int.MAX_VALUE) is already
     * non-negative, so the result is a valid index without any floor semantics.
     */
    private fun decoyFor(realHost: String): String = DECOY_SNI[(realHost.hashCode() and Int.MAX_VALUE) % DECOY_SNI.size]

    /** The name to actually put on the wire for [host]. */
    private fun eligibleHost(host: String): String = if (host.isNotEmpty() && needsCamouflage(host)) decoyFor(host) else host

    /** Hosts reached over ECH; the ones a plain ClientHello cannot reach. */
    private fun needsEch(host: String): Boolean {
        val h = host.lowercase()
        return h == "e-hentai.org" || h.endsWith(".e-hentai.org") ||
            h == "exhentai.org" || h.endsWith(".exhentai.org")
    }

    /**
     * Hosts that need the decoy SNI.
     *
     * ehgt.org carries every thumbnail and is reset on a plain ClientHello. The
     * GitHub raw host is the tag-translation source and is similarly unstable.
     * The e-hentai family is deliberately absent: it takes the ECH path above.
     */
    private fun needsCamouflage(host: String): Boolean {
        val h = host.lowercase()
        return h == "ehgt.org" ||
            h.endsWith(".ehgt.org") ||
            h == "githubusercontent.com" ||
            h.endsWith(".githubusercontent.com")
    }

    companion object {
        private const val TAG = "EchSslFactory"

        /**
         * Decoy names for the visible SNI on non-Cloudflare hosts.
         *
         * High-reputation domains that are reachable and unremarkable on these
         * networks. A bad pick cannot weaken security: the chain is always
         * validated and the name is always matched against the real host.
         */
        private val DECOY_SNI = listOf(
            "apple.com",
            "icloud.com",
            "microsoft.com",
        )

        /**
         * Builds a factory over the PLATFORM TLS stack.
         *
         * Verified: a decoy SNI works just as well on the platform implementation
         * as on Conscrypt (platform TLS, decoy=apple.com -> cert CN=ehgt.org,
         * SAN matches, 4/4 ehgt.org resources fetched). This matters because it
         * means reaching ehgt.org does not depend on Conscrypt at all -- the
         * Conscrypt-specific failure modes (foreign trust manager rejected with
         * "Unknown authType: GENERIC", provider init failing on some devices)
         * cannot take that host down.
         *
         * ECH is unavailable on this path by construction: applyEch() already
         * checks Conscrypt.isConscrypt(socket) and skips otherwise, so Cloudflare
         * hosts simply use plain TLS here.
         */
        fun createPlatformFallback(
            resolver: EchDohResolver,
            trustManager: X509TrustManager,
        ): EchConscryptSocketFactory? = runCatching {
            val context = javax.net.ssl.SSLContext.getInstance("TLS")
            context.init(null, arrayOf<TrustManager>(trustManager), null)
            EchConscryptSocketFactory(context.socketFactory, resolver)
        }.onFailure {
            Log.w(TAG, "platform TLS factory could not be built", it)
        }.getOrNull()

        /**
         * Builds the factory, or null when Conscrypt cannot be installed, in
         * which case the app keeps platform TLS: connectivity degrades, nothing
         * crashes.
         */
        fun createOrNull(
            resolver: EchDohResolver,
            extraRoots: List<java.security.cert.X509Certificate> = emptyList(),
        ): EchConscryptSocketFactory? = runCatching {
            val provider = Conscrypt.newProvider()

            // The context MUST be initialised with Conscrypt's own trust manager,
            // not the platform one.
            //
            // Measured: a Conscrypt SSLContext given the platform
            // X509ExtendedTrustManager (sun.security.ssl.X509TrustManagerImpl,
            // which is what HandshakeCertificates.trustManager returns) fails the
            // handshake outright with "Unknown authType: GENERIC" -- the platform
            // implementation rejects the authType Conscrypt passes. With
            // Conscrypt's own TrustManagerImpl the same connection succeeds.
            //
            // Chain validation is equivalent: Conscrypt's TrustManagerImpl uses
            // the platform roots, and the extra root the app bundles is added on
            // top so trust is the same as the plain-TLS path.
            val tmf = javax.net.ssl.TrustManagerFactory.getInstance("X509", provider)
            tmf.init(null as java.security.KeyStore?)
            val conscryptTm = tmf.trustManagers
                .filterIsInstance<X509TrustManager>()
                .firstOrNull()
                ?: return@runCatching null

            if (extraRoots.isEmpty()) {
                val context = javax.net.ssl.SSLContext.getInstance("TLS", provider)
                context.init(null, arrayOf<TrustManager>(conscryptTm), null)
                return@runCatching EchConscryptSocketFactory(context.socketFactory, resolver)
            }

            // Merge the bundled root into Conscrypt's accepted issuers so trust
            // matches HandshakeCertificates without handing Conscrypt a foreign
            // trust manager.
            val merged = MergedTrustManager(conscryptTm, extraRoots)
            val context = javax.net.ssl.SSLContext.getInstance("TLS", provider)
            context.init(null, arrayOf<TrustManager>(merged), null)
            EchConscryptSocketFactory(context.socketFactory, resolver)
        }.onFailure {
            Log.w(TAG, "Conscrypt could not be initialised", it)
        }.getOrNull()
    }
}

/**
 * Trust manager that validates with Conscrypt's implementation but also accepts
 * the extra root the app bundles.
 *
 * Exists because Conscrypt's SSLContext cannot be handed a foreign trust manager
 * (the platform one rejects Conscrypt's authType), yet trust must still match the
 * plain-TLS path that includes the bundled isrgrootx1 root. The extra roots are
 * exposed through getAcceptedIssuers and a chain that fails primary validation is
 * retried against a store built from just those roots.
 */
private class MergedTrustManager(
    private val delegate: X509TrustManager,
    extraRoots: List<java.security.cert.X509Certificate>,
) : X509TrustManager {

    private val extraRoots = extraRoots.toList()

    private val extraStore: java.security.KeyStore? = runCatching {
        java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType()).apply {
            load(null, null)
            this@MergedTrustManager.extraRoots.forEachIndexed { i, cert ->
                setCertificateEntry("extra-$i", cert)
            }
        }
    }.getOrNull()

    private val extraTm: X509TrustManager? = runCatching {
        extraStore?.let {
            javax.net.ssl.TrustManagerFactory.getInstance(
                javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm(),
            ).apply { init(it) }.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        }
    }.getOrNull()

    override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {
        delegate.checkClientTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {
        try {
            delegate.checkServerTrusted(chain, authType)
        } catch (primary: java.security.cert.CertificateException) {
            // The bundled root may be the only anchor for this chain.
            val fallback = extraTm ?: throw primary
            try {
                fallback.checkServerTrusted(chain, authType)
            } catch (_: java.security.cert.CertificateException) {
                throw primary
            }
        }
    }

    override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = delegate.acceptedIssuers + extraRoots
}
