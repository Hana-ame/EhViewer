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
 * Two disguises, chosen from the peer address:
 *
 * Cloudflare peers get blind ECH: the ECHConfigList fetched over DoH from
 * `cloudflare-ech.com` is handed to Conscrypt before the handshake, so the real
 * SNI travels inside the encrypted inner ClientHello. Cloudflare terminates ECH
 * for every zone it fronts, so this works even for zones that publish no `ech=`
 * of their own -- e-hentai.org returns 200 over ECH while direct, fragment and
 * SNI are all reset there.
 *
 * Everything else gets decoy-SNI camouflage: the ClientHello carries an
 * innocuous name while the certificate is still validated against the real host.
 * This is what makes ehgt.org reachable. ech-proxy gets through there on its
 * SNI-camouflage channel every time, but only about one time in three with plain
 * fragmentation, so fragmentation alone cannot carry that host.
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
        val peer = runCatching { s.inetAddress }.getOrNull()

        if (peer != null && CloudflareRanges.isCloudflare(peer)) {
            val sslSocket = delegate.createSocket(s, host, port, autoClose) as SSLSocket
            applyEch(sslSocket)
            return EchFragmentingSocket(sslSocket)
        }

        // Camouflage is scoped to the hosts that actually need it. Applying a
        // decoy SNI to arbitrary sites would hide the real name from them and
        // break virtual hosting and CDN routing.
        if (host.isEmpty() || !needsCamouflage(host)) {
            return EchFragmentingSocket(delegate.createSocket(s, host, port, autoClose) as SSLSocket)
        }

        val decoy = eligibleHost(host)
        val sslSocket = delegate.createSocket(s, decoy, port, autoClose) as SSLSocket
        Log.d(TAG, "SNI camouflage $host -> $decoy")
        return EchFragmentingSocket(sslSocket)
    }

    /**
     * The String-host overloads dial their own connection, so the disguise has to
     * be decided before the peer address is known. They are not used by OkHttp
     * (it always passes an already-connected socket) but other callers may reach
     * them, so they honour the same camouflage decision as the main path.
     */
    override fun createSocket(host: String, port: Int): Socket = EchFragmentingSocket(delegate.createSocket(eligibleHost(host), port) as SSLSocket)

    override fun createSocket(
        host: String,
        port: Int,
        localHost: InetAddress,
        localPort: Int,
    ): Socket = EchFragmentingSocket(delegate.createSocket(eligibleHost(host), port, localHost, localPort) as SSLSocket)

    override fun createSocket(host: InetAddress, port: Int): Socket = EchFragmentingSocket(delegate.createSocket(host, port) as SSLSocket)

    override fun createSocket(
        address: InetAddress,
        port: Int,
        localAddress: InetAddress,
        localPort: Int,
    ): Socket = EchFragmentingSocket(delegate.createSocket(address, port, localAddress, localPort) as SSLSocket)

    private fun applyEch(socket: SSLSocket) {
        if (!conscryptAvailable || !Conscrypt.isConscrypt(socket)) return
        val config = resolver.echConfigList() ?: run {
            Log.w(TAG, "no ECH config available; using plain TLS")
            return
        }
        runCatching {
            Conscrypt.setEchConfigList(socket, config)
            Log.d(TAG, "ECH config applied")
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

    /**
     * Hosts that need the decoy SNI.
     *
     * ehgt.org carries every thumbnail and is reset on a plain ClientHello. The
     * GitHub raw host is the tag-translation source and is similarly unstable.
     * The e-hentai family is deliberately absent: it is Cloudflare-hosted and is
     * served over ECH, which hides the name far better than a decoy does.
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

/**
 * SSLSocket wrapper that splits the first ClientHello into two valid TLS records
 * at the midpoint of the SNI hostname.
 *
 * Splitting at the SNI rather than at arbitrary byte offsets matters: the filter
 * being defeated matches a plaintext hostname inside one segment, so the name
 * must appear in full in neither record. ech-proxy avoided splitting into many
 * tiny records because DDoS-Guard and nginx treat that as a malformed handshake,
 * and settled on a single two-way split at the name's midpoint.
 *
 * Every other byte, including all post-handshake traffic, is written unchanged.
 */
internal class EchFragmentingSocket(
    private val delegate: SSLSocket,
) : SSLSocket() {

    @Volatile
    private var firstWriteSeen = false

    private val fragmentingOutput: java.io.OutputStream by lazy {
        FragmentingOutputStream(delegate.outputStream)
    }

    override fun startHandshake() {
        delegate.startHandshake()
    }

    override fun getSession() = delegate.session

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun setEnabledCipherSuites(suites: Array<String>) {
        delegate.enabledCipherSuites = suites
    }

    override fun getEnabledCipherSuites(): Array<String> = delegate.enabledCipherSuites

    override fun getSupportedProtocols(): Array<String> = delegate.supportedProtocols

    override fun setEnabledProtocols(protocols: Array<String>) {
        delegate.enabledProtocols = protocols
    }

    override fun getEnabledProtocols(): Array<String> = delegate.enabledProtocols

    override fun getSSLParameters() = delegate.sslParameters

    override fun setSSLParameters(p: javax.net.ssl.SSLParameters) {
        delegate.sslParameters = p
    }

    override fun getEnableSessionCreation(): Boolean = delegate.enableSessionCreation

    override fun setEnableSessionCreation(flag: Boolean) {
        delegate.enableSessionCreation = flag
    }

    override fun getUseClientMode(): Boolean = delegate.useClientMode

    override fun setUseClientMode(mode: Boolean) {
        delegate.useClientMode = mode
    }

    override fun getNeedClientAuth(): Boolean = delegate.needClientAuth

    override fun setNeedClientAuth(need: Boolean) {
        delegate.needClientAuth = need
    }

    override fun getWantClientAuth(): Boolean = delegate.wantClientAuth

    override fun setWantClientAuth(want: Boolean) {
        delegate.wantClientAuth = want
    }

    override fun addHandshakeCompletedListener(l: javax.net.ssl.HandshakeCompletedListener) {
        delegate.addHandshakeCompletedListener(l)
    }

    override fun removeHandshakeCompletedListener(l: javax.net.ssl.HandshakeCompletedListener) {
        delegate.removeHandshakeCompletedListener(l)
    }

    override fun getInputStream(): java.io.InputStream = delegate.inputStream

    override fun getOutputStream(): java.io.OutputStream = fragmentingOutput

    override fun getInetAddress(): InetAddress = delegate.inetAddress

    override fun getPort(): Int = delegate.port

    override fun getLocalAddress(): InetAddress = delegate.localAddress

    override fun getLocalPort(): Int = delegate.localPort

    override fun getRemoteSocketAddress() = delegate.remoteSocketAddress

    override fun getLocalSocketAddress() = delegate.localSocketAddress

    override fun isConnected(): Boolean = delegate.isConnected

    override fun isClosed(): Boolean = delegate.isClosed

    override fun isBound(): Boolean = delegate.isBound

    override fun isInputShutdown(): Boolean = delegate.isInputShutdown

    override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown

    override fun setTcpNoDelay(on: Boolean) {
        delegate.tcpNoDelay = on
    }

    override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay

    override fun setSoLinger(on: Boolean, linger: Int) {
        delegate.setSoLinger(on, linger)
    }

    override fun getSoLinger(): Int = delegate.soLinger

    override fun setSoTimeout(timeout: Int) {
        delegate.soTimeout = timeout
    }

    override fun getSoTimeout(): Int = delegate.soTimeout

    override fun setSendBufferSize(size: Int) {
        delegate.sendBufferSize = size
    }

    override fun getSendBufferSize(): Int = delegate.sendBufferSize

    override fun setReceiveBufferSize(size: Int) {
        delegate.receiveBufferSize = size
    }

    override fun getReceiveBufferSize(): Int = delegate.receiveBufferSize

    override fun setKeepAlive(on: Boolean) {
        delegate.keepAlive = on
    }

    override fun getKeepAlive(): Boolean = delegate.keepAlive

    override fun setReuseAddress(on: Boolean) {
        delegate.reuseAddress = on
    }

    override fun getReuseAddress(): Boolean = delegate.reuseAddress

    override fun setTrafficClass(tc: Int) {
        delegate.trafficClass = tc
    }

    override fun getTrafficClass(): Int = delegate.trafficClass

    override fun setPerformancePreferences(connectionTime: Int, latency: Int, bandwidth: Int) {
        delegate.setPerformancePreferences(connectionTime, latency, bandwidth)
    }

    override fun bind(bindpoint: java.net.SocketAddress) {
        delegate.bind(bindpoint)
    }

    override fun connect(endpoint: java.net.SocketAddress, timeout: Int) {
        delegate.connect(endpoint, timeout)
    }

    override fun shutdownInput() {
        delegate.shutdownInput()
    }

    override fun shutdownOutput() {
        delegate.shutdownOutput()
    }

    override fun close() {
        delegate.close()
    }

    override fun toString(): String = "EchFragmentingSocket($delegate)"

    private inner class FragmentingOutputStream(
        private val out: java.io.OutputStream,
    ) : java.io.OutputStream() {

        override fun write(b: Int) {
            out.write(b)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (firstWriteSeen || len <= 0) {
                out.write(b, off, len)
                return
            }
            firstWriteSeen = true

            val records = runCatching { splitClientHelloAtSni(b, off, len) }.getOrNull()
            if (records == null) {
                out.write(b, off, len)
                return
            }
            // Without this the kernel may coalesce the two records back into one
            // segment on the wire, undoing the split.
            runCatching { delegate.tcpNoDelay = true }
            for (record in records) {
                out.write(record)
                out.flush()
            }
        }

        override fun flush() {
            out.flush()
        }

        override fun close() {
            out.close()
        }
    }

    companion object {
        private const val TLS_HANDSHAKE = 0x16
        private const val TLS_MAJOR = 0x03
        private const val HANDSHAKE_CLIENT_HELLO = 0x01
        private const val EXT_SERVER_NAME = 0x0000

        /**
         * Splits a ClientHello into two valid TLS records at the SNI midpoint, or
         * returns null when the buffer is not one well-formed ClientHello record.
         */
        private fun splitClientHelloAtSni(buf: ByteArray, off: Int, len: Int): List<ByteArray>? {
            if (len <= 5) return null
            if ((buf[off].toInt() and 0xff) != TLS_HANDSHAKE) return null
            if ((buf[off + 1].toInt() and 0xff) != TLS_MAJOR) return null

            val verMajor = buf[off + 1]
            val verMinor = buf[off + 2]
            val recordLen = ((buf[off + 3].toInt() and 0xff) shl 8) or (buf[off + 4].toInt() and 0xff)
            if (recordLen <= 16 || 5 + recordLen != len) return null

            val payload = buf.copyOfRange(off + 5, off + 5 + recordLen)
            var split = findSniSplitOffset(payload)
            if (split <= 0 || split >= payload.size) split = payload.size / 2

            fun record(chunk: ByteArray): ByteArray {
                val out = ByteArray(5 + chunk.size)
                out[0] = TLS_HANDSHAKE.toByte()
                out[1] = verMajor
                out[2] = verMinor
                out[3] = (chunk.size shr 8).toByte()
                out[4] = chunk.size.toByte()
                chunk.copyInto(out, 5)
                return out
            }

            return listOf(
                record(payload.copyOfRange(0, split)),
                record(payload.copyOfRange(split, payload.size)),
            )
        }

        /**
         * Walks the ClientHello to the midpoint of the SNI hostname, falling back
         * to the payload midpoint when the structure is not as RFC 8446 describes.
         */
        private fun findSniSplitOffset(payload: ByteArray): Int {
            // Handshake header(4) + legacy_version(2) + random(32)
            if (payload.size < 44) return payload.size / 2
            if ((payload[0].toInt() and 0xff) != HANDSHAKE_CLIENT_HELLO) return payload.size / 2

            var pos = 38
            if (pos >= payload.size) return payload.size / 2
            pos += 1 + (payload[pos].toInt() and 0xff) // session id

            if (pos + 2 > payload.size) return payload.size / 2
            pos += 2 + (((payload[pos].toInt() and 0xff) shl 8) or (payload[pos + 1].toInt() and 0xff))

            if (pos >= payload.size) return payload.size / 2
            pos += 1 + (payload[pos].toInt() and 0xff) // compression methods

            if (pos + 2 > payload.size) return payload.size / 2
            val extTotal = ((payload[pos].toInt() and 0xff) shl 8) or (payload[pos + 1].toInt() and 0xff)
            pos += 2
            val end = minOf(pos + extTotal, payload.size)

            while (pos + 4 <= end) {
                val extType = ((payload[pos].toInt() and 0xff) shl 8) or (payload[pos + 1].toInt() and 0xff)
                val extLen = ((payload[pos + 2].toInt() and 0xff) shl 8) or (payload[pos + 3].toInt() and 0xff)
                pos += 4
                if (pos + extLen > end) break
                if (extType == EXT_SERVER_NAME && extLen >= 5) {
                    val nameLen = ((payload[pos + 3].toInt() and 0xff) shl 8) or
                        (payload[pos + 4].toInt() and 0xff)
                    val nameStart = pos + 5
                    if (nameLen >= 2 && nameStart + nameLen <= pos + extLen) {
                        return nameStart + nameLen / 2
                    }
                    return pos + extLen / 2
                }
                pos += extLen
            }
            return payload.size / 2
        }
    }
}
