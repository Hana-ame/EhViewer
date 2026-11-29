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
import java.security.cert.Certificate
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.conscrypt.Conscrypt

/**
 * SSLSocketFactory that applies the two transport tricks this app needs, and
 * nothing else: OkHttp keeps doing its own HTTP, redirects, cookies and
 * certificate verification.
 *
 * 1. Blind ECH on Cloudflare addresses.
 *
 *    The connected socket's peer address is checked against Cloudflare's ranges;
 *    when it matches, the ECHConfigList fetched over DoH from
 *    `cloudflare-ech.com` is handed to Conscrypt before the handshake starts.
 *    That is the same "blind probe" ech-proxy performs: Cloudflare terminates
 *    ECH for every zone it fronts, so this works even for zones that publish no
 *    `ech=` of their own (verified for e-hentai.org: ECH returns 200 while
 *    direct/fragment/SNI are reset).
 *
 *    The config list is passed through untouched -- the base64 value of the
 *    `ech=` SvcParam decodes to the wire format BoringSSL's
 *    SSL_set1_ech_config_list expects.
 *
 * 2. TLS ClientHello fragmentation everywhere else.
 *
 *    Non-Cloudflare origins cannot do ECH at all, but some of them are only
 *    reachable when the ClientHello is split across TCP segments (ehgt.org,
 *    raw.githubusercontent.com). The first write is split when it looks like a
 *    TLS handshake record; every later byte goes straight through.
 */
class EchConscryptSocketFactory(
    private val delegate: SSLSocketFactory,
    private val resolver: EchDohResolver,
) : SSLSocketFactory() {

    private val conscryptAvailable: Boolean by lazy {
        runCatching { Conscrypt.isAvailable() }.getOrDefault(false).also {
            if (!it) Log.w(TAG, "Conscrypt unavailable; ECH will be skipped")
        }
    }

    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    /** The path OkHttp uses after it has already opened and connected the socket. */
    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket {
        val sslSocket = delegate.createSocket(s, host, port, autoClose) as SSLSocket
        applyEchIfCloudflare(sslSocket)
        return EchFragmentingSocket(sslSocket, autoClose)
    }

    override fun createSocket(host: String, port: Int): Socket = wrapConnected(delegate.createSocket(host, port) as SSLSocket)

    override fun createSocket(
        host: String,
        port: Int,
        localHost: InetAddress,
        localPort: Int,
    ): Socket = wrapConnected(delegate.createSocket(host, port, localHost, localPort) as SSLSocket)

    override fun createSocket(host: InetAddress, port: Int): Socket = wrapConnected(delegate.createSocket(host, port) as SSLSocket)

    override fun createSocket(
        address: InetAddress,
        port: Int,
        localAddress: InetAddress,
        localPort: Int,
    ): Socket = wrapConnected(delegate.createSocket(address, port, localAddress, localPort) as SSLSocket)

    private fun wrapConnected(sslSocket: SSLSocket): Socket {
        applyEchIfCloudflare(sslSocket)
        return EchFragmentingSocket(sslSocket, true)
    }

    /**
     * Injects the ECH config when the peer is Cloudflare.
     *
     * Every failure path leaves the socket usable as plain TLS: an ECH that
     * cannot be configured must never break the connection, because the host may
     * still be reachable without it.
     */
    private fun applyEchIfCloudflare(socket: SSLSocket) {
        if (!conscryptAvailable || !Conscrypt.isConscrypt(socket)) {
            // The delegate is not Conscrypt (e.g. platform TLS was used), so the
            // ECH API does not exist on this socket.
            return
        }
        val peer = runCatching { socket.inetAddress }.getOrNull() ?: return
        if (!CloudflareRanges.isCloudflare(peer)) return

        val config = resolver.echConfigList() ?: run {
            Log.w(TAG, "no ECH config available; falling back to plain TLS")
            return
        }
        runCatching {
            Conscrypt.setEchConfigList(socket, config)
            Log.d(TAG, "ECH config applied for ${socket.inetAddress.hostAddress}")
        }.onFailure {
            Log.w(TAG, "failed to apply ECH config", it)
        }
    }

    companion object {
        private const val TAG = "EchSslFactory"

        /**
         * Builds a factory when Conscrypt can be installed.
         *
         * Returns null when Conscrypt is missing, in which case the caller keeps
         * the platform factory and the app degrades to ordinary TLS.
         */
        fun createOrNull(resolver: EchDohResolver): EchConscryptSocketFactory? = runCatching {
            val provider = Conscrypt.newProvider()
            Conscrypt.setUseEngineSocketByDefault(false)
            val context = javax.net.ssl.SSLContext.getInstance("TLS", provider)
            context.init(null, null, null)
            EchConscryptSocketFactory(context.socketFactory, resolver)
        }.onFailure {
            Log.w(TAG, "Conscrypt could not be initialised", it)
        }.getOrNull()
    }
}

/**
 * SSLSocket wrapper that splits the first TLS handshake record across several
 * TCP writes.
 *
 * Why: some origins reset the connection when the ClientHello arrives as a
 * single segment carrying a plaintext SNI. Splitting that first record defeats
 * the filter without altering TLS contents, so certificate verification and all
 * later traffic stay byte-identical to what the delegate produces.
 *
 * Only the first write is inspected, and only when it starts with the TLS
 * handshake content type (0x16) plus a 0x03 major version. Everything else,
 * including every post-handshake byte, is written unchanged.
 */
internal class EchFragmentingSocket(
    private val delegate: SSLSocket,
    private val autoClose: Boolean,
) : SSLSocket() {

    @Volatile
    private var firstWriteSeen = false

    private val fragmentingOutput: java.io.OutputStream by lazy {
        FragmentingOutputStream(delegate.outputStream)
    }

    // ---- TLS behaviour: delegated unchanged ----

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

    override fun addHandshakeCompletedListener(listener: javax.net.ssl.HandshakeCompletedListener) {
        delegate.addHandshakeCompletedListener(listener)
    }

    override fun removeHandshakeCompletedListener(
        listener: javax.net.ssl.HandshakeCompletedListener,
    ) {
        delegate.removeHandshakeCompletedListener(listener)
    }

    // ---- socket plumbing: delegated unchanged ----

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

    /**
     * Writes byte-for-byte, except the first TLS ClientHello which is emitted in
     * small chunks.
     *
     * tcpNoDelay is enabled before the chunked write: otherwise the kernel may
     * coalesce the segments back into a single packet, defeating the purpose.
     */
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
            val looksLikeClientHello = len >= 2 &&
                b[off] == TLS_HANDSHAKE_CONTENT_TYPE &&
                b[off + 1] == TLS_MAJOR_VERSION
            if (!looksLikeClientHello) {
                out.write(b, off, len)
                return
            }
            runCatching { delegate.tcpNoDelay = true }
            var written = 0
            while (written < len) {
                val chunk = minOf(FRAGMENT_SIZE, len - written)
                out.write(b, off + written, chunk)
                out.flush()
                written += chunk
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
        private const val TLS_HANDSHAKE_CONTENT_TYPE: Byte = 0x16
        private const val TLS_MAJOR_VERSION: Byte = 0x03

        /**
         * Bytes per segment: small enough that the SNI never lands in the first
         * segment, and far below any plausible path MTU.
         */
        private const val FRAGMENT_SIZE = 16
    }
}
