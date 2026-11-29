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
     * Emits the first TLS ClientHello as two valid TLS records split through the
     * middle of the SNI hostname.
     *
     * Why split at the SNI rather than at arbitrary byte boundaries: the filter
     * we are defeating matches a plaintext SNI inside a single TCP segment, so
     * the name has to appear in neither segment in full. Splitting into dozens
     * of tiny records also works against that filter but is rejected outright by
     * some origins (DDoS-Guard, nginx) as a malformed handshake -- ech-proxy hit
     * exactly this and settled on a single two-way split at the SNI midpoint.
     *
     * Each fragment gets a freshly built 5-byte record header, so both are
     * individually valid TLS records and the peer's TLS stack reassembles them
     * transparently. Every later write, including all post-handshake traffic,
     * passes through untouched.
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

            val records = runCatching { splitClientHelloAtSni(b, off, len) }.getOrNull()
            if (records == null || records.size < 2) {
                out.write(b, off, len)
                return
            }
            // Without tcpNoDelay the kernel can coalesce the two writes back into
            // one segment on the wire, which would undo the split.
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
        private const val TLS_HANDSHAKE_CONTENT_TYPE: Int = 0x16
        private const val TLS_VERSION_MAJOR: Int = 0x03
        private const val HANDSHAKE_CLIENT_HELLO: Int = 0x01
        private const val EXT_SERVER_NAME: Int = 0x0000

        /**
         * Splits a ClientHello into two valid TLS records at the SNI midpoint.
         *
         * Returns null when the buffer is not a single well-formed ClientHello
         * record, in which case the caller writes it unchanged.
         */
        private fun splitClientHelloAtSni(buf: ByteArray, off: Int, len: Int): List<ByteArray>? {
            if (len <= 5) return null
            if (buf[off].toInt() and 0xff != TLS_HANDSHAKE_CONTENT_TYPE) return null
            if (buf[off + 1].toInt() and 0xff != TLS_VERSION_MAJOR) return null

            val verMajor = buf[off + 1]
            val verMinor = buf[off + 2]
            val recordLen = ((buf[off + 3].toInt() and 0xff) shl 8) or (buf[off + 4].toInt() and 0xff)
            if (recordLen <= 16 || 5 + recordLen != len) return null

            val payload = buf.copyOfRange(off + 5, off + 5 + recordLen)
            var split = findSniSplitOffset(payload)
            if (split <= 0 || split >= payload.size) split = payload.size / 2

            fun record(chunk: ByteArray): ByteArray {
                val out = ByteArray(5 + chunk.size)
                out[0] = TLS_HANDSHAKE_CONTENT_TYPE.toByte()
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
         * Walks the ClientHello and returns the offset, inside the handshake
         * payload, of the midpoint of the SNI hostname.
         *
         * Falls back to the payload midpoint when the structure is not what RFC
         * 8446 describes; the split is then still valid TLS, just less targeted.
         */
        private fun findSniSplitOffset(payload: ByteArray): Int {
            // Handshake header(4) + legacy_version(2) + random(32)
            if (payload.size < 44) return payload.size / 2
            if (payload[0].toInt() and 0xff != HANDSHAKE_CLIENT_HELLO) return payload.size / 2

            var pos = 38
            if (pos >= payload.size) return payload.size / 2
            val sessionIdLen = payload[pos].toInt() and 0xff
            pos += 1 + sessionIdLen

            if (pos + 2 > payload.size) return payload.size / 2
            val cipherLen = ((payload[pos].toInt() and 0xff) shl 8) or (payload[pos + 1].toInt() and 0xff)
            pos += 2 + cipherLen

            if (pos >= payload.size) return payload.size / 2
            val compLen = payload[pos].toInt() and 0xff
            pos += 1 + compLen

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
                    val nameLen = ((payload[pos + 3].toInt() and 0xff) shl 8) or (payload[pos + 4].toInt() and 0xff)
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
