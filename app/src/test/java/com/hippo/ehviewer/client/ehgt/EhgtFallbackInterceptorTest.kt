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

import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.URI
import javax.net.ssl.SSLContext
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EhgtFallbackInterceptorTest {
    @Test
    fun attemptTimeoutIsThreeSeconds() {
        assertEquals(3L, ATTEMPT_TIMEOUT_SEC)
    }

    @Test
    fun isEhgtHostMatchesOnlyEhgtFamily() {
        assertTrue(isEhgtHost("ehgt.org"))
        assertTrue(isEhgtHost("IMG.EHGT.ORG."))
        assertTrue(isEhgtHost("a.b.ehgt.org"))
        assertFalse(isEhgtHost("e-hentai.org"))
        assertFalse(isEhgtHost("not-ehgt.org.example.com"))
    }

    @Test
    fun pinnedDnsReturnsConfiguredAddress() {
        assertEquals(listOf(PINNED_IP), PinnedDns.lookup("ehgt.org").map { it.hostAddress })
    }

    @Test
    fun decoySniIsAppliedOnlyToEhgtHosts() {
        val factory = DecoySniSocketFactory(SSLContext.getDefault().socketFactory)
        assertEquals(DECOY_SNI, factory.decoy("ehgt.org"))
        assertEquals("example.com", factory.decoy("example.com"))
    }

    @Test
    fun proxyRequestRewritesHostAndAddsProxyHostParameter() {
        val interceptor = EhgtFallbackInterceptor({ noProxyClient() }, { 0L }, dummyClient(), dummyClient(), dummyClient())
        val request = Request.Builder().url("https://ehgt.org/path/thumb.jpg?a=1").build()
        val proxy = interceptor.proxyRequest(request, "ehgt.org")
        assertEquals(PROXY_HOST, proxy.url.host)
        assertEquals("ehgt.org", proxy.url.queryParameter("proxy_host"))
        assertEquals("/path/thumb.jpg", proxy.url.encodedPath)
        assertEquals("1", proxy.url.queryParameter("a"))
    }

    @Test
    fun directSuccessWins() {
        val direct = MockWebServer()
        val pinned = MockWebServer()
        val proxy = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(200).setBody("direct"))
        pinned.enqueue(MockResponse().setResponseCode(200).setBody("pinned"))
        proxy.enqueue(MockResponse().setResponseCode(200).setBody("proxy"))
        startAll(direct, pinned, proxy)
        try {
            val body = executeWith(newInterceptor(direct, pinned, proxy))
            assertEquals("direct", body)
            assertEquals(1, direct.requestCount)
            assertEquals(0, pinned.requestCount)
            assertEquals(0, proxy.requestCount)
        } finally {
            shutdownAll(direct, pinned, proxy)
        }
    }

    @Test
    fun fallsBackToPinnedWhenDirectFails() {
        val direct = MockWebServer()
        val pinned = MockWebServer()
        val proxy = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(500))
        pinned.enqueue(MockResponse().setResponseCode(200).setBody("pinned"))
        proxy.enqueue(MockResponse().setResponseCode(200).setBody("proxy"))
        startAll(direct, pinned, proxy)
        try {
            val body = executeWith(newInterceptor(direct, pinned, proxy))
            assertEquals("pinned", body)
            assertEquals(1, direct.requestCount)
            assertEquals(1, pinned.requestCount)
            assertEquals(0, proxy.requestCount)
        } finally {
            shutdownAll(direct, pinned, proxy)
        }
    }

    @Test
    fun fallsBackToMoonchanWhenPinnedAlsoFails() {
        val direct = MockWebServer()
        val pinned = MockWebServer()
        val proxy = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(500))
        pinned.enqueue(MockResponse().setResponseCode(500))
        proxy.enqueue(MockResponse().setResponseCode(200).setBody("moonchan"))
        startAll(direct, pinned, proxy)
        try {
            val body = executeWith(newInterceptor(direct, pinned, proxy))
            assertEquals("moonchan", body)
            assertEquals(1, direct.requestCount)
            assertEquals(1, pinned.requestCount)
            assertEquals(1, proxy.requestCount)
            assertEquals("ehgt.org", proxy.takeRequest().requestUrl!!.queryParameter("proxy_host"))
        } finally {
            shutdownAll(direct, pinned, proxy)
        }
    }

    @Test
    fun terminalNotFoundStopsTheChain() {
        val direct = MockWebServer()
        val pinned = MockWebServer()
        val proxy = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(404))
        pinned.enqueue(MockResponse().setResponseCode(200).setBody("pinned"))
        proxy.enqueue(MockResponse().setResponseCode(200).setBody("proxy"))
        startAll(direct, pinned, proxy)
        try {
            executeWith(newInterceptor(direct, pinned, proxy))
            assertEquals(1, direct.requestCount)
            assertEquals(0, pinned.requestCount)
            assertEquals(0, proxy.requestCount)
        } finally {
            shutdownAll(direct, pinned, proxy)
        }
    }

    @Test
    fun failedTransportIsDemotedDuringCooldown() {
        val direct = MockWebServer()
        val pinned = MockWebServer()
        val proxy = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(500))
        direct.enqueue(MockResponse().setResponseCode(500))
        pinned.enqueue(MockResponse().setResponseCode(200).setBody("pinned-1"))
        pinned.enqueue(MockResponse().setResponseCode(200).setBody("pinned-2"))
        proxy.enqueue(MockResponse().setResponseCode(200).setBody("proxy"))
        startAll(direct, pinned, proxy)
        var now = 0L
        try {
            val interceptor = newInterceptor(direct, pinned, proxy, clock = { now })
            assertEquals("pinned-1", executeWith(interceptor))
            now += 1_000L
            assertEquals("pinned-2", executeWith(interceptor))
            assertEquals(1, direct.requestCount)
            assertEquals(2, pinned.requestCount)
            assertEquals(0, proxy.requestCount)
            assertTrue(COOLDOWN_MS > 1_000L)
        } finally {
            shutdownAll(direct, pinned, proxy)
        }
    }

    @Test
    fun userProxyDoesNotBypassFallbackChain() {
        val direct = MockWebServer()
        val pinned = MockWebServer()
        val proxy = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(200).setBody("direct"))
        pinned.enqueue(MockResponse().setResponseCode(200).setBody("pinned"))
        proxy.enqueue(MockResponse().setResponseCode(200).setBody("proxy"))
        startAll(direct, pinned, proxy)
        val proxySelector = object : ProxySelector() {
            override fun select(uri: URI?): List<Proxy> = listOf(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", 8888)))

            override fun connectFailed(uri: URI?, sa: SocketAddress?, ioe: IOException?) {}
        }
        val baseWithProxy = { OkHttpClient.Builder().proxySelector(proxySelector).build() }
        val interceptor = EhgtFallbackInterceptor(baseWithProxy, { 0L }, clientTo(direct), clientTo(pinned), clientTo(proxy))
        val client = OkHttpClient.Builder()
            .addInterceptor(interceptor)
            .addInterceptor { chain ->
                Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body("user-proxy".toResponseBody())
                    .build()
            }
            .build()
        try {
            val request = Request.Builder().url("https://ehgt.org/path/thumb.jpg").build()
            assertEquals("direct", client.newCall(request).execute().use { it.body.string() })
            assertEquals(1, direct.requestCount)
            assertEquals(0, pinned.requestCount)
            assertEquals(0, proxy.requestCount)
        } finally {
            shutdownAll(direct, pinned, proxy)
        }
    }

    @Test(expected = IOException::class)
    fun throwsWhenAllTransportsFail() {
        val direct = MockWebServer()
        val pinned = MockWebServer()
        val proxy = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(500))
        pinned.enqueue(MockResponse().setResponseCode(500))
        proxy.enqueue(MockResponse().setResponseCode(500))
        startAll(direct, pinned, proxy)
        try {
            executeWith(newInterceptor(direct, pinned, proxy))
        } finally {
            shutdownAll(direct, pinned, proxy)
        }
    }

    private fun executeWith(interceptor: EhgtFallbackInterceptor): String {
        val client = OkHttpClient.Builder().addInterceptor(interceptor).build()
        val request = Request.Builder().url("https://ehgt.org/path/thumb.jpg").build()
        return client.newCall(request).execute().use { it.body.string() }
    }

    private fun newInterceptor(
        direct: MockWebServer,
        pinned: MockWebServer,
        proxy: MockWebServer,
        clock: () -> Long = { 0L },
    ): EhgtFallbackInterceptor = EhgtFallbackInterceptor({ noProxyClient() }, clock, clientTo(direct), clientTo(pinned), clientTo(proxy))

    private fun clientTo(server: MockWebServer): OkHttpClient {
        val target = server.url("/")
        return OkHttpClient.Builder()
            .addInterceptor { chain ->
                val rewritten = chain.request().url.newBuilder()
                    .scheme(target.scheme)
                    .host(target.host)
                    .port(target.port)
                    .build()
                chain.proceed(chain.request().newBuilder().url(rewritten).build())
            }
            .build()
    }

    private fun noProxyClient(): OkHttpClient = OkHttpClient.Builder().proxy(Proxy.NO_PROXY).build()

    private fun dummyClient(): OkHttpClient = noProxyClient()

    private fun startAll(vararg servers: MockWebServer) = servers.forEach { it.start() }

    private fun shutdownAll(vararg servers: MockWebServer) = servers.forEach { it.shutdown() }
}
