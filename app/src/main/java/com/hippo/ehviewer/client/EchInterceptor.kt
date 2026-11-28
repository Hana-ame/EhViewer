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
package com.hippo.ehviewer.client

import android.util.Log
import com.hippo.ehviewer.Settings
import com.hippo.ehviewer.jni.EchNative
import java.io.IOException
import java.util.Locale
import okhttp3.Cookie
import okhttp3.Headers
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.json.JSONArray
import org.json.JSONObject

/**
 * OkHttp interceptor that serves the hosts previously reached through
 * `proxy.moonchan.xyz` directly from the ech-proxy function library
 * (`libech.so` via JNI) instead of through any local HTTP server.
 *
 * Transport-mode selection is deliberately NOT hardcoded here. `libech`
 * resolves the host through the same DoH path the transports use and then:
 *
 *  - routes Cloudflare-fronted hosts to blind ECH (Cloudflare terminates ECH for
 *    every zone it fronts, whether or not the zone publishes an `ech=`
 *    SvcParam — `e-hentai.org` is exactly this case), and
 *  - routes everything else to the adaptive fragment/SNI/ECH race, because a
 *    non-Cloudflare origin cannot complete an ECH handshake with Cloudflare's
 *    ECHConfigList (`ehgt.org` and `raw.githubusercontent.com` are non-CF).
 *
 * Keeping the decision on the native side means the table lives next to the
 * transport code and cannot drift from it.
 */
class EchInterceptor(private val followRedirects: Boolean = true) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val originalRequest = chain.request()
        // Guards the whole native path, not just IOException. A c-shared library
        // that fails to initialise surfaces as Error (UnsatisfiedLinkError,
        // ExceptionInInitializerError), not IOException; letting that escape an
        // OkHttp interceptor kills the calling thread and takes the app down.
        if (!EchNative.isAvailable || !isInScope(originalRequest.url.host)) {
            return chain.proceed(originalRequest)
        }
        val timeoutMs = chain.readTimeoutMillis().coerceAtLeast(MIN_TIMEOUT_MS)
        var hopsDone = 0
        return try {
            executeWithRedirects(originalRequest, timeoutMs) { hopsDone++ }
        } catch (t: Throwable) {
            if (t is VirtualMachineError) throw t
            // Never let a native-transport failure take the whole app offline:
            // fall through to the regular OkHttp stack, which keeps plain
            // connectivity for hosts that turn out to be reachable directly.
            //
            // Only safe on the very first hop. Replaying after a hop already
            // completed could re-submit a non-idempotent body (the app POSTs
            // gdata/api requests), so those failures are propagated as-is.
            if (hopsDone == 0) {
                Log.w(TAG, "libech transport failed for ${originalRequest.url.host}, falling back", t)
                chain.proceed(originalRequest)
            } else {
                throw t
            }
        }
    }

    private inline fun executeWithRedirects(
        initialRequest: Request,
        timeoutMs: Int,
        onHopComplete: () -> Unit,
    ): Response {
        var currentRequest = initialRequest
        var redirects = 0

        while (true) {
            val response = executeSingle(currentRequest, timeoutMs)
            onHopComplete()
            if (!followRedirects || !isRedirectCode(response.code)) {
                return response
            }
            val location = response.header("Location") ?: return response
            val nextUrl = currentRequest.url.resolve(location) ?: return response
            if (++redirects > MAX_REDIRECTS) {
                response.close()
                throw IOException("Too many follow-up requests: $redirects")
            }

            response.close()
            val sameHost = currentRequest.url.host.equals(nextUrl.host, ignoreCase = true)
            val preserveMethod = response.code == 307 || response.code == 308
            val nextBuilder = currentRequest.newBuilder().url(nextUrl)
            if (!preserveMethod) {
                nextBuilder.method("GET", null)
                nextBuilder.removeHeader("Transfer-Encoding")
                nextBuilder.removeHeader("Content-Length")
                nextBuilder.removeHeader("Content-Type")
            }
            if (!sameHost) {
                nextBuilder.removeHeader("Authorization")
                nextBuilder.removeHeader("Cookie")
            }
            currentRequest = nextBuilder.build()
        }
    }

    private fun executeSingle(request: Request, timeoutMs: Int): Response {
        val url = request.url
        val headersObj = JSONObject()

        val headerMap = LinkedHashMap<String, MutableList<String>>()
        for (i in 0 until request.headers.size) {
            val name = request.headers.name(i)
            val value = request.headers.value(i)
            headerMap.getOrPut(name) { mutableListOf() }.add(value)
        }

        if (headerMap.keys.none { it.equals("User-Agent", ignoreCase = true) }) {
            Settings.userAgent?.takeIf { it.isNotBlank() }?.let { ua ->
                headerMap["User-Agent"] = mutableListOf(ua)
            }
        }

        if (headerMap.keys.none { it.equals("Cookie", ignoreCase = true) }) {
            val cookies = EhCookieStore.loadForRequest(url)
            if (cookies.isNotEmpty()) {
                headerMap["Cookie"] = mutableListOf(cookieHeader(cookies))
            }
        }

        val reqBodyBytes = request.body?.let { body ->
            body.contentType()?.toString()?.let { ct ->
                if (headerMap.keys.none { it.equals("Content-Type", ignoreCase = true) }) {
                    headerMap["Content-Type"] = mutableListOf(ct)
                }
            }
            Buffer().use { buffer ->
                body.writeTo(buffer)
                buffer.readByteArray()
            }
        }

        for ((name, values) in headerMap) {
            val arr = JSONArray()
            values.forEach { arr.put(it) }
            headersObj.put(name, arr)
        }

        val reqJson = JSONObject().apply {
            put("method", request.method)
            put("url", url.toString())
            put("headers", headersObj)
            put("timeout_ms", timeoutMs)
            // Redirects are handled here so that this interceptor honours the
            // per-client followRedirects flag (the app builds a no-redirect
            // client from the same stack).
            put("follow_redirects", false)
        }.toString()

        val (metaJson, respBytes) = EchNative.doRequest(reqJson, reqBodyBytes)
        val meta = runCatching { JSONObject(metaJson) }.getOrElse {
            throw IOException("Invalid libech response metadata: $metaJson", it)
        }

        val err = meta.optString("error", "")
        if (err.isNotEmpty()) {
            throw IOException("libech request failed for ${url.host}: $err")
        }

        val status = meta.optInt("status", 0)
        if (status <= 0) {
            throw IOException("libech returned invalid status $status for $url")
        }

        val headersBuilder = Headers.Builder()
        val respHeaders = meta.optJSONObject("headers")
        if (respHeaders != null) {
            val keys = respHeaders.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                // libech hands back the fully-decoded body, so the framing
                // headers describing the *upstream* wire format are wrong here:
                // a carried-over "Transfer-Encoding: chunked" or a stale
                // Content-Length makes OkHttp's body length disagree with the
                // bytes we actually attach.
                if (isFramingHeader(key)) continue
                val arr = respHeaders.optJSONArray(key) ?: continue
                for (i in 0 until arr.length()) {
                    headersBuilder.addUnsafeNonAscii(key, arr.optString(i))
                }
            }
        }
        val headers = headersBuilder.build()

        val parsedCookies = Cookie.parseAll(url, headers)
        if (parsedCookies.isNotEmpty()) {
            EhCookieStore.saveFromResponse(url, parsedCookies)
        }

        val contentType = headers["Content-Type"]?.toMediaTypeOrNull()
        val bodyBytes = respBytes ?: ByteArray(0)
        val rawStatusText = meta.optString("status_text", "")
        val message = rawStatusText.removePrefix("$status").trim()
        val protocol = parseProtocol(meta.optString("protocol", "HTTP/2.0"))

        return Response.Builder()
            .request(request)
            .protocol(protocol)
            .code(status)
            .message(message)
            .headers(headers)
            .body(bodyBytes.toResponseBody(contentType))
            .build()
    }

    private fun cookieHeader(cookies: List<Cookie>): String = buildString {
        cookies.forEachIndexed { index, cookie ->
            if (index > 0) append("; ")
            append(cookie.name).append('=').append(cookie.value)
        }
    }

    // libech reports resp.Proto from Go's http.Response, which is "HTTP/2.0"
    // for h2 and "HTTP/1.1" otherwise. Anything unrecognised is treated as h2,
    // which is what every transport in ech-proxy negotiates.
    private fun parseProtocol(proto: String): Protocol = when (proto.uppercase(Locale.ROOT)) {
        "HTTP/1.0" -> Protocol.HTTP_1_0
        "HTTP/1.1" -> Protocol.HTTP_1_1
        else -> Protocol.HTTP_2
    }

    private fun isFramingHeader(name: String): Boolean = name.equals("Transfer-Encoding", ignoreCase = true) ||
        name.equals("Connection", ignoreCase = true) ||
        name.equals("Content-Length", ignoreCase = true)

    private fun isRedirectCode(code: Int): Boolean = code == HTTP_MOVED_PERMANENTLY ||
        code == HTTP_FOUND ||
        code == HTTP_SEE_OTHER ||
        code == HTTP_TEMPORARY_REDIRECT ||
        code == HTTP_PERMANENT_REDIRECT

    companion object {
        private const val TAG = "EchInterceptor"
        private const val MAX_REDIRECTS = 10
        private const val MIN_TIMEOUT_MS = 30_000

        private const val HTTP_MOVED_PERMANENTLY = 301
        private const val HTTP_FOUND = 302
        private const val HTTP_SEE_OTHER = 303
        private const val HTTP_TEMPORARY_REDIRECT = 307
        private const val HTTP_PERMANENT_REDIRECT = 308

        /**
         * Hosts whose traffic used to flow through `proxy.moonchan.xyz`.
         *
         * This table only decides *whether* a request is handed to libech; it
         * says nothing about which TLS channel to use, which is resolved natively:
         *
         *  - Cloudflare ranges use blind ECH (e-hentai.org, exhentai.org, and the
         *    EhTagTranslation hosts under ehgt.org).
         *  - Everything else uses the adaptive fragment/SNI channel. GitHub lives
         *    here: it is not on Cloudflare, so ECH cannot handshake with it.
         *
         * GitHub additionally has a dedicated fallback inside libech: when the
         * normal channel fails (raw.githubusercontent.com is routinely reset at
         * the TCP layer), libech retries through prefix mirrors before giving up.
         * That is transparent to this interceptor, which is why the GitHub entries
         * below need no special handling here.
         */
        private val ECH_DOMAINS = listOf(
            "ehgt.org",
            "e-hentai.org",
            "exhentai.org",
            "github.com",
            "githubusercontent.com",
        )

        fun isInScope(host: String): Boolean {
            val normalized = host.lowercase(Locale.ROOT).trimEnd('.')
            return ECH_DOMAINS.any { domain ->
                normalized == domain || normalized.endsWith(".$domain")
            }
        }
    }
}
