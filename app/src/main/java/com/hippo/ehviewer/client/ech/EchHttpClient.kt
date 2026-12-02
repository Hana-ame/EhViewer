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
import java.time.Duration
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.coroutines.executeAsync

/**
 * Dedicated Conscrypt ECH OkHttpClient for anonymous official `e-hentai.org` endpoints
 * (`/popular`, `/toplist.php`) that must not leak reverse-proxy cookies.
 *
 * Uses [EchConscryptSocketFactory] with Conscrypt's own X509TrustManager (avoiding the
 * platform TrustManager `Unknown authType: GENERIC` handshake error) and shares
 * [EhApplication.echDohResolver] (`4545810.xyz/doh` with system DNS fallback).
 *
 * Fallback chain:
 *  1. Primary ECH: `4545810.xyz/doh` A-record + cached/live ECHConfigList.
 *  2. Fallback ECH: on ECH_REJECTED / TLS failure, adopt server retry configs (if present)
 *     or force-refresh ECHConfigList and retry with system DNS fallback.
 *  3. Plain/Proxy fallback: clean no-cookie client using `EhProxySelector` + system DNS.
 */
internal object EchHttpClient {
    private const val TAG = "EchHttpClient"

    private val resolver: EchDohResolver
        get() = EhApplication.echDohResolver

    private val primaryEchClient: OkHttpClient by lazy {
        buildEchClient(useSystemDns = false, forceRefreshEch = false)
    }

    private val fallbackEchClient: OkHttpClient by lazy {
        buildEchClient(useSystemDns = true, forceRefreshEch = true)
    }

    // Plain fallback client honoring EhProxySelector (for VPN / HTTP / SOCKS users) without proxy cookies.
    private val plainFallbackClient: OkHttpClient by lazy {
        EhApplication.plainFallbackOkHttpClient.newBuilder()
            .cookieJar(CookieJar.NO_COOKIES)
            .connectTimeout(Duration.ofSeconds(10))
            .readTimeout(Duration.ofSeconds(15))
            .build()
    }

    private fun buildEchClient(
        useSystemDns: Boolean,
        forceRefreshEch: Boolean,
    ): OkHttpClient {
        val factory = EchConscryptSocketFactory.createOrNull(
            resolver = resolver,
            extraRoots = listOf(EhApplication.bundledRootCertificate),
            forceRefreshEch = forceRefreshEch,
        )

        return OkHttpClient.Builder().apply {
            if (factory != null) {
                sslSocketFactory(factory, factory.trustManager)
            }
            dns(if (useSystemDns) Dns.SYSTEM else resolver)
            cookieJar(CookieJar.NO_COOKIES)
            connectTimeout(Duration.ofSeconds(12))
            readTimeout(Duration.ofSeconds(20))
            retryOnConnectionFailure(true)
        }.build()
    }

    suspend fun <R> executeWithEchFallback(
        request: Request,
        block: (Response) -> R,
    ): R {
        // Attempt 1: Primary ECH (`4545810.xyz/doh` + cached/live ECHConfigList).
        val firstErr = try {
            return primaryEchClient.newCall(request).executeAsync().use(block)
        } catch (e: Throwable) {
            logDebug("Primary ECH failed for ${request.url}: ${e.message}")
            e
        }

        // Adopt retry configs from Conscrypt EchRejectedException if available.
        val retryConfigs = EchFallbackInterceptor.extractEchRetryConfigs(firstErr)
        if (retryConfigs != null && retryConfigs.isNotEmpty()) {
            logDebug("Adopted ECH retry configs (${retryConfigs.size}B), retrying")
            resolver.updateEchConfig(retryConfigs)
        } else {
            resolver.invalidateEchCache()
            resolver.invalidateDnsCache(request.url.host)
        }

        // Attempt 2: Fallback ECH (refreshed/retry ECH config + system DNS).
        val secondErr = try {
            return fallbackEchClient.newCall(request).executeAsync().use(block)
        } catch (e: Throwable) {
            logDebug("Fallback ECH failed for ${request.url}: ${e.message}")
            e
        }

        // Attempt 3: Plain/Proxy fallback (helps if user has a working VPN or HTTP/SOCKS proxy).
        return try {
            logDebug("Falling back to plain/proxy client for ${request.url}")
            plainFallbackClient.newCall(request).executeAsync().use(block)
        } catch (_: Throwable) {
            throw secondErr
        }
    }

    private fun logDebug(msg: String) {
        if (BuildConfig.DEBUG) {
            Log.d(TAG, msg)
        }
    }
}
